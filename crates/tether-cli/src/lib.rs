//! The `tether` command. Every subcommand is a client of the daemon's local
//! control channel (`tether_ipc`); nothing here reads the database or keys.
//!
//! Commands write to any `Write` and read confirmations from any `BufRead`,
//! so tests drive them in-process against real daemons.

#![forbid(unsafe_code)]

pub mod term;

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, Write};
use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Result};
use clap::{Parser, Subcommand};
use tether_core::compute::{JobRef, JobState, Outcome, Preset, TaskKind, Tool};
use tether_core::content::HoldReason;
use tether_core::shelf::ShelfKind;
use tether_core::DeviceId;
use tether_ipc::{
    token, Client, Device, DeviceState, Endpoint, Event, HistoryItem, JobAnswer, JobEntry, PairCode, Reply, Request,
    ShelfEntry, ShelfId, Status, Token, TransferState, MAX_HISTORY_PAGE,
};

use crate::term::{ago, preview, safe, short};

#[derive(Parser, Debug)]
#[command(name = "tether", version, about = "Control the Tether daemon on this computer")]
pub struct Cli {
    /// The daemon to talk to: the --profile tetherd was started with.
    #[arg(long, global = true, default_value = "default")]
    pub profile: String,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug, PartialEq, Eq)]
pub enum Command {
    /// Show this device, its group and its connections.
    Status,
    /// List the devices in the group, and unpaired devices nearby.
    Devices,
    /// Show clipboard history, newest first.
    History {
        /// How many items to show.
        #[arg(long, short = 'n', default_value_t = 20, value_parser = clap::value_parser!(u32).range(1..=10_000))]
        limit: u32,
        /// Print each item in full instead of a one-line preview.
        #[arg(long)]
        full: bool,
    },
    /// Print copies and device changes as they happen.
    Watch {
        /// Stop after this many new clipboard items.
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
        count: Option<u32>,
    },
    /// Show a pairing code for another device to enter, then wait for it to join.
    Pair {
        /// Print the code and return without waiting.
        #[arg(long)]
        no_wait: bool,
    },
    /// Join the device showing CODE: found nearby, or at ADDR (for example 192.168.1.20:5000).
    Join { code: String, addr: Option<SocketAddr> },
    /// Remove a device from the group. ID may be the first characters of its id.
    Revoke {
        id: String,
        /// Do not ask for confirmation.
        #[arg(long, short)]
        yes: bool,
    },
    /// Stop syncing: copies here stay here, and other devices' copies only reach history.
    Pause,
    /// Give a device a name on every device. ID may be the first characters of its id.
    Rename { id: String, name: String },
    /// Start syncing again after `tether pause`.
    Resume,
    /// The shared shelf: list it, or put things on it and take them off.
    Shelf {
        #[command(subcommand)]
        action: Option<ShelfCmd>,
    },
    /// Jobs (Compute): run one on another device, watch, cancel, answer a request.
    Job {
        #[command(subcommand)]
        action: Option<JobCmd>,
    },
    /// The job types this device offers, and who may run them here without asking.
    Tasks {
        #[command(subcommand)]
        action: Option<TasksCmd>,
    },
    /// Localhost bridge: share this device's ports, and see ports shared with it.
    Ports {
        #[command(subcommand)]
        action: Option<PortsCmd>,
    },
}

#[derive(Subcommand, Debug, PartialEq, Eq)]
pub enum PortsCmd {
    /// List ports this device shares and ports shared with it (the default).
    List,
    /// Share this device's TCP PORT with your other devices (all of them,
    /// or only those given with --to). Run it again to change who or the name.
    Share {
        port: u16,
        /// A name for it, shown on every device (for example "Vite").
        #[arg(long)]
        name: Option<String>,
        /// A device to share it with (the first characters of its id). Repeatable.
        #[arg(long = "to")]
        to: Vec<String>,
        /// Share a port that gives control of this computer (RDP, debuggers ...).
        #[arg(long)]
        yes: bool,
    },
    /// Stop sharing PORT with every device.
    Stop { port: u16 },
    /// Listen here for PORT that DEVICE shares (the default once shared).
    Listen { device: String, port: u16 },
    /// Stop listening here for PORT that DEVICE shares.
    Ignore { device: String, port: u16 },
    /// Let a share paused because another program took the port bind to
    /// whichever program listens there next.
    Reshare { port: u16 },
}

#[derive(Subcommand, Debug, PartialEq, Eq)]
pub enum JobCmd {
    /// List jobs asked for here or running here (the default).
    List,
    /// Run PRESET on shelf item ITEM: zip, tar.zst, jpeg, png, webp (or jpeg:1920, png:3840 ...).
    Run {
        item: String,
        preset: String,
        /// The device to run it on (the first characters of its id); else the best one.
        #[arg(long)]
        on: Option<String>,
        /// Wait until it ends.
        #[arg(long)]
        wait: bool,
    },
    /// Stop a job (one asked for here, or one running here).
    Cancel { id: String },
    /// Let a job that is waiting for an answer run here.
    Allow {
        id: String,
        /// And let that device run this job type here from now on without asking.
        #[arg(long)]
        always: bool,
    },
    /// Refuse a job that is waiting for an answer here.
    Deny { id: String },
}

#[derive(Subcommand, Debug, PartialEq, Eq)]
pub enum TasksCmd {
    /// Show what this device offers and who may run it without asking (the default).
    List,
    /// Offer a job type (archive, images) to your other devices.
    On { task: String },
    /// Stop offering a job type.
    Off { task: String },
    /// Take back a device's "always allow" for a job type here.
    Revoke { device: String, task: String },
    /// Turn on a tool video or transcription needs: ffmpeg (found by itself, or
    /// PATH), or whisper (PATH to whisper-cli, and --model).
    Tool {
        tool: String,
        path: Option<std::path::PathBuf>,
        /// whisper's speech model (for example ggml-base.bin).
        #[arg(long)]
        model: Option<std::path::PathBuf>,
    },
}

#[derive(Subcommand, Debug, PartialEq, Eq)]
pub enum ShelfCmd {
    /// List the shelf (the default).
    List,
    /// Put a file or folder on the shelf.
    Add { path: std::path::PathBuf },
    /// Put text or a link on the shelf.
    Text { text: String },
    /// Fetch an item to this device and save it (to Downloads\Tether, or --to).
    Get {
        id: String,
        /// An existing folder to save into.
        #[arg(long)]
        to: Option<std::path::PathBuf>,
    },
    /// Take an item off the shelf on every device.
    Rm { id: String },
    /// Pin an item so it does not expire.
    Pin { id: String },
    /// Let a pinned item expire again.
    Unpin { id: String },
}

/// Which daemon to talk to, and the token that proves we may.
pub struct Target {
    pub endpoint: Endpoint,
    pub token: Token,
}

impl Target {
    pub fn for_profile(profile: &str) -> Result<Self> {
        Ok(Self { endpoint: Endpoint::for_profile(profile)?, token: token::load(profile)? })
    }

    async fn connect(&self) -> Result<Client> {
        Client::connect_to(&self.endpoint, &self.token).await
    }
}

pub async fn run<W: Write, R: BufRead>(command: Command, target: &Target, out: &mut W, input: &mut R) -> Result<()> {
    match command {
        Command::Status => status_cmd(target, out).await,
        Command::Devices => devices_cmd(target, out).await,
        Command::History { limit, full } => history_cmd(target, out, limit, full).await,
        Command::Watch { count } => watch_cmd(target, out, count).await,
        Command::Pair { no_wait } => pair_cmd(target, out, no_wait).await,
        Command::Join { code, addr } => join_cmd(target, out, code, addr).await,
        Command::Revoke { id, yes } => revoke_cmd(target, out, input, &id, yes).await,
        Command::Pause => pause_cmd(target, out, true).await,
        Command::Resume => pause_cmd(target, out, false).await,
        Command::Rename { id, name } => rename_cmd(target, out, &id, &name).await,
        Command::Shelf { action } => shelf_cmd(target, out, action.unwrap_or(ShelfCmd::List)).await,
        Command::Job { action } => job_cmd(target, out, action.unwrap_or(JobCmd::List)).await,
        Command::Tasks { action } => tasks_cmd(target, out, action.unwrap_or(TasksCmd::List)).await,
        Command::Ports { action } => ports_cmd(target, out, action.unwrap_or(PortsCmd::List)).await,
    }
}

// --- The shelf ---

async fn shelf(c: &mut Client) -> Result<Vec<ShelfEntry>> {
    match c.request(&Request::Shelf).await? {
        Reply::Shelf(s) => Ok(s),
        r => Err(unexpected(r)),
    }
}

/// How an item is named on the command line: its author's first 8 hex
/// characters and its sequence number, as `a1b2c3d4-17`.
fn shelf_id_text(id: &ShelfId) -> String {
    format!("{}-{}", &id.author.to_hex()[..8], id.seq)
}

fn find_shelf_item<'a>(items: &'a [ShelfEntry], id: &str) -> Result<&'a ShelfEntry> {
    let (author, seq) = id.trim().rsplit_once('-').ok_or_else(|| anyhow!("an item id looks like a1b2c3d4-17"))?;
    let seq: u64 = seq.parse().map_err(|_| anyhow!("an item id looks like a1b2c3d4-17"))?;
    let author = author.to_ascii_lowercase();
    let matches: Vec<&ShelfEntry> =
        items.iter().filter(|i| i.id.seq == seq && i.id.author.to_hex().starts_with(&author)).collect();
    match matches[..] {
        [one] if author.len() >= 4 => Ok(one),
        [] => bail!("no item {} on the shelf (run `tether shelf`)", safe(id, false)),
        _ => bail!("{} names more than one item; give more of the id", safe(id, false)),
    }
}

fn size_text(bytes: u64) -> String {
    match bytes {
        b if b < 1_000 => format!("{b} B"),
        b if b < 1_000_000 => format!("{:.1} KB", b as f64 / 1e3),
        b if b < 1_000_000_000 => format!("{:.1} MB", b as f64 / 1e6),
        b => format!("{:.2} GB", b as f64 / 1e9),
    }
}

async fn shelf_cmd<W: Write>(target: &Target, out: &mut W, action: ShelfCmd) -> Result<()> {
    let mut c = target.connect().await?;
    match action {
        ShelfCmd::List => {
            let items = shelf(&mut c).await?;
            if items.is_empty() {
                writeln!(out, "The shelf is empty. Put something on it with `tether shelf add PATH`.")?;
            }
            let now = now_ms();
            for i in &items {
                let what = match i.kind {
                    ShelfKind::File | ShelfKind::Folder => {
                        let here = match (&i.transfer, i.have >= i.size) {
                            (_, true) => "here".to_string(),
                            (Some(TransferState::Failed(why)), _) => format!("stopped: {}", safe(why, false)),
                            (Some(TransferState::Waiting), _) => "waiting for a device".to_string(),
                            _ => format!("{}% here", i.have * 100 / i.size.max(1)),
                        };
                        let kind = if i.kind == ShelfKind::Folder { "folder, " } else { "" };
                        format!("{} ({kind}{}, {here})", safe(&i.name, false), size_text(i.size))
                    }
                    ShelfKind::Text | ShelfKind::Link => preview(i.preview.as_deref().unwrap_or(""), 60),
                };
                let when = if i.pinned {
                    "pinned".to_string()
                } else {
                    i.expires_ms.map_or(String::new(), |at| format!("leaves in {}", until(at, now)))
                };
                writeln!(out, "{:<14} {what}  {when}", shelf_id_text(&i.id))?;
            }
        }
        ShelfCmd::Add { path } => {
            let path = std::fs::canonicalize(&path).map_err(|e| anyhow!("{}: {e}", path.display()))?;
            let path = path.to_string_lossy().trim_start_matches(r"\\?\").to_string();
            match c.request(&Request::ShelfAddPath { path }).await? {
                Reply::ShelfAdded { item } => writeln!(out, "on the shelf as {}", shelf_id_text(&item))?,
                r => return Err(unexpected(r)),
            }
        }
        ShelfCmd::Text { text } => match c.request(&Request::ShelfAddText { text }).await? {
            Reply::ShelfAdded { item } => writeln!(out, "on the shelf as {}", shelf_id_text(&item))?,
            r => return Err(unexpected(r)),
        },
        ShelfCmd::Rm { id } => {
            let item = find_shelf_item(&shelf(&mut c).await?, &id)?.id;
            c.request(&Request::ShelfRemove { item }).await?;
            writeln!(out, "taken off the shelf on every device")?;
        }
        ShelfCmd::Pin { id } => {
            let item = find_shelf_item(&shelf(&mut c).await?, &id)?.id;
            c.request(&Request::ShelfPin { item, pinned: true }).await?;
            writeln!(out, "pinned: it stays until it is unpinned or taken off")?;
        }
        ShelfCmd::Unpin { id } => {
            let item = find_shelf_item(&shelf(&mut c).await?, &id)?.id;
            c.request(&Request::ShelfPin { item, pinned: false }).await?;
            writeln!(out, "unpinned: it leaves when its time is up")?;
        }
        ShelfCmd::Get { id, to } => {
            let entry = find_shelf_item(&shelf(&mut c).await?, &id)?.clone();
            if matches!(entry.kind, ShelfKind::Text | ShelfKind::Link) {
                bail!("text and links are not saved; the app copies them");
            }
            if entry.have < entry.size {
                // Subscribe first, so the end of the transfer cannot slip past.
                let mut events = target.connect().await?.subscribe().await?;
                c.request(&Request::ShelfFetch { item: entry.id }).await?;
                writeln!(out, "fetching {} ({})...", safe(&entry.name, false), size_text(entry.size))?;
                loop {
                    match events.next().await? {
                        Event::ShelfProgress { root, state: None, .. } if root == entry.root => break,
                        Event::ShelfProgress { root, state: Some(TransferState::Failed(why)), .. }
                            if root == entry.root =>
                        {
                            bail!("the transfer stopped: {}", safe(&why, false))
                        }
                        Event::ShelfProgress { root, have, total, state: Some(TransferState::Waiting) }
                            if root == entry.root =>
                        {
                            bail!(
                                "no connected device has the rest ({} of {}); try again when one is on",
                                size_text(have),
                                size_text(total)
                            )
                        }
                        Event::Lagged { .. } => {
                            // Missed events: look at the item itself.
                            let items = shelf(&mut c).await?;
                            if items.iter().any(|i| i.id == entry.id && i.have >= i.size) {
                                break;
                            }
                        }
                        _ => {}
                    }
                }
            }
            let to = to.map(|p| std::fs::canonicalize(&p).map_err(|e| anyhow!("{}: {e}", p.display()))).transpose()?;
            let to = to.map(|p| p.to_string_lossy().trim_start_matches(r"\\?\").to_string());
            match c.request(&Request::ShelfSave { item: entry.id, to }).await? {
                Reply::Saved { path } => writeln!(out, "saved to {}", safe(&path, false))?,
                r => return Err(unexpected(r)),
            }
        }
    }
    Ok(())
}

// --- Jobs (Compute) ---

/// A job on the command line: its requester's first 8 hex characters and the
/// request's sequence number, as `a1b2c3d4-17`.
fn job_id_text(job: &JobRef) -> String {
    format!("{}-{}", &job.device.to_hex()[..8], job.seq)
}

fn find_job<'a>(jobs: &'a [JobEntry], id: &str) -> Result<&'a JobEntry> {
    let (author, seq) = id.trim().rsplit_once('-').ok_or_else(|| anyhow!("a job id looks like a1b2c3d4-17"))?;
    let seq: u64 = seq.parse().map_err(|_| anyhow!("a job id looks like a1b2c3d4-17"))?;
    let author = author.to_ascii_lowercase();
    let matches: Vec<&JobEntry> =
        jobs.iter().filter(|j| j.job.seq == seq && j.job.device.to_hex().starts_with(&author)).collect();
    match matches[..] {
        [one] if author.len() >= 4 => Ok(one),
        [] => bail!("no job {} (run `tether job`)", safe(id, false)),
        _ => bail!("{} names more than one job; give more of the id", safe(id, false)),
    }
}

/// How a preset is written: the core's name (`zip`, `tar.zst`, `jpeg:1920` ...).
fn preset_text(preset: Preset) -> String {
    preset.name()
}

fn parse_preset(text: &str) -> Result<Preset> {
    Preset::from_name(text).ok_or_else(|| {
        anyhow!("not a job preset: {} (try zip, tar.zst, jpeg, png, webp, jpeg:1920, webp:3840)", safe(text, false))
    })
}

fn parse_task(text: &str) -> Result<TaskKind> {
    TaskKind::from_name(text)
        .ok_or_else(|| anyhow!("not a job type: {} (archive, images, video, transcribe)", safe(text, false)))
}

fn task_text(task: TaskKind) -> &'static str {
    task.name()
}

fn outcome_text(outcome: &Outcome) -> String {
    match outcome {
        Outcome::Done { output } => {
            format!("done; the result is on the shelf as {}-{}", &output.device.to_hex()[..8], output.seq)
        }
        Outcome::Failed(code) => format!("failed ({code:?})"),
        Outcome::Refused(code) => format!("refused ({code:?})"),
        Outcome::Cancelled => "cancelled".to_string(),
    }
}

fn job_state_text(j: &JobEntry) -> String {
    match (&j.state, &j.status) {
        (JobState::Ended(outcome), _) => outcome_text(outcome),
        (JobState::Lost, _) => "lost: its device was removed".to_string(),
        (JobState::Open { cancel_requested: true }, _) => "cancelling".to_string(),
        (JobState::Open { .. }, _) if j.asking_here => "waiting for your answer".to_string(),
        (JobState::Open { .. }, Some(s)) => format!("{:?} {}%", s.phase, s.permille / 10).to_lowercase(),
        (JobState::Open { .. }, None) => "asked".to_string(),
    }
}

async fn jobs(c: &mut Client) -> Result<Vec<JobEntry>> {
    match c.request(&Request::Jobs).await? {
        Reply::Jobs(j) => Ok(j),
        r => Err(unexpected(r)),
    }
}

/// A device by the first characters of its id (at least 4).
fn find_device<'a>(list: &'a [Device], id: &str) -> Result<&'a Device> {
    let prefix = id.trim().to_ascii_lowercase();
    if prefix.len() < 4 {
        bail!("give at least 4 characters of the device id (see `tether devices`)");
    }
    let matches: Vec<&Device> =
        list.iter().filter(|d| is_member(d.state) && d.id.to_hex().starts_with(&prefix)).collect();
    match matches[..] {
        [one] => Ok(one),
        [] => bail!("no device in the group starts with {}", safe(&prefix, false)),
        _ => bail!("{} matches more than one device; give more characters", safe(&prefix, false)),
    }
}

async fn job_cmd<W: Write>(target: &Target, out: &mut W, action: JobCmd) -> Result<()> {
    let mut c = target.connect().await?;
    let names = names(&devices(&mut c).await?);
    match action {
        JobCmd::List => {
            let list = jobs(&mut c).await?;
            if list.is_empty() {
                writeln!(out, "No jobs yet. Run one with `tether job run ITEM zip` (see `tether shelf`).")?;
            }
            for j in &list {
                let input = j.input_name.as_deref().map_or("(no longer on the shelf)".to_string(), |n| safe(n, false));
                writeln!(
                    out,
                    "{:<14} {:<10} on {:<20} {}  {}",
                    job_id_text(&j.job),
                    preset_text(j.preset),
                    who(&names, &j.worker),
                    input,
                    job_state_text(j)
                )?;
            }
        }
        JobCmd::Run { item, preset, on, wait } => {
            let preset = parse_preset(&preset)?;
            let item = find_shelf_item(&shelf(&mut c).await?, &item)?.id;
            let worker = match on {
                Some(on) => Some(find_device(&devices(&mut c).await?, &on)?.id),
                None => None,
            };
            // Subscribe first, so the end cannot slip past.
            let mut events = if wait { Some(target.connect().await?.subscribe().await?) } else { None };
            let (job, worker) = match c.request(&Request::JobSubmit { item, preset, worker }).await? {
                Reply::JobSubmitted { job, worker } => (job, worker),
                r => return Err(unexpected(r)),
            };
            writeln!(out, "asked {} to run {}: job {}", who(&names, &worker), preset_text(preset), job_id_text(&job))?;
            let Some(events) = events.as_mut() else { return Ok(()) };
            out.flush()?;
            loop {
                match events.next().await? {
                    Event::JobEnded { job: j, outcome, .. } if j == job => {
                        writeln!(out, "{}", outcome_text(&outcome))?;
                        return match outcome {
                            Outcome::Done { .. } => Ok(()),
                            _ => bail!("the job did not finish"),
                        };
                    }
                    Event::JobProgress { jobs, .. } => {
                        if let Some(s) = jobs.iter().find(|s| s.job == job) {
                            writeln!(out, "{}", format!("{:?} {}%", s.phase, s.permille / 10).to_lowercase())?;
                            out.flush()?;
                        }
                    }
                    _ => {}
                }
            }
        }
        JobCmd::Cancel { id } => {
            let job = find_job(&jobs(&mut c).await?, &id)?.job;
            match c.request(&Request::JobCancel { job }).await? {
                Reply::JobCancelled => writeln!(out, "asked to stop job {}", job_id_text(&job))?,
                r => return Err(unexpected(r)),
            }
        }
        JobCmd::Allow { id, always } => {
            let job = find_job(&jobs(&mut c).await?, &id)?.job;
            let answer = if always { JobAnswer::Always } else { JobAnswer::Once };
            c.request(&Request::JobAnswer { job, answer }).await?;
            writeln!(out, "{}", if always { "allowed, and from now on without asking" } else { "allowed this once" })?;
        }
        JobCmd::Deny { id } => {
            let job = find_job(&jobs(&mut c).await?, &id)?.job;
            c.request(&Request::JobAnswer { job, answer: JobAnswer::Deny }).await?;
            writeln!(out, "refused")?;
        }
    }
    Ok(())
}

async fn tasks_cmd<W: Write>(target: &Target, out: &mut W, action: TasksCmd) -> Result<()> {
    let mut c = target.connect().await?;
    let list = devices(&mut c).await?;
    let names = names(&list);
    let me = status(&mut c).await?.device;
    let tasks = match action {
        TasksCmd::List => match c.request(&Request::Tasks).await? {
            Reply::Tasks(t) => t,
            r => return Err(unexpected(r)),
        },
        TasksCmd::On { task } => {
            match c.request(&Request::TaskOffer { task: parse_task(&task)?, offered: true }).await? {
                Reply::Tasks(t) => t,
                r => return Err(unexpected(r)),
            }
        }
        TasksCmd::Off { task } => {
            match c.request(&Request::TaskOffer { task: parse_task(&task)?, offered: false }).await? {
                Reply::Tasks(t) => t,
                r => return Err(unexpected(r)),
            }
        }
        TasksCmd::Tool { tool, path, model } => {
            let tool = Tool::from_name(&tool)
                .ok_or_else(|| anyhow!("not a tool: {} (ffmpeg, whisper)", safe(&tool, false)))?;
            let full = |p: std::path::PathBuf| -> Result<String> {
                let p = std::fs::canonicalize(&p).map_err(|e| anyhow!("{}: {e}", p.display()))?;
                Ok(p.to_string_lossy().trim_start_matches(r"\\?\").to_string())
            };
            let (path, model) = (path.map(full).transpose()?, model.map(full).transpose()?);
            writeln!(out, "copying {} and checking it runs in the job sandbox...", tool.name())?;
            out.flush()?;
            match c.request(&Request::ToolSet { tool, path, model }).await? {
                Reply::Tasks(t) => t,
                r => return Err(unexpected(r)),
            }
        }
        TasksCmd::Revoke { device, task } => {
            let to = find_device(&list, &device)?.id;
            c.request(&Request::GrantSet { to, task: parse_task(&task)?, allowed: false }).await?;
            writeln!(
                out,
                "{} must now ask before running {} here",
                who(&names, &to),
                parse_task(&task).map(task_text)?
            )?;
            return Ok(());
        }
    };
    if !tasks.supported {
        writeln!(out, "This system cannot run jobs yet (no job sandbox here).")?;
    } else if tasks.offered.is_empty() {
        writeln!(out, "This device offers no job types. Offer one with `tether tasks on archive`.")?;
    } else {
        let offered: Vec<&str> = tasks.offered.iter().map(|t| task_text(*t)).collect();
        writeln!(out, "This device offers: {}", offered.join(", "))?;
    }
    for t in &tasks.tools {
        writeln!(out, "  {}: {} ({})", t.tool.name(), safe(&t.version, false), size_text(t.bytes))?;
    }
    let grants = match c.request(&Request::Grants).await? {
        Reply::Grants(g) => g,
        r => return Err(unexpected(r)),
    };
    for (_, to, task) in grants.iter().filter(|(on, _, _)| *on == me) {
        writeln!(out, "  {} may run {} here without asking", who(&names, to), task_text(*task))?;
    }
    Ok(())
}

async fn ports_cmd<W: Write>(target: &Target, out: &mut W, action: PortsCmd) -> Result<()> {
    let mut c = target.connect().await?;
    let list = devices(&mut c).await?;
    let names = names(&list);
    let request = match action {
        PortsCmd::List => Request::Ports,
        PortsCmd::Share { port, name, to, yes } => {
            let to: Vec<DeviceId> = if to.is_empty() {
                list.iter()
                    .filter(|d| matches!(d.state, DeviceState::Connected | DeviceState::Offline))
                    .map(|d| d.id)
                    .collect()
            } else {
                to.iter().map(|t| find_device(&list, t).map(|d| d.id)).collect::<Result<_>>()?
            };
            if to.is_empty() {
                bail!("there is no other device to share it with; pair one first");
            }
            Request::PortShare { port, label: name, to, confirm: yes }
        }
        PortsCmd::Stop { port } => Request::PortStop { port },
        PortsCmd::Listen { device, port } => {
            Request::PortListen { on: find_device(&list, &device)?.id, port, enabled: true }
        }
        PortsCmd::Ignore { device, port } => {
            Request::PortListen { on: find_device(&list, &device)?.id, port, enabled: false }
        }
        PortsCmd::Reshare { port } => Request::PortReshare { port },
    };
    let ports = match c.request(&request).await? {
        Reply::Ports(p) => p,
        r => return Err(unexpected(r)),
    };
    if let Some(why) = &ports.unavailable {
        writeln!(out, "The localhost bridge is off on this computer: {}", safe(why, false))?;
    }
    let label = |l: &Option<String>| l.as_deref().map(|l| format!(" {}", safe(l, false))).unwrap_or_default();
    if ports.mine.is_empty() {
        writeln!(out, "This device shares no ports. Share one with `tether ports share 3000`.")?;
    } else {
        writeln!(out, "Shared from this device:")?;
        for p in &ports.mine {
            let to: Vec<String> = p.to.iter().map(|d| who(&names, d)).collect();
            let program = p.program.as_deref().map(|p| format!(", {}", safe(p, false))).unwrap_or_default();
            writeln!(out, "  {}{} -> {} ({} open{program})", p.port, label(&p.label), to.join(", "), p.open)?;
            if p.paused {
                writeln!(
                    out,
                    "    paused: another program took the port. `tether ports reshare {}` lets the new one through",
                    p.port
                )?;
            }
        }
    }
    for p in &ports.theirs {
        let from = who(&names, &p.on);
        let here = match (p.enabled, p.local_port) {
            (false, _) => "not listened for here".to_string(),
            (true, Some(local)) => format!("localhost:{local} here ({} open)", p.open),
            (true, None) => "not listening yet".to_string(),
        };
        writeln!(out, "  {from}'s {}{} -> {here}", p.port, label(&p.label))?;
        if let Some(note) = &p.note {
            writeln!(out, "    {}", safe(note, false))?;
        }
    }
    Ok(())
}

/// "3 days", "5 h", "12 min" until `at_ms`.
fn until(at_ms: u64, now_ms: u64) -> String {
    let s = at_ms.saturating_sub(now_ms) / 1000;
    match s {
        s if s >= 2 * 86_400 => format!("{} days", s / 86_400),
        s if s >= 3_600 => format!("{} h", s / 3_600),
        s => format!("{} min", (s / 60).max(1)),
    }
}

// --- Typed requests ---

fn unexpected(reply: Reply) -> anyhow::Error {
    anyhow!("unexpected reply from tetherd: {reply:?}")
}

async fn status(c: &mut Client) -> Result<Status> {
    match c.request(&Request::Status).await? {
        Reply::Status(s) => Ok(s),
        r => Err(unexpected(r)),
    }
}

async fn devices(c: &mut Client) -> Result<Vec<Device>> {
    match c.request(&Request::Devices).await? {
        Reply::Devices(d) => Ok(d),
        r => Err(unexpected(r)),
    }
}

// --- Formatting ---

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn state_text(state: DeviceState) -> &'static str {
    match state {
        DeviceState::ThisDevice => "this device",
        DeviceState::Connected => "connected",
        DeviceState::Offline => "offline",
        DeviceState::Revoked => "revoked",
        DeviceState::Nearby => "nearby, not paired",
    }
}

fn held_text(reason: HoldReason) -> &'static str {
    match reason {
        HoldReason::HiddenCharacters => "hides control characters",
        HoldReason::DangerousCommand => "looks like a dangerous command",
        HoldReason::MultiLineCommand => "multi-line shell command",
    }
}

fn is_member(state: DeviceState) -> bool {
    !matches!(state, DeviceState::Nearby)
}

/// Display names by device, with this device called "this device".
fn names(devices: &[Device]) -> HashMap<DeviceId, String> {
    devices
        .iter()
        .map(|d| {
            let name = match d.state {
                DeviceState::ThisDevice => "this device".to_string(),
                _ if d.name.is_empty() => short(&d.id),
                _ => preview(&d.name, 20),
            };
            (d.id, name)
        })
        .collect()
}

fn who(names: &HashMap<DeviceId, String>, id: &DeviceId) -> String {
    names.get(id).cloned().unwrap_or_else(|| short(id))
}

fn held_note(item: &HistoryItem) -> String {
    item.held.map(|r| format!("  [held: {}]", held_text(r))).unwrap_or_default()
}

// --- Commands ---

async fn status_cmd<W: Write>(target: &Target, out: &mut W) -> Result<()> {
    let mut c = target.connect().await?;
    let s = status(&mut c).await?;
    writeln!(out, "This device  {}  {}", preview(&s.name, 40), s.device.to_hex())?;
    writeln!(out, "Group        {} member(s), {} connected (root {})", s.members, s.connected, short(&s.root))?;
    writeln!(out, "Network      UDP port {}", s.port)?;
    writeln!(out, "Pairing      {}", if s.pairing_open { "open" } else { "closed" })?;
    writeln!(out, "Sync         {}", if s.paused { "paused (run `tether resume`)" } else { "on" })?;
    if s.revoked {
        writeln!(out, "This device was removed from its group and does not sync. Pair it again to rejoin.")?;
    }
    Ok(())
}

async fn devices_cmd<W: Write>(target: &Target, out: &mut W) -> Result<()> {
    let mut c = target.connect().await?;
    writeln!(out, "{:<14}{:<24}STATE", "ID", "NAME")?;
    for d in devices(&mut c).await? {
        writeln!(out, "{:<14}{:<24}{}", short(&d.id), preview(&d.name, 22), state_text(d.state))?;
    }
    Ok(())
}

async fn history_cmd<W: Write>(target: &Target, out: &mut W, limit: u32, full: bool) -> Result<()> {
    let mut c = target.connect().await?;
    let names = names(&devices(&mut c).await?);
    let now = now_ms();
    let (mut shown, mut before) = (0u32, None);
    while shown < limit {
        let want = (limit - shown).min(u32::from(MAX_HISTORY_PAGE)) as u16;
        let page = match c.request(&Request::History { before, limit: want }).await? {
            Reply::History(p) => p,
            r => return Err(unexpected(r)),
        };
        for item in &page.items {
            let (when, from) = (ago(item.at.wall_ms, now), who(&names, &item.author));
            if full {
                writeln!(out, "{when} · {from}{}", held_note(item))?;
                for line in safe(&item.text, true).lines() {
                    writeln!(out, "    {line}")?;
                }
                writeln!(out)?;
            } else {
                writeln!(out, "{when:>10}  {from:<20}  {}{}", preview(&item.text, 60), held_note(item))?;
            }
        }
        shown += page.items.len() as u32;
        match page.next {
            Some(next) if !page.items.is_empty() => before = Some(next),
            _ => break,
        }
    }
    if shown == 0 {
        writeln!(out, "No clipboard history yet.")?;
    }
    Ok(())
}

async fn watch_cmd<W: Write>(target: &Target, out: &mut W, count: Option<u32>) -> Result<()> {
    // Subscribe first, so nothing between the name lookup and the stream is missed.
    let mut events = target.connect().await?.subscribe().await?;
    let mut c = target.connect().await?;
    let mut names = names(&devices(&mut c).await?);
    let mut items = 0u32;
    if count.is_none() {
        writeln!(out, "Watching (Ctrl+C to stop)...")?;
    }
    loop {
        match events.next().await? {
            Event::Clipboard(item) => {
                if !names.contains_key(&item.author) {
                    names = self::names(&devices(&mut c).await?);
                }
                let from = who(&names, &item.author);
                writeln!(out, "copied on {from}: {}{}", preview(&item.text, 70), held_note(&item))?;
                items += 1;
                if count.is_some_and(|n| items >= n) {
                    return Ok(());
                }
            }
            Event::HistoryChanged => writeln!(out, "many items arrived; run `tether history` to see them")?,
            Event::KeptLocal { kind } => {
                writeln!(out, "kept a copied {} on this device; it was not synced", safe(&kind, false))?
            }
            Event::DevicesChanged => names = self::names(&devices(&mut c).await?),
            Event::Paused(paused) => writeln!(out, "sync {}", if paused { "paused" } else { "resumed" })?,
            Event::ItemChanged { author, deleted: true, .. } => {
                writeln!(out, "an item from {} was deleted", who(&names, &author))?
            }
            // Notes are the app's; a watcher of copies has no use for them.
            Event::ItemChanged { .. }
            | Event::NotesChanged
            | Event::NotePatch { .. }
            | Event::NoteNoop { .. }
            | Event::LowStorage { .. }
            | Event::ShelfChanged
            | Event::ShelfProgress { .. }
            | Event::JobsChanged
            | Event::JobProgress { .. }
            | Event::PortsChanged => {}
            Event::JobAsk { job, from, preset, input_name, size } => writeln!(
                out,
                "{} asks to run {} on {} ({}) here. Answer with `tether job allow {id}` (add --always to stop asking) or `tether job deny {id}`.",
                who(&names, &from),
                preset_text(preset),
                safe(&input_name, false),
                size_text(size),
                id = job_id_text(&job)
            )?,
            Event::JobEnded { job, outcome, .. } => {
                writeln!(out, "job {} ended: {}", job_id_text(&job), outcome_text(&outcome))?
            }
            Event::Received { from, held, .. } => writeln!(
                out,
                "{} sent this device an item{}",
                who(&names, &from),
                if held { "; it is held in history (it looks like a command)" } else { "; it is on the clipboard" }
            )?,
            Event::Lagged { missed } => writeln!(out, "missed {missed} events; run `tether history` to catch up")?,
        }
        out.flush()?;
    }
}

async fn pair_cmd<W: Write>(target: &Target, out: &mut W, no_wait: bool) -> Result<()> {
    let mut c = target.connect().await?;
    let members: HashSet<DeviceId> =
        devices(&mut c).await?.into_iter().filter(|d| is_member(d.state)).map(|d| d.id).collect();
    // Subscribe before opening the window, so the join cannot slip past.
    let mut events = if no_wait { None } else { Some(target.connect().await?.subscribe().await?) };
    let PairCode { code, valid_secs, attempts } = match c.request(&Request::Pair).await? {
        Reply::PairCode(p) => p,
        r => return Err(unexpected(r)),
    };
    let code = safe(&code, false);
    writeln!(out, "Pairing code: {code}")?;
    writeln!(out, "On the other device, run: tether join {code}")?;
    writeln!(out, "The code works for {} minutes or {attempts} attempts.", valid_secs / 60)?;
    let Some(events) = events.as_mut() else { return Ok(()) };
    writeln!(out, "Waiting for the other device (Ctrl+C to stop)...")?;
    out.flush()?;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(u64::from(valid_secs) + 2);
    loop {
        let event = tokio::time::timeout_at(deadline, events.next())
            .await
            .map_err(|_| anyhow!("the code expired before a device joined"))??;
        if !matches!(event, Event::DevicesChanged | Event::Lagged { .. }) {
            continue;
        }
        let now = devices(&mut c).await?;
        if let Some(d) = now.iter().find(|d| is_member(d.state) && !members.contains(&d.id)) {
            writeln!(out, "Paired with {} ({}).", preview(&d.name, 40), short(&d.id))?;
            return Ok(());
        }
        if !status(&mut c).await?.pairing_open {
            bail!("the pairing window closed before a device joined (too many wrong codes?)");
        }
    }
}

async fn rename_cmd<W: Write>(target: &Target, out: &mut W, id: &str, name: &str) -> Result<()> {
    let prefix = id.trim().to_ascii_lowercase();
    if prefix.len() < 4 {
        bail!("give at least 4 characters of the device id (see `tether devices`)");
    }
    let mut c = target.connect().await?;
    let list = devices(&mut c).await?;
    let matches: Vec<&Device> = list
        .iter()
        .filter(|d| matches!(d.state, DeviceState::ThisDevice | DeviceState::Connected | DeviceState::Offline))
        .filter(|d| d.id.to_hex().starts_with(&prefix))
        .collect();
    let device = match matches.as_slice() {
        [d] => *d,
        [] => bail!("no active device in the group starts with {}", safe(&prefix, false)),
        _ => bail!("{} matches more than one device; give more characters", safe(&prefix, false)),
    };
    match c.request(&Request::Rename { device: device.id, name: name.to_string() }).await? {
        Reply::Renamed => writeln!(out, "Renamed {} to {}.", short(&device.id), preview(name.trim(), 40))?,
        r => return Err(unexpected(r)),
    }
    Ok(())
}

async fn pause_cmd<W: Write>(target: &Target, out: &mut W, paused: bool) -> Result<()> {
    let mut c = target.connect().await?;
    match c.request(&Request::SetPaused { paused }).await? {
        Reply::Paused(true) => writeln!(out, "Sync paused. Copies stay on this device until you run `tether resume`.")?,
        Reply::Paused(false) => writeln!(out, "Sync resumed.")?,
        r => return Err(unexpected(r)),
    }
    Ok(())
}

async fn join_cmd<W: Write>(target: &Target, out: &mut W, code: String, addr: Option<SocketAddr>) -> Result<()> {
    let mut c = target.connect().await?;
    match c.request(&Request::Join { code, addr }).await? {
        Reply::Joined { device } => {
            writeln!(out, "Paired with {}; syncing.", short(&device))?;
            Ok(())
        }
        r => Err(unexpected(r)),
    }
}

async fn revoke_cmd<W: Write, R: BufRead>(
    target: &Target,
    out: &mut W,
    input: &mut R,
    id: &str,
    yes: bool,
) -> Result<()> {
    let prefix = id.trim().to_ascii_lowercase();
    if prefix.len() < 4 {
        bail!("give at least 4 characters of the device id (see `tether devices`)");
    }
    let mut c = target.connect().await?;
    let list = devices(&mut c).await?;
    let matches: Vec<&Device> =
        list.iter().filter(|d| is_member(d.state) && d.id.to_hex().starts_with(&prefix)).collect();
    let device = match matches.as_slice() {
        [] => bail!("no device in the group starts with {}", safe(&prefix, false)),
        [d] if d.state == DeviceState::ThisDevice => {
            bail!("that is this device; revoke it from another device in the group")
        }
        [d] if d.state == DeviceState::Revoked => bail!("{} is already revoked", short(&d.id)),
        [d] => *d,
        _ => bail!("{} matches more than one device; give more characters", safe(&prefix, false)),
    };
    let name = preview(&device.name, 40);
    if !yes {
        write!(
            out,
            "Revoke {name} ({})? It will be cut off from every device in the group. [y/N] ",
            short(&device.id)
        )?;
        out.flush()?;
        let mut answer = String::new();
        input.read_line(&mut answer)?;
        if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            writeln!(out, "Not revoked.")?;
            return Ok(());
        }
    }
    match c.request(&Request::Revoke { device: device.id }).await? {
        Reply::Revoked => {
            writeln!(out, "Revoked {name} ({}).", short(&device.id))?;
            Ok(())
        }
        r => Err(unexpected(r)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("tether").chain(args.iter().copied()))
    }

    #[test]
    fn arguments_parse_as_documented() {
        assert_eq!(
            parse(&["history", "-n", "5", "--full"]).unwrap().command,
            Command::History { limit: 5, full: true }
        );
        assert_eq!(parse(&["history"]).unwrap().command, Command::History { limit: 20, full: false });
        assert_eq!(parse(&["pause"]).unwrap().command, Command::Pause);
        assert_eq!(parse(&["resume"]).unwrap().command, Command::Resume);
        assert_eq!(
            parse(&["rename", "abcd", "Work laptop"]).unwrap().command,
            Command::Rename { id: "abcd".into(), name: "Work laptop".into() }
        );
        assert_eq!(parse(&["revoke", "abcd", "-y"]).unwrap().command, Command::Revoke { id: "abcd".into(), yes: true });
        assert_eq!(
            parse(&["join", "123456", "192.168.1.20:5000"]).unwrap().command,
            Command::Join { code: "123456".into(), addr: Some("192.168.1.20:5000".parse().unwrap()) }
        );
        let cli = parse(&["status", "--profile", "left"]).unwrap();
        assert_eq!((cli.profile.as_str(), cli.command), ("left", Command::Status));
    }

    #[test]
    fn job_commands_and_presets_parse() {
        assert_eq!(
            parse(&["job", "run", "abcd1234-3", "jpeg:1920", "--on", "beef", "--wait"]).unwrap().command,
            Command::Job {
                action: Some(JobCmd::Run {
                    item: "abcd1234-3".into(),
                    preset: "jpeg:1920".into(),
                    on: Some("beef".into()),
                    wait: true
                })
            }
        );
        assert_eq!(parse(&["job"]).unwrap().command, Command::Job { action: None });
        assert_eq!(
            parse(&["tasks", "on", "archive"]).unwrap().command,
            Command::Tasks { action: Some(TasksCmd::On { task: "archive".into() }) }
        );
        // Every preset has one name, and it reads back as itself.
        let mut names = HashSet::new();
        for preset in Preset::all() {
            let name = preset_text(preset);
            assert!(names.insert(name.clone()), "two presets are called {name}");
            assert_eq!(parse_preset(&name).unwrap(), preset);
        }
        assert_eq!(parse_preset("ZIP").unwrap(), Preset::ArchiveZip);
        assert!(parse_preset("rm -rf").is_err());
        assert_eq!(parse_task("Images").unwrap(), TaskKind::Images);
        assert!(parse_task("shell").is_err());
    }

    #[test]
    fn bad_arguments_are_refused() {
        assert!(parse(&["history", "-n", "0"]).is_err());
        assert!(parse(&["join", "123456", "not-an-address"]).is_err());
        assert!(parse(&["watch", "--count", "0"]).is_err());
        assert!(parse(&["revoke"]).is_err());
        assert!(parse(&[]).is_err());
    }
}
