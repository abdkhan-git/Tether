//! Compute (F8), the daemon side. Design and threat model:
//! docs/compute-design.md.
//!
//! Requests, permissions and outcomes are signed operations in the log
//! (`OpLog::jobs`, `OpLog::grants`, `OpLog::job_check`); this module acts on
//! them:
//!
//! - **As a worker:** each request addressed here is checked, then queued,
//!   asked about (this device's user answers over the local control channel
//!   only: allow once, always allow, deny; no answer in 10 minutes is a
//!   refusal), or refused. A job is recorded as started in the sealed store
//!   *before* it runs, so after a crash it is ended as interrupted, never run
//!   twice. Running it: the input comes from the shelf (fetched like any item),
//!   is written into a fresh job folder, and a copy of this program runs
//!   `tetherd job <preset>` in the sandbox (`tether_os::sandbox`) with the job
//!   type's limits. The result goes on the shelf and a signed `JobEnd` names it.
//! - **As a requester:** a finished job's result is fetched at once (any
//!   size, within the shelf's quota), and an interrupted one is asked for
//!   again, of the best device, at most twice.
//! - **Progress** goes to connected devices as datagrams (`Datagram::Jobs`),
//!   never into the log.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use tether_core::compute::{
    choose, Candidate, Capability, Choice, Edge, FailCode, ImageFormat, JobInfo, JobRef, JobState, JobStatus, Need,
    Outcome, Permission, Phase, Preset, RefuseCode, TaskKind, Tool, DEFAULT_JOB_TTL_MS, MAX_JOB_STATUSES,
};
use tether_core::pulse::{Datagram, Liveness};
use tether_core::shelf::{safe_name, safe_path, ShelfKind, ShelfRef};
use tether_core::{DeviceId, Op, OpKind, ShelfItem, StartCheck};
use tether_ipc::{Event, JobAnswer, JobEntry, ShelfId, Tasks, TransferState, MAX_JOBS};
use tether_os::sandbox::{self, Ended, Kill, Limits, Spec};
use tracing::{info, warn};

use crate::ctx::{Ctx, State};
use crate::net;

/// Jobs running at once on this device.
const MAX_RUNNING: usize = 1;
/// Jobs waiting here (queued or being asked about), in all and per requester.
const MAX_WAITING: usize = 32;
const MAX_WAITING_PER_DEVICE: usize = 8;
/// A request nobody answers is refused after this long.
const ASK_LIMIT: Duration = Duration::from_secs(600);
/// The loop looks again at least this often (timeouts, freshness).
const TICK: Duration = Duration::from_secs(2);
/// Progress goes out at most this often.
const STATUS_EVERY: Duration = Duration::from_millis(500);
/// A job whose input has not moved for this long fails.
const INPUT_STALL: Duration = Duration::from_secs(300);
/// An interrupted job is asked for again at most this many times.
const MAX_RETRIES: u8 = 2;
/// The copy of this program the sandbox runs.
#[cfg(windows)]
const TOOL_NAME: &str = "tetherd-job.exe";
#[cfg(not(windows))]
const TOOL_NAME: &str = "tetherd-job";

/// Where jobs run and where their tools are kept.
#[derive(Debug, Clone)]
pub struct JobDirs {
    pub tools: PathBuf,
    pub work: PathBuf,
}

struct Running {
    phase: Phase,
    permille: u16,
    cancel: Arc<AtomicBool>,
}

/// What survives a restart: the job types offered, and the jobs started here.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Saved {
    offers: BTreeSet<TaskKind>,
    started: BTreeSet<JobRef>,
    /// External tools turned on here (milestone 5).
    tools: crate::tools::Tools,
}

/// What milestones 3 and 4 saved, before tools: still read, so the jobs
/// started then are not forgotten on upgrade (they must never run twice).
#[derive(Debug, Default, Deserialize)]
struct SavedV1 {
    offers: BTreeSet<TaskKind>,
    started: BTreeSet<JobRef>,
}

#[derive(Default)]
pub struct JobsState {
    offers: BTreeSet<TaskKind>,
    started: BTreeSet<JobRef>,
    asking: BTreeMap<JobRef, Instant>,
    allowed_once: BTreeSet<JobRef>,
    queue: VecDeque<JobRef>,
    running: BTreeMap<JobRef, Running>,
    /// Requester side: ended jobs already dealt with (told, fetched, retried).
    seen_ended: BTreeSet<JobRef>,
    /// Requester side: how many times a job's request has been repeated.
    attempts: BTreeMap<JobRef, u8>,
    pub dirs: Option<JobDirs>,
    /// The sandbox's name (one per profile).
    pub container: String,
    /// The tool's copy, once made this run.
    tool: Option<PathBuf>,
    /// External tools turned on here (ffmpeg, whisper).
    tools: crate::tools::Tools,
}

/// The sandbox name for a profile: letters and digits only, dot-separated.
pub fn container_for(profile: &str) -> String {
    let clean: String = profile.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '.' }).collect();
    format!("Tether.Compute.{clean}")
}

/// What a job type may use on this device.
struct TaskLimits {
    input: u64,
    memory: u64,
    time: Duration,
}

fn task_limits(task: TaskKind) -> TaskLimits {
    const GB: u64 = 1_000_000_000;
    const GIB: u64 = 1 << 30;
    let hour = Duration::from_secs(3600);
    match task {
        TaskKind::Archive => TaskLimits { input: 20 * GB, memory: GIB, time: hour },
        TaskKind::Images => TaskLimits { input: 2 * GB, memory: 2 * GIB, time: hour },
        TaskKind::Video => TaskLimits { input: 20 * GB, memory: 4 * GIB, time: 6 * hour },
        TaskKind::Transcribe => TaskLimits { input: 4 * GB, memory: 8 * GIB, time: 4 * hour },
    }
}

/// Room the job folder may take: the input's copy plus the most output the
/// job type makes (docs/compute-design.md, "Limits").
fn disk_for(task: TaskKind, input: u64) -> u64 {
    const MIB: u64 = 1 << 20;
    let output = match task {
        TaskKind::Archive => input.saturating_add(input / 100).saturating_add(64 * MIB),
        TaskKind::Images => 2 << 30,
        TaskKind::Video => input.saturating_mul(2).min(40_000_000_000),
        // The 16 kHz WAV (about 115 MB an hour; 4 h at most) and the transcript.
        TaskKind::Transcribe => 600 * MIB,
    };
    input.saturating_add(output).saturating_add(16 * MIB)
}

/// A generous guess at the result's size, for choosing a device.
fn output_guess(task: TaskKind, input: u64) -> u64 {
    match task {
        TaskKind::Archive | TaskKind::Video => input,
        TaskKind::Images => input.min(2 << 30),
        TaskKind::Transcribe => 64 << 20,
    }
}

/// The result's name on the shelf: from the input's, rebuilt safe.
fn output_name(input: &str, kind: ShelfKind, preset: Preset, folder: bool) -> String {
    let stem = match (kind, input.rfind('.')) {
        (ShelfKind::File, Some(i)) if i > 0 => &input[..i],
        _ => input,
    };
    let stem = if stem.is_empty() { "result" } else { stem };
    let name = match preset {
        Preset::ArchiveZip => format!("{stem}.zip"),
        Preset::ArchiveTarZst => format!("{stem}.tar.zst"),
        Preset::Image { format, edge } => {
            let label = match edge {
                Edge::Px1920 => "1920",
                Edge::Px3840 => "3840",
                Edge::Unchanged => "converted",
            };
            let ext = match format {
                ImageFormat::Jpeg => "jpg",
                ImageFormat::Png => "png",
                ImageFormat::WebP => "webp",
            };
            if folder {
                format!("{stem} ({label})")
            } else {
                format!("{stem} ({label}).{ext}")
            }
        }
        Preset::VideoH264_1080p => format!("{stem} (1080p).mp4"),
        Preset::VideoH264_720p => format!("{stem} (720p).mp4"),
        Preset::VideoH265 => format!("{stem} (H.265).mp4"),
        Preset::VideoAudioM4a => format!("{stem}.m4a"),
        Preset::TranscribeText => format!("{stem}.txt"),
        Preset::TranscribeSrt => format!("{stem}.srt"),
        Preset::TranscribeVtt => format!("{stem}.vtt"),
    };
    safe_name(&name)
}

/// The folder a job runs in: named by its reference, never by a peer's text.
fn job_folder(work: &Path, job: JobRef) -> PathBuf {
    work.join(format!("{}-{}", &job.device.to_hex()[..16], job.seq))
}

fn parse_progress(line: &str) -> Option<u16> {
    line.strip_prefix("progress ")?.trim().parse::<u16>().ok().filter(|p| *p <= 1000)
}

/// How the sandbox's report becomes an outcome (before the result is taken).
fn ended_outcome(ended: Ended) -> Option<Outcome> {
    Some(match ended {
        Ended::Exited(0) => return None,
        Ended::Exited(code) if code == tether_job::EXIT_BAD_INPUT as u32 => Outcome::Failed(FailCode::BadInput),
        Ended::Exited(_) => Outcome::Failed(FailCode::ToolFailed),
        Ended::Killed(Kill::Time) => Outcome::Failed(FailCode::TimeLimit),
        Ended::Killed(Kill::Memory) => Outcome::Failed(FailCode::MemoryLimit),
        Ended::Killed(Kill::Disk) => Outcome::Failed(FailCode::DiskLimit),
        Ended::Killed(Kill::ChildProcess) => Outcome::Failed(FailCode::ToolFailed),
        Ended::Killed(Kill::Cancelled) => Outcome::Cancelled,
    })
}

/// What one pass of the loop decided, carried out after the lock is released.
#[derive(Default)]
struct Plan {
    ends: Vec<(JobRef, Outcome)>,
    events: Vec<Event>,
    start: Vec<JobInfo>,
    fetch: Vec<ShelfRef>,
    retry: Vec<JobInfo>,
    save: bool,
}

impl Ctx {
    /// Load what was saved; unreadable means nothing offered and nothing started.
    pub fn load_jobs(&self, bytes: &[u8]) {
        let saved = postcard::from_bytes::<Saved>(bytes).ok().or_else(|| {
            let old = postcard::from_bytes::<SavedV1>(bytes).ok()?;
            Some(Saved { offers: old.offers, started: old.started, tools: Default::default() })
        });
        if let Some(saved) = saved {
            let mut s = self.lock();
            s.jobs.offers = saved.offers;
            s.jobs.started = saved.started;
            s.jobs.tools = saved.tools;
        }
    }

    /// At start: jobs that ended before now were dealt with by an earlier run.
    pub fn jobs_seen_existing(&self) {
        let mut s = self.lock();
        let me = s.log.me();
        let ended: Vec<JobRef> = s
            .log
            .jobs()
            .into_values()
            .filter(|j| j.job.device == me && !matches!(j.state, JobState::Open { .. }))
            .map(|j| j.job)
            .collect();
        s.jobs.seen_ended.extend(ended);
    }

    fn save_jobs(s: &mut State) {
        let saved =
            Saved { offers: s.jobs.offers.clone(), started: s.jobs.started.clone(), tools: s.jobs.tools.clone() };
        let bytes = postcard::to_stdvec(&saved).unwrap_or_default();
        Ctx::save_jobs_bytes(s, &bytes);
    }

    /// Something about jobs changed: the loop looks again, the app refreshes.
    pub fn jobs_changed(&self) {
        self.jobs_wake.notify_one();
        self.emit(Event::JobsChanged);
    }

    /// The job types to tell other devices about (none without a sandbox).
    pub fn offers(&self) -> Vec<TaskKind> {
        offered(&self.lock())
    }

    pub fn tasks(&self) -> Tasks {
        let tools = self
            .lock()
            .jobs
            .tools
            .iter()
            .map(|(tool, info)| tether_ipc::ToolEntry { tool: *tool, version: info.version.clone(), bytes: info.bytes })
            .collect();
        Tasks { supported: sandbox::supported(), offered: self.offers(), tools }
    }

    /// Turn on an external tool (see `tools::install`). Blocking: it copies
    /// and hashes the program, and runs it once in the sandbox. Only this
    /// device's user asks (the local control channel).
    pub fn tool_set(&self, tool: Tool, path: Option<&str>, model: Option<&str>) -> Result<Tasks> {
        if !sandbox::supported() {
            bail!("this system cannot run jobs safely yet (no job sandbox here)");
        }
        let local = |p: &str| -> Result<PathBuf> {
            let path = PathBuf::from(p);
            if p.len() > 32 << 10 || !path.is_absolute() {
                bail!("give the full path of the file");
            }
            Ok(path)
        };
        let program = match path {
            Some(p) => local(p)?,
            None => crate::tools::find(tool)
                .ok_or_else(|| anyhow!("{} was not found on this computer; give its path", tool.name()))?,
        };
        let model = model.map(local).transpose()?;
        let (dirs, container) = {
            let s = self.lock();
            (s.jobs.dirs.clone().ok_or_else(|| anyhow!("no job folder on this device"))?, s.jobs.container.clone())
        };
        let info = crate::tools::install(tool, &program, model.as_deref(), &dirs.tools, &dirs.work, &container)?;
        info!(tool = tool.name(), version = %info.version, files = info.files.len(), bytes = info.bytes, "turned a tool on");
        {
            let mut s = self.lock();
            s.jobs.tools.insert(tool, info);
            Self::save_jobs(&mut s);
        }
        self.jobs_changed();
        Ok(self.tasks())
    }

    /// Offer a job type here, or stop. Only this device's user can (the local
    /// control channel); it is the "defined locally" step of `tasks.run`.
    pub fn task_offer(&self, task: TaskKind, offered: bool) -> Result<Tasks> {
        if offered && !sandbox::supported() {
            bail!("this system cannot run jobs safely yet (no job sandbox here)");
        }
        if offered {
            let s = self.lock();
            if let Some(missing) = task.tools().iter().find(|t| !s.jobs.tools.contains_key(t)) {
                bail!("{} jobs need {}: turn it on first", task.name(), missing.name());
            }
        }
        {
            let mut s = self.lock();
            if offered {
                s.jobs.offers.insert(task);
            } else {
                s.jobs.offers.remove(&task);
            }
            Self::save_jobs(&mut s);
        }
        self.jobs_changed();
        Ok(self.tasks())
    }

    /// Every "always allow" in force.
    pub fn grants_list(&self) -> Vec<(DeviceId, DeviceId, TaskKind)> {
        let s = self.lock();
        s.log
            .grants()
            .into_iter()
            .filter_map(|(on, to, cap)| match cap {
                Capability::TasksRun(task) => Some((on, to, task)),
                Capability::PortsConnect(_) | Capability::FilesRead(_) | Capability::InputControl => None,
            })
            .collect()
    }

    /// Let `to` run `task` here without asking, or take that back.
    pub fn grant_set(&self, to: DeviceId, task: TaskKind, allowed: bool) -> Result<Op> {
        let now = self.clock.now_ms();
        let op = {
            let mut s = self.lock();
            if s.log.is_revoked() {
                bail!("this device was removed from its group");
            }
            if to == s.log.me() {
                bail!("this device's own jobs need no permission");
            }
            if !s.log.trust().is_active(to) {
                bail!("that device is not an active member");
            }
            let op = s
                .log
                .append_local(OpKind::Grant { to, cap: Capability::TasksRun(task), allowed }, now)
                .map_err(|e| anyhow!("{e:?}"))?;
            Ctx::persist_all(&mut s, std::slice::from_ref(&op));
            op
        };
        self.jobs_changed();
        Ok(op)
    }

    /// Sign one job operation, store it, and wake the loop.
    fn job_op(&self, kind: OpKind) -> Result<Op> {
        let now = self.clock.now_ms();
        let op = {
            let mut s = self.lock();
            if s.log.is_revoked() {
                bail!("this device was removed from its group");
            }
            let op = s.log.append_local(kind, now).map_err(|e| anyhow!("{e:?}"))?;
            Ctx::persist_all(&mut s, std::slice::from_ref(&op));
            op
        };
        self.jobs_changed();
        Ok(op)
    }

    /// Jobs this device asked for or works on, newest first.
    pub fn jobs_list(&self) -> Vec<JobEntry> {
        let now = self.clock.now_ms();
        let s = self.lock();
        let me = s.log.me();
        let shelf: BTreeMap<ShelfRef, String> = s.log.shelf(now).into_iter().map(|i| (i.item, i.name)).collect();
        let remote = crate::pulse::job_statuses(&s);
        let local = local_statuses(&s);
        let mut jobs: Vec<JobEntry> = s
            .log
            .jobs()
            .into_values()
            .filter(|j| j.job.device == me || j.worker == me)
            .map(|j| {
                let status = if j.worker == me {
                    local.iter().find(|st| st.job == j.job).copied()
                } else {
                    remote.get(&j.worker).and_then(|list| list.iter().find(|st| st.job == j.job)).copied()
                };
                JobEntry {
                    job: j.job,
                    worker: j.worker,
                    preset: j.preset,
                    input: ShelfId { author: j.input.device, seq: j.input.seq },
                    input_name: shelf.get(&j.input).cloned(),
                    submitted: j.submitted,
                    state: j.state,
                    status,
                    asking_here: s.jobs.asking.contains_key(&j.job),
                }
            })
            .collect();
        jobs.sort_by_key(|j| std::cmp::Reverse((j.submitted, j.job.device)));
        jobs.truncate(MAX_JOBS);
        jobs
    }

    /// The devices that could run `preset` on `item`, best first.
    pub fn job_choices(&self, item: ShelfId, preset: Preset) -> Result<Vec<Choice>> {
        let item = self.shelf_item(item)?;
        let have = self.shelf.have(&item);
        let s = self.lock();
        let task = preset.task();
        let need = Need { task, input_bytes: item.size, output_bytes: output_guess(task, item.size) };
        Ok(choose(&need, &candidates(&s, &item, task, have)))
    }

    /// Ask a device to run `preset` on shelf item `item`. Returns the job,
    /// its worker, and the operation to broadcast.
    pub fn job_submit(
        &self,
        item: ShelfId,
        preset: Preset,
        worker: Option<DeviceId>,
    ) -> Result<(JobRef, DeviceId, Op)> {
        let shelf_item = self.shelf_item(item)?;
        let worker = match worker {
            Some(w) => {
                let s = self.lock();
                if w != s.log.me() && !s.log.trust().is_active(w) {
                    bail!("that device is not an active member");
                }
                w
            }
            None => self
                .job_choices(item, preset)?
                .first()
                .map(|c| c.device)
                .ok_or_else(|| anyhow!("no device that offers this job type is online"))?,
        };
        let input = shelf_item.item;
        let op = self.job_op(OpKind::JobSubmit { preset, input, worker, ttl_ms: DEFAULT_JOB_TTL_MS })?;
        info!(seq = op.seq, %worker, ?preset, "asked for a job");
        Ok((JobRef { device: op.device, seq: op.seq }, worker, op))
    }

    /// Stop a job. One this device asked for: a signed cancel every device
    /// sees. One running or waiting here: this device's own say, ended at once.
    pub fn job_cancel(&self, job: JobRef) -> Result<Option<Op>> {
        let (mine, here, open) = {
            let s = self.lock();
            let me = s.log.me();
            let info = s.log.jobs().remove(&job).ok_or_else(|| anyhow!("there is no such job"))?;
            (job.device == me, info.worker == me, matches!(info.state, JobState::Open { .. }))
        };
        if !open {
            bail!("that job has already ended");
        }
        if here {
            let flagged = {
                let mut s = self.lock();
                s.jobs.queue.retain(|j| *j != job);
                s.jobs.asking.remove(&job);
                s.jobs.running.get(&job).map(|r| r.cancel.store(true, Ordering::Relaxed)).is_some()
            };
            if flagged {
                return Ok(None); // the running job ends itself, as cancelled
            }
            return self.job_op(OpKind::JobEnd { job, outcome: Outcome::Cancelled }).map(Some);
        }
        if mine {
            return self.job_op(OpKind::JobCancel { job }).map(Some);
        }
        bail!("only the device that asked for a job, or the one running it, can stop it")
    }

    /// This device's user answers a request to run a job here.
    pub fn job_answer(&self, job: JobRef, answer: JobAnswer) -> Result<Vec<Op>> {
        let info = {
            let mut s = self.lock();
            if s.jobs.asking.remove(&job).is_none() {
                bail!("that job is not waiting for an answer here");
            }
            s.log.jobs().remove(&job).ok_or_else(|| anyhow!("there is no such job"))?
        };
        let ops = match answer {
            JobAnswer::Deny => {
                vec![self.job_op(OpKind::JobEnd { job, outcome: Outcome::Refused(RefuseCode::Denied) })?]
            }
            JobAnswer::Once => {
                self.lock().jobs.allowed_once.insert(job);
                Vec::new()
            }
            JobAnswer::Always => {
                self.lock().jobs.allowed_once.insert(job);
                vec![self.grant_set(job.device, info.task(), true)?]
            }
        };
        self.jobs_changed();
        Ok(ops)
    }

    fn set_job_phase(&self, job: JobRef, phase: Phase, permille: u16) {
        if let Some(r) = self.lock().jobs.running.get_mut(&job) {
            r.phase = phase;
            r.permille = permille.min(1000);
        }
    }

    /// Decide what to do now (see [`Plan`]). No waiting, nothing sent.
    fn jobs_plan(&self) -> Plan {
        let now_ms = self.clock.now_ms();
        let mut plan = Plan::default();
        let mut s = self.lock();
        let me = s.log.me();
        if s.log.is_revoked() {
            return plan;
        }
        let jobs = s.log.jobs();
        let shelf: BTreeMap<ShelfRef, ShelfItem> = s.log.shelf(now_ms).into_iter().map(|i| (i.item, i)).collect();
        let supported = sandbox::supported();

        for info in jobs.values() {
            // The requester's side.
            if info.job.device == me {
                if let JobState::Ended(outcome) = info.state {
                    if s.jobs.seen_ended.insert(info.job) {
                        plan.events.push(Event::JobEnded { job: info.job, worker: info.worker, outcome });
                        match outcome {
                            Outcome::Done { output } => plan.fetch.push(output),
                            Outcome::Failed(code) if code.retryable() => {
                                let tries = s.jobs.attempts.get(&info.job).copied().unwrap_or(0);
                                if tries < MAX_RETRIES {
                                    plan.retry.push(*info);
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            if info.worker != me {
                continue;
            }
            // The worker's side.
            let job = info.job;
            if !matches!(info.state, JobState::Open { .. }) {
                s.jobs.asking.remove(&job);
                s.jobs.queue.retain(|j| *j != job);
                continue;
            }
            if s.jobs.started.contains(&job) {
                match s.jobs.running.get(&job) {
                    Some(r) => {
                        if info.state == (JobState::Open { cancel_requested: true }) {
                            r.cancel.store(true, Ordering::Relaxed);
                        }
                    }
                    // Started by an earlier run of this daemon, which stopped.
                    None => plan.ends.push((job, Outcome::Failed(FailCode::Interrupted))),
                }
                continue;
            }
            let refuse = |plan: &mut Plan, code| plan.ends.push((job, Outcome::Refused(code)));
            match s.log.job_check(job, now_ms) {
                StartCheck::NotMine | StartCheck::Ended => {}
                StartCheck::Cancel => {
                    s.jobs.asking.remove(&job);
                    s.jobs.queue.retain(|j| *j != job);
                    plan.ends.push((job, Outcome::Cancelled));
                }
                StartCheck::Refuse(code) => {
                    s.jobs.asking.remove(&job);
                    s.jobs.queue.retain(|j| *j != job);
                    refuse(&mut plan, code);
                }
                StartCheck::Run(permission) => {
                    let task = info.task();
                    let size = shelf.get(&info.input).map_or(0, |i| i.size);
                    if !supported || !s.jobs.offers.contains(&task) {
                        refuse(&mut plan, RefuseCode::NotOffered);
                        continue;
                    }
                    if size > task_limits(task).input {
                        refuse(&mut plan, RefuseCode::TooLarge);
                        continue;
                    }
                    if s.jobs.queue.contains(&job) {
                        continue;
                    }
                    let waiting = s.jobs.queue.len() + s.jobs.asking.len();
                    let from_it =
                        s.jobs.queue.iter().chain(s.jobs.asking.keys()).filter(|j| j.device == job.device).count();
                    let asked_already = s.jobs.asking.contains_key(&job);
                    if !asked_already && (waiting >= MAX_WAITING || from_it >= MAX_WAITING_PER_DEVICE) {
                        refuse(&mut plan, RefuseCode::Busy);
                        continue;
                    }
                    let allowed = permission != Permission::Ask || s.jobs.allowed_once.contains(&job);
                    if allowed {
                        s.jobs.asking.remove(&job);
                        s.jobs.queue.push_back(job);
                    } else if let Some(since) = s.jobs.asking.get(&job) {
                        if since.elapsed() >= ASK_LIMIT {
                            s.jobs.asking.remove(&job);
                            refuse(&mut plan, RefuseCode::NoAnswer);
                        }
                    } else {
                        s.jobs.asking.insert(job, Instant::now());
                        let item = shelf.get(&info.input);
                        plan.events.push(Event::JobAsk {
                            job,
                            from: job.device,
                            preset: info.preset,
                            input_name: item.map(|i| i.name.clone()).unwrap_or_default(),
                            size: item.map_or(0, |i| i.size),
                        });
                    }
                }
            }
        }

        // Start what fits, recording each start before it runs.
        while s.jobs.running.len() < MAX_RUNNING {
            let Some(job) = s.jobs.queue.pop_front() else { break };
            let Some(info) = jobs.get(&job) else { continue };
            s.jobs.started.insert(job);
            s.jobs.allowed_once.remove(&job);
            let cancel = Arc::new(AtomicBool::new(false));
            s.jobs.running.insert(job, Running { phase: Phase::Fetching, permille: 0, cancel });
            plan.start.push(*info);
            plan.save = true;
        }
        if plan.save {
            Self::save_jobs(&mut s);
        }
        plan
    }

    /// Carry out a plan.
    async fn jobs_act(&self, plan: Plan) {
        for (job, outcome) in plan.ends {
            match self.job_op(OpKind::JobEnd { job, outcome }) {
                Ok(op) => {
                    info!(seq = job.seq, ?outcome, "ended a job");
                    net::broadcast(self, op);
                }
                Err(e) => warn!(error = %e, "could not end a job"),
            }
        }
        for event in plan.events {
            self.emit(event);
        }
        for output in plan.fetch {
            let size =
                self.lock().log.shelf(self.clock.now_ms()).into_iter().find(|i| i.item == output).map(|i| i.size);
            if let Some(size) = size {
                crate::shelf::start_transfer(self, output.root, size);
            }
        }
        for old in plan.retry {
            self.retry(old);
        }
        for info in plan.start {
            let ctx = self.clone();
            tokio::spawn(async move { run_job(ctx, info).await });
        }
    }

    /// Ask again for a job that was interrupted: of the best device now, or
    /// the same one if no other offers it.
    fn retry(&self, old: JobInfo) {
        let tries = self.lock().jobs.attempts.get(&old.job).copied().unwrap_or(0);
        let item = ShelfId { author: old.input.device, seq: old.input.seq };
        let worker =
            self.job_choices(item, old.preset).ok().and_then(|c| c.first().map(|c| c.device)).unwrap_or(old.worker);
        match self.job_submit(item, old.preset, Some(worker)) {
            Ok((job, worker, op)) => {
                self.lock().jobs.attempts.insert(job, tries + 1);
                info!(seq = job.seq, %worker, "asked again for an interrupted job");
                net::broadcast(self, op);
            }
            Err(e) => warn!(error = %e, "could not ask again for an interrupted job"),
        }
    }

    /// The copy of this program the sandbox runs, made once per run of the
    /// daemon (and again if this program changed since).
    fn job_tool(&self) -> Result<PathBuf> {
        let (dirs, known) = {
            let s = self.lock();
            (s.jobs.dirs.clone().ok_or_else(|| anyhow!("no job folder on this device"))?, s.jobs.tool.clone())
        };
        if let Some(tool) = known.filter(|t| t.exists()) {
            return Ok(tool);
        }
        let me = std::env::current_exe().context("finding this program")?;
        let tool = dirs.tools.join(TOOL_NAME);
        let same = std::fs::read(&tool).ok().map(|b| blake3::hash(&b))
            == Some(blake3::hash(&std::fs::read(&me).context("reading this program")?));
        if !same {
            std::fs::create_dir_all(&dirs.tools)?;
            let tmp = dirs.tools.join(format!(".{TOOL_NAME}.{:08x}", getrandom::u32().unwrap_or(0)));
            std::fs::copy(&me, &tmp).context("copying the job tool")?;
            std::fs::rename(&tmp, &tool).context("putting the job tool in place")?;
        }
        self.lock().jobs.tool = Some(tool.clone());
        Ok(tool)
    }
}

/// The job types to tell other devices about, from state already locked.
pub(crate) fn offered(s: &State) -> Vec<TaskKind> {
    if sandbox::supported() {
        s.jobs.offers.iter().copied().collect()
    } else {
        Vec::new()
    }
}

/// Jobs running, queued or being asked about here.
pub(crate) fn local_count(s: &State) -> u32 {
    (s.jobs.running.len() + s.jobs.queue.len() + s.jobs.asking.len()) as u32
}

/// This device's jobs, as it reports them: running first, then waiting.
fn local_statuses(s: &State) -> Vec<JobStatus> {
    let running = s.jobs.running.iter().map(|(job, r)| JobStatus { job: *job, phase: r.phase, permille: r.permille });
    let queued = s.jobs.queue.iter().map(|job| JobStatus { job: *job, phase: Phase::Queued, permille: 0 });
    let asking = s.jobs.asking.keys().map(|job| JobStatus { job: *job, phase: Phase::Asking, permille: 0 });
    running.chain(queued).chain(asking).take(MAX_JOB_STATUSES).collect()
}

/// Every device the picker may consider, from Pulse and the log.
fn candidates(s: &State, item: &ShelfItem, task: TaskKind, have_here: u64) -> Vec<Candidate> {
    let me = s.log.me();
    let grants = s.log.grants();
    let mut out = Vec::new();
    if let Some(h) = crate::pulse::local_health(s) {
        out.push(Candidate {
            device: me,
            live: true,
            offers: sandbox::supported() && s.jobs.offers.contains(&task),
            permission: Permission::Own,
            cpus: h.cpus,
            cpu_permille: h.cpu_permille,
            battery: h.battery.map(|b| (b.percent, b.charging)),
            disk_free: h.disk_free,
            lacks_bytes: item.size.saturating_sub(have_here),
            queue: (s.jobs.queue.len() + s.jobs.running.len()) as u32,
        });
    }
    for view in crate::pulse::peer_views(s) {
        if !s.peers.contains_key(&view.device) || !s.log.trust().is_active(view.device) {
            continue;
        }
        let Some(h) = view.health else { continue };
        let granted = grants.contains(&(view.device, me, Capability::TasksRun(task)));
        out.push(Candidate {
            device: view.device,
            live: view.liveness == Some(Liveness::Live),
            offers: view.offers.contains(&task),
            permission: if granted { Permission::Granted } else { Permission::Ask },
            cpus: h.cpus,
            cpu_permille: h.cpu_permille,
            battery: h.battery.map(|b| (b.percent, b.charging)),
            disk_free: h.disk_free,
            lacks_bytes: if item.item.device == view.device { 0 } else { item.size },
            queue: view.jobs as u32,
        });
    }
    out
}

/// Wait until `item`'s bytes are all here (fetching them if need be).
async fn fetch_input(ctx: &Ctx, job: JobRef, item: &ShelfItem, cancel: &AtomicBool) -> Result<(), Outcome> {
    if item.text.is_some() {
        return Ok(());
    }
    let mut last_have = 0u64;
    let mut moved = Instant::now();
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(Outcome::Cancelled);
        }
        if ctx.shelf.complete(item) {
            return Ok(());
        }
        let state = crate::shelf::transfer_state(ctx, item.item.root);
        match state {
            Some((_, _, TransferState::Failed(why))) => {
                warn!(%why, "a job's input could not be fetched");
                return Err(Outcome::Failed(FailCode::InputUnavailable));
            }
            Some((have, total, _)) => {
                if have != last_have {
                    (last_have, moved) = (have, Instant::now());
                }
                let permille = (have.min(total) * 1000).checked_div(total).unwrap_or(0) as u16;
                ctx.set_job_phase(job, Phase::Fetching, permille);
            }
            None => crate::shelf::start_transfer(ctx, item.item.root, item.size),
        }
        if moved.elapsed() > INPUT_STALL {
            return Err(Outcome::Failed(FailCode::InputUnavailable));
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// Run one job, from fetching its input to signing how it ended.
async fn run_job(ctx: Ctx, info: JobInfo) {
    let job = info.job;
    let cancel = ctx.lock().jobs.running.get(&job).map(|r| r.cancel.clone()).unwrap_or_default();
    let folder = ctx.lock().jobs.dirs.as_ref().map(|d| job_folder(&d.work, job));
    let outcome = execute(&ctx, &info, &cancel).await;
    info!(seq = job.seq, ?outcome, "a job ended");
    // The folder holds the input unencrypted: it goes before anyone hears the
    // job is over (found by the end-to-end test, which looked straight after).
    // Whatever cannot be removed now goes when the daemon next starts.
    if let Some(folder) = folder {
        let removed = tokio::task::spawn_blocking(move || match std::fs::remove_dir_all(&folder) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        })
        .await;
        if !matches!(removed, Ok(Ok(()))) {
            warn!(seq = job.seq, "could not remove a job's folder; it goes when the daemon next starts");
        }
    }
    match ctx.job_op(OpKind::JobEnd { job, outcome }) {
        Ok(op) => net::broadcast(&ctx, op),
        Err(e) => warn!(error = %e, "could not sign how a job ended"),
    }
    ctx.lock().jobs.running.remove(&job);
    ctx.jobs_changed();
}

async fn execute(ctx: &Ctx, info: &JobInfo, cancel: &Arc<AtomicBool>) -> Outcome {
    let job = info.job;
    let task = info.task();
    let Ok(item) = ctx.shelf_item(ShelfId { author: info.input.device, seq: info.input.seq }) else {
        return Outcome::Failed(FailCode::InputUnavailable);
    };
    if let Err(outcome) = fetch_input(ctx, job, &item, cancel).await {
        return outcome;
    }
    let Some(dirs) = ctx.lock().jobs.dirs.clone() else {
        warn!("no job folder on this device");
        return Outcome::Failed(FailCode::ToolFailed);
    };
    let limits = task_limits(task);
    let disk = disk_for(task, item.size);
    if let Some((free, _)) = tether_os::health::disk_space(&dirs.work) {
        if free < disk.saturating_add(crate::shelf::KEEP_FREE) {
            warn!(free, needs = disk, "not enough disk for a job");
            return Outcome::Failed(FailCode::DiskLimit);
        }
    }

    let preparing = Instant::now();
    // The job folder, the input in it, and the tool.
    let folder = job_folder(&dirs.work, job);
    let prepared = {
        let (c, folder, item) = (ctx.clone(), folder.clone(), item.clone());
        tokio::task::spawn_blocking(move || prepare(&c, &folder, &item)).await
    };
    match prepared {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            warn!(error = %e, "could not prepare a job");
            return Outcome::Failed(FailCode::InputUnavailable);
        }
        Err(e) => {
            warn!(error = %e, "could not prepare a job");
            return Outcome::Failed(FailCode::ToolFailed);
        }
    };
    info!(seq = job.seq, prepare_ms = preparing.elapsed().as_millis() as u64, "a job is ready to run");
    if cancel.load(Ordering::Relaxed) {
        return Outcome::Cancelled;
    }

    // What to run: Tether's own program, or the tools the job type needs
    // (each checked unchanged), on an input whose type is judged first.
    let steps = {
        let (c, folder, preset) = (ctx.clone(), folder.clone(), info.preset);
        tokio::task::spawn_blocking(move || plan_steps(&c, preset, &folder)).await
    };
    let steps = match steps {
        Ok(Ok(steps)) => steps,
        Ok(Err(outcome)) => return outcome,
        Err(e) => {
            warn!(error = %e, "could not plan a job");
            return Outcome::Failed(FailCode::ToolFailed);
        }
    };

    // Run them in the sandbox, one after another, in the job folder.
    let container = ctx.lock().jobs.container.clone();
    ctx.set_job_phase(job, Phase::Running, 0);
    for step in steps {
        if cancel.load(Ordering::Relaxed) {
            return Outcome::Cancelled;
        }
        let started_at = Instant::now();
        let report = {
            let (c, cancel, folder, tools, container) =
                (ctx.clone(), cancel.clone(), folder.clone(), dirs.tools.clone(), container.clone());
            tokio::task::spawn_blocking(move || {
                let spec = Spec {
                    container: &container,
                    program: &step.program,
                    args: &step.args,
                    work_dir: &folder,
                    read_dirs: std::slice::from_ref(&tools),
                    env: &[],
                    limits: Limits { memory_bytes: limits.memory, time: limits.time, disk_bytes: disk },
                    stderr_lines: step.reader != Reader::Own,
                };
                let mut ffmpeg = crate::tools::FfmpegProgress::default();
                let mut on_line = |line: &str| {
                    let p = match step.reader {
                        Reader::Own => parse_progress(line),
                        Reader::Ffmpeg => ffmpeg.line(line),
                        Reader::Whisper => crate::tools::whisper_progress(line),
                    };
                    if let Some(p) = p {
                        let share = u32::from(step.to - step.from) * u32::from(p) / 1000;
                        c.set_job_phase(job, Phase::Running, step.from + share as u16);
                    }
                };
                sandbox::run(&spec, &mut on_line, &cancel)
            })
            .await
        };
        info!(seq = job.seq, ran_ms = started_at.elapsed().as_millis() as u64, "a job step finished");
        let report = match report {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                warn!(error = %e, "the job sandbox did not start");
                return Outcome::Failed(FailCode::ToolFailed);
            }
            Err(e) => {
                warn!(error = %e, "the job sandbox did not start");
                return Outcome::Failed(FailCode::ToolFailed);
            }
        };
        if let Some(outcome) = ended_outcome(report.ended) {
            if outcome != Outcome::Cancelled {
                let stderr = String::from_utf8_lossy(&report.stderr_tail);
                warn!(?outcome, stderr = %stderr.trim(), "a job failed");
            }
            return outcome;
        }
    }

    // Put the result on the shelf.
    ctx.set_job_phase(job, Phase::Finishing, 0);
    let added = {
        let (c, folder) = (ctx.clone(), folder.clone());
        let preset = info.preset;
        tokio::task::spawn_blocking(move || -> Result<(ShelfRef, Op)> {
            let (from, is_dir) = find_output(&folder)?;
            if !is_dir {
                crate::tools::check_output(preset, &from)?;
            }
            let name = output_name(&item.name, item.kind, preset, is_dir);
            let named = folder.join("result").join(&name);
            std::fs::create_dir_all(folder.join("result"))?;
            std::fs::rename(&from, &named).context("naming the result")?;
            let (_, op) = c.shelf_add_path(&named.to_string_lossy())?;
            let OpKind::ShelfAdd { root, .. } = &op.kind else { bail!("not a shelf item") };
            Ok((ShelfRef { device: op.device, seq: op.seq, root: *root }, op))
        })
        .await
    };
    match added {
        Ok(Ok((output, op))) => {
            net::broadcast(ctx, op);
            Outcome::Done { output }
        }
        Ok(Err(e)) => {
            warn!(error = %e, "could not put a job's result on the shelf");
            Outcome::Failed(FailCode::BadOutput)
        }
        Err(e) => {
            warn!(error = %e, "could not put a job's result on the shelf");
            Outcome::Failed(FailCode::BadOutput)
        }
    }
}

/// How a step reports progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reader {
    /// `tetherd job`: "progress <per mille>".
    Own,
    Ffmpeg,
    Whisper,
}

/// One program run in the sandbox, and its share of the progress bar.
struct Step {
    program: PathBuf,
    args: Vec<String>,
    reader: Reader,
    from: u16,
    to: u16,
}

/// What a job runs. For video and transcription, each tool must be turned on
/// and unchanged, and the input must be a media file of a type the job takes
/// (judged from its first bytes); otherwise the job ends here. Blocking.
fn plan_steps(ctx: &Ctx, preset: Preset, folder: &Path) -> Result<Vec<Step>, Outcome> {
    let task = preset.task();
    if let Some(args) = preset.job_args() {
        let program = ctx.job_tool().map_err(|e| {
            warn!(error = %e, "could not copy the job program");
            Outcome::Failed(FailCode::ToolFailed)
        })?;
        let mut argv = vec!["job".to_string()];
        argv.extend(args.into_iter().map(String::from));
        return Ok(vec![Step { program, args: argv, reader: Reader::Own, from: 0, to: 1000 }]);
    }
    let (tools, dirs) = {
        let s = ctx.lock();
        (s.jobs.tools.clone(), s.jobs.dirs.clone().ok_or(Outcome::Failed(FailCode::ToolFailed))?)
    };
    let mut programs = BTreeMap::new();
    for tool in task.tools() {
        let info = tools.get(tool).ok_or_else(|| {
            warn!(tool = tool.name(), "a job needs a tool that is not turned on");
            Outcome::Failed(FailCode::ToolFailed)
        })?;
        let program = crate::tools::verify(&dirs.tools, *tool, info).map_err(|e| {
            warn!(error = %e, "a job's tool failed its check");
            Outcome::Failed(FailCode::ToolFailed)
        })?;
        programs.insert(*tool, program);
    }
    let mut head = [0u8; 16];
    let n = std::fs::File::open(folder.join("input"))
        .and_then(|mut f| std::io::Read::read(&mut f, &mut head))
        .map_err(|_| Outcome::Failed(FailCode::BadInput))?; // a folder, for one
    let media = crate::tools::sniff_media(&head[..n]).ok_or(Outcome::Failed(FailCode::BadInput))?;
    let ffmpeg = programs[&Tool::Ffmpeg].clone();
    match task {
        TaskKind::Video => {
            if !media.is_video_container() {
                return Err(Outcome::Failed(FailCode::BadInput));
            }
            let args = crate::tools::ffmpeg_video(preset, media).ok_or(Outcome::Failed(FailCode::ToolFailed))?;
            Ok(vec![Step { program: ffmpeg, args, reader: Reader::Ffmpeg, from: 0, to: 1000 }])
        }
        TaskKind::Transcribe => {
            let info = &tools[&Tool::Whisper];
            let model = info.model.as_ref().ok_or(Outcome::Failed(FailCode::ToolFailed))?;
            let model = crate::tools::tool_dir(&dirs.tools, Tool::Whisper).join(model);
            let threads = std::thread::available_parallelism().map_or(4, |n| n.get().min(16) as u16);
            let whisper =
                crate::tools::whisper(preset, &model, threads).ok_or(Outcome::Failed(FailCode::ToolFailed))?;
            Ok(vec![
                Step {
                    program: ffmpeg,
                    args: crate::tools::ffmpeg_for_whisper(media),
                    reader: Reader::Ffmpeg,
                    from: 0,
                    to: 250,
                },
                Step {
                    program: programs[&Tool::Whisper].clone(),
                    args: whisper,
                    reader: Reader::Whisper,
                    from: 250,
                    to: 1000,
                },
            ])
        }
        _ => Err(Outcome::Failed(FailCode::ToolFailed)),
    }
}

/// The job's result: `output.<ext>` (a file) or `output` (a folder). Exactly
/// one, and not a link.
fn find_output(folder: &Path) -> Result<(PathBuf, bool)> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(folder)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "output" || name.starts_with("output.") {
            let meta = entry.path().symlink_metadata()?;
            if meta.file_type().is_symlink() {
                bail!("the result is a link");
            }
            found.push((entry.path(), meta.is_dir()));
        }
    }
    match found.len() {
        1 => Ok(found.remove(0)),
        0 => bail!("the job left no result"),
        _ => bail!("the job left more than one result"),
    }
}

/// A fresh job folder holding the input: `input` (a file, or a folder of the
/// item's files under their safe paths). Blocking.
fn prepare(ctx: &Ctx, folder: &Path, item: &ShelfItem) -> Result<()> {
    if folder.exists() {
        std::fs::remove_dir_all(folder)?;
    }
    std::fs::create_dir_all(folder)?;
    let input = folder.join("input");
    if let Some(text) = &item.text {
        std::fs::write(&input, text)?;
        return Ok(());
    }
    let manifest = ctx.shelf.manifest(&item.item.root).ok_or_else(|| anyhow!("the input's manifest is missing"))?;
    match item.kind {
        ShelfKind::File => {
            let entry = manifest.entries.first().ok_or_else(|| anyhow!("the input has no file"))?;
            crate::shelf::write_entry(&ctx.shelf.store, entry, &input)?;
        }
        _ => {
            std::fs::create_dir(&input)?;
            for entry in &manifest.entries {
                let parts = safe_path(&entry.path).ok_or_else(|| anyhow!("a file in the input has an unsafe name"))?;
                let mut path = input.clone();
                for p in &parts {
                    path.push(safe_name(p));
                }
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                crate::shelf::write_entry(&ctx.shelf.store, entry, &path)?;
            }
        }
    }
    Ok(())
}

/// Tell connected devices how the jobs here are going, when that changes.
async fn status_loop(ctx: Ctx) {
    let mut last: Vec<JobStatus> = Vec::new();
    loop {
        tokio::time::sleep(STATUS_EVERY).await;
        let now = local_statuses(&ctx.lock());
        if now == last {
            continue;
        }
        let bytes = Datagram::Jobs(now.clone()).encode();
        for (_, conn) in ctx.peers() {
            let _ = conn.send_datagram(bytes.clone().into());
        }
        let me = ctx.me();
        ctx.emit(Event::JobProgress { worker: me, jobs: now.clone() });
        last = now;
    }
}

/// The worker's and requester's loop: look whenever jobs, the shelf or the
/// devices change, and every few seconds (answers that never came, freshness).
pub async fn jobs_loop(ctx: Ctx) {
    tokio::spawn(status_loop(ctx.clone()));
    loop {
        let plan = ctx.jobs_plan();
        ctx.jobs_act(plan).await;
        tokio::select! {
            _ = ctx.jobs_wake.notified() => {}
            _ = tokio::time::sleep(TICK) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctx::tests::{ctx, peer_of};

    /// A peer of `ctx` puts text on the shelf and asks `ctx` to archive it.
    fn asked_of(ctx: &Ctx, n: u64) -> JobRef {
        let mut peer = peer_of(ctx, n);
        let now = ctx.clock.now_ms();
        let text = format!("input {n}");
        let root = tether_core::shelf::text_root(&text);
        let add = OpKind::ShelfAdd {
            kind: ShelfKind::Text,
            name: "input.txt".into(),
            size: text.len() as u64,
            root,
            text: Some(text),
            ttl_ms: 0,
        };
        let added = peer.append_local(add, now).unwrap();
        let input = ShelfRef { device: added.device, seq: added.seq, root };
        let submit =
            OpKind::JobSubmit { preset: Preset::ArchiveZip, input, worker: ctx.me(), ttl_ms: DEFAULT_JOB_TTL_MS };
        let asked = peer.append_local(submit, now + 1).unwrap();
        assert_eq!(ctx.apply(vec![added, asked.clone()]).applied, 2);
        JobRef { device: asked.device, seq: asked.seq }
    }

    #[test]
    fn jobs_saved_before_tools_existed_still_load() {
        #[derive(Serialize)]
        struct Old {
            offers: BTreeSet<TaskKind>,
            started: BTreeSet<JobRef>,
        }
        let job = JobRef { device: tether_core::DeviceKey::for_test(2).id(), seq: 7 };
        let old = Old { offers: BTreeSet::from([TaskKind::Archive]), started: BTreeSet::from([job]) };
        let (ctx, _) = ctx();
        ctx.load_jobs(&postcard::to_stdvec(&old).unwrap());
        let s = ctx.lock();
        assert!(s.jobs.started.contains(&job), "a job started before the upgrade must not run again");
        assert!(s.jobs.offers.contains(&TaskKind::Archive) && s.jobs.tools.is_empty());
    }

    #[test]
    fn a_job_started_before_a_crash_is_ended_as_interrupted_never_run_again() {
        let (ctx, _) = ctx();
        ctx.lock().jobs.offers.insert(TaskKind::Archive);
        let job = asked_of(&ctx, 2);
        // As if an earlier run had started it, saved that, and stopped.
        ctx.lock().jobs.started.insert(job);
        let plan = ctx.jobs_plan();
        assert!(plan.start.is_empty(), "it must not start again");
        assert_eq!(plan.ends, vec![(job, Outcome::Failed(FailCode::Interrupted))]);
    }

    #[test]
    fn a_job_is_started_once_and_recorded_before_it_runs() {
        if !sandbox::supported() {
            return; // nothing can be offered without the sandbox
        }
        let (ctx, _) = ctx();
        ctx.lock().jobs.offers.insert(TaskKind::Archive);
        let job = asked_of(&ctx, 2);
        // Not allowed yet: the user is asked, nothing starts.
        let plan = ctx.jobs_plan();
        assert!(plan.start.is_empty());
        assert!(plan.events.iter().any(|e| matches!(e, Event::JobAsk { job: j, .. } if *j == job)));
        assert!(ctx.jobs_plan().events.is_empty(), "asked once, not on every pass");
        // Allowed once: it starts, recorded as started in the same step.
        ctx.job_answer(job, JobAnswer::Once).unwrap();
        let plan = ctx.jobs_plan();
        assert_eq!(plan.start.iter().map(|i| i.job).collect::<Vec<_>>(), vec![job]);
        assert!(plan.save && ctx.lock().jobs.started.contains(&job));
        // Later passes see it running: never started twice.
        for _ in 0..3 {
            let again = ctx.jobs_plan();
            assert!(again.start.is_empty() && again.ends.is_empty());
        }
    }

    #[test]
    fn a_job_type_not_offered_is_refused_and_an_answer_comes_only_for_a_waiting_job() {
        let (ctx, _) = ctx();
        let job = asked_of(&ctx, 2);
        assert_eq!(ctx.jobs_plan().ends, vec![(job, Outcome::Refused(RefuseCode::NotOffered))]);
        assert!(ctx.job_answer(job, JobAnswer::Once).is_err(), "nothing is waiting for an answer");
    }

    #[test]
    fn result_names_come_from_the_input_and_are_safe() {
        let jpeg = Preset::Image { format: ImageFormat::Jpeg, edge: Edge::Px1920 };
        assert_eq!(output_name("Holiday.png", ShelfKind::File, jpeg, false), "Holiday (1920).jpg");
        assert_eq!(output_name("Photos", ShelfKind::Folder, jpeg, true), "Photos (1920)");
        assert_eq!(output_name("report.final.pdf", ShelfKind::File, Preset::ArchiveZip, false), "report.final.zip");
        assert_eq!(output_name("Project", ShelfKind::Folder, Preset::ArchiveTarZst, false), "Project.tar.zst");
        assert_eq!(output_name(".hidden", ShelfKind::File, Preset::ArchiveZip, false), ".hidden.zip");
        // A name that arrived safe stays safe.
        let name = output_name("CON", ShelfKind::Folder, Preset::ArchiveZip, false);
        assert_eq!(safe_name(&name), name);
    }

    #[test]
    fn progress_lines_are_parsed_strictly() {
        assert_eq!(parse_progress("progress 500"), Some(500));
        assert_eq!(parse_progress("progress 1001"), None);
        assert_eq!(parse_progress("test probe ... progress 5"), None);
        assert_eq!(parse_progress("progress -1"), None);
        assert_eq!(parse_progress("done 1 0 output.zip"), None);
    }

    #[test]
    fn the_sandbox_report_maps_to_outcomes() {
        assert_eq!(ended_outcome(Ended::Exited(0)), None);
        assert_eq!(ended_outcome(Ended::Exited(2)), Some(Outcome::Failed(FailCode::BadInput)));
        assert_eq!(ended_outcome(Ended::Exited(3)), Some(Outcome::Failed(FailCode::ToolFailed)));
        assert_eq!(ended_outcome(Ended::Killed(Kill::Memory)), Some(Outcome::Failed(FailCode::MemoryLimit)));
        assert_eq!(ended_outcome(Ended::Killed(Kill::Cancelled)), Some(Outcome::Cancelled));
        assert_eq!(ended_outcome(Ended::Killed(Kill::ChildProcess)), Some(Outcome::Failed(FailCode::ToolFailed)));
    }

    #[test]
    fn container_names_are_valid_for_any_profile() {
        assert_eq!(container_for("default"), "Tether.Compute.default");
        assert_eq!(container_for("left_2-b"), "Tether.Compute.left.2.b");
    }

    #[test]
    fn a_job_folder_is_named_by_its_reference_only() {
        let job = JobRef { device: tether_core::DeviceKey::for_test(1).id(), seq: 42 };
        let folder = job_folder(Path::new("work"), job);
        let name = folder.file_name().unwrap().to_string_lossy().into_owned();
        assert!(name.ends_with("-42") && name.len() == 19, "{name}");
    }

    #[test]
    fn the_disk_allowance_covers_the_input_and_the_result() {
        assert!(disk_for(TaskKind::Archive, 1 << 30) > 2 << 30);
        assert!(disk_for(TaskKind::Video, 30_000_000_000) <= 30_000_000_000 + 40_000_000_000 + (16 << 20));
        assert_eq!(disk_for(TaskKind::Archive, u64::MAX), u64::MAX);
    }
}
