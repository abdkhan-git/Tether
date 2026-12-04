//! `tetherd`: discovers devices on the LAN, pairs them with a short code,
//! keeps mutually authenticated QUIC connections to trusted devices, and syncs
//! clipboard text through the signed, replicated operation log.

#![forbid(unsafe_code)]

mod api;
mod bridge;
mod chunks;
mod control;
mod ctx;
mod discovery;
mod input;
mod ipc;
mod jobs;
mod keystore;
mod net;
mod notes;
mod pair;
mod pulse;
mod shelf;
mod store;
mod tls;
mod tools;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use anyhow::{bail, Context, Result};
use clap::Parser;
use tether_core::{Clock, OpLog, SystemClock};
use tokio::sync::mpsc;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

use crate::ctx::Ctx;
use crate::ctx::Deliver;
use crate::input::{Clip, Line, LocalCopy};
use crate::tls::Gate;

#[derive(Parser, Debug)]
#[command(name = "tetherd", version, about = "Tether sync daemon")]
struct Args {
    /// Friendly name shown to other devices.
    #[arg(long, default_value_t = default_name())]
    name: String,

    /// Separate identity and data on one machine (for example, to run two
    /// daemons side by side). Letters, digits, '-' and '_'.
    #[arg(long, default_value = "default")]
    profile: String,

    /// Use a throwaway identity and keep nothing on disk (tests and demos).
    #[arg(long)]
    ephemeral: bool,

    /// UDP port for QUIC (0 picks a free one).
    #[arg(long, default_value_t = 0)]
    port: u16,

    /// Read clipboard text from stdin and print received text, instead of
    /// using the system clipboard. Use this to run two daemons on one machine.
    #[arg(long)]
    stdin: bool,

    /// Also dial this address (ip:port) of an already-paired device. Repeatable.
    #[arg(long)]
    peer: Vec<SocketAddr>,

    /// Turn off mDNS discovery (for networks that block multicast).
    #[arg(long)]
    no_mdns: bool,

    /// Started by the desktop app: take no console commands on stdin, and
    /// shut down cleanly when stdin closes, which happens when the app quits
    /// or crashes. A daemon the app started never outlives it.
    #[arg(long)]
    managed: bool,
}

fn default_name() -> String {
    std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")).unwrap_or_else(|_| "device".to_string())
}

fn data_dir(profile: &str) -> Result<PathBuf> {
    let base = dirs::data_local_dir().context("could not find the local data folder")?;
    Ok(base.join("Tether").join(profile))
}

fn main() -> Result<()> {
    // `tetherd job ...`: one of Tether's own Compute jobs, run by a daemon
    // inside the job sandbox (jobs.rs). Nothing else starts: no runtime, no
    // keys, no network, no logging set-up.
    let argv: Vec<String> = std::env::args().collect();
    if argv.get(1).map(String::as_str) == Some("job") {
        std::process::exit(tether_job::main_with_args(&argv[2..]));
    }
    tokio::runtime::Builder::new_multi_thread().enable_all().build()?.block_on(daemon())
}

async fn daemon() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .init();
    let _ = rustls::crypto::ring::default_provider().install_default();

    let args = Args::parse();
    if !keystore::valid_profile(&args.profile) {
        bail!("--profile may only contain letters, digits, '-' and '_' (at most 32)");
    }

    // Identity and durable state.
    if args.managed && args.stdin {
        bail!("--managed and --stdin cannot be combined: a managed daemon takes nothing from stdin");
    }
    let (key, loaded, chunks) = if args.ephemeral {
        (keystore::generate()?, None, chunks::ChunkStore::memory())
    } else {
        let key = keystore::load_or_create(&args.profile)?;
        let db_key = keystore::load_or_create_db_key(&args.profile)?;
        let dir = data_dir(&args.profile)?;
        let loaded = store::Store::open(&dir, &db_key)?;
        let chunks = chunks::ChunkStore::open(&dir, &db_key)?;
        (key, Some(loaded), chunks)
    };
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let mut log = OpLog::new(key.clone());
    let paused = loaded.as_ref().is_some_and(|l| l.paused);
    let wake_book = loaded.as_ref().and_then(|l| l.wake_book.clone());
    let jobs_saved = loaded.as_ref().and_then(|l| l.jobs.clone());
    let bridge_saved = loaded.as_ref().and_then(|l| l.bridge.clone());
    let store = match loaded {
        Some(l) => {
            if let Some(aside) = &l.set_aside {
                warn!(
                    path = %aside.display(),
                    "the database was encrypted with a different key (was the credential store reset?); \
                     it was moved aside and this device starts empty. Pair it again to rejoin your devices."
                );
            }
            if l.imported > 0 {
                info!(ops = l.imported, "moved history from the old plain-text file into the encrypted database");
            }
            if let Some(root) = l.root {
                log.set_root(root);
            }
            let out = log.apply_batch(l.ops, clock.now_ms());
            if l.dropped > 0 || out.rejected > 0 {
                warn!(
                    dropped = l.dropped,
                    rejected = out.rejected,
                    "some stored operations were unreadable or failed verification and were ignored"
                );
            }
            Some(l.store)
        }
        None => None,
    };
    let tls_id = tls::identity(&key)?;
    drop(key);

    // One channel wakes the clipboard (or stdout) thread: deliveries from the
    // daemon, and clipboard change events from the OS.
    let (clip_tx, clip_rx) = std::sync::mpsc::channel::<Clip>();
    let deliver: Deliver = {
        let tx = clip_tx.clone();
        Arc::new(move |d| {
            let _ = tx.send(Clip::Delivered(d));
        })
    };
    let gate = Arc::new(RwLock::new(Gate::default()));
    let ctx = Ctx::new(log, args.name.clone(), store, gate, tls_id, clock, deliver, chunks);
    if let Some(book) = wake_book {
        ctx.lock().pulse.load_book(&book);
    }
    if let Some(saved) = jobs_saved {
        ctx.load_jobs(&saved);
    }
    let (job_dirs, _alive) = job_dirs(&args)?;
    {
        let mut s = ctx.lock();
        s.jobs.dirs = Some(job_dirs.clone());
        // Throwaway daemons (tests, demos) share one sandbox, so they leave no
        // AppContainer profile per run behind.
        s.jobs.container =
            if args.ephemeral { "Tether.Compute.Ephemeral".to_string() } else { jobs::container_for(&args.profile) };
    }
    ctx.jobs_seen_existing();
    if paused {
        ctx.lock().paused = true;
        info!("sync is paused on this device: copies stay here until it is resumed");
    }
    if ctx.lock().log.is_revoked() {
        warn!("this device was revoked by its group; it will not sync. Pair it again to rejoin.");
    }

    let endpoint = net::make_endpoint(&ctx, args.port)?;
    let port = endpoint.local_addr()?.port();

    // The local control channel for the desktop app and the CLI. Bind first,
    // then publish a fresh token: if another daemon holds this profile's
    // endpoint we stop here, before touching its token.
    let control_token = if args.ephemeral {
        // Ephemeral daemons never touch the credential store; tests hand them a token.
        tether_ipc::token::from_env().transpose()?
    } else {
        None
    };
    let control = if args.ephemeral && control_token.is_none() {
        None
    } else {
        let local = tether_ipc::Endpoint::for_profile(&args.profile)?;
        let listener = ipc::bind(&local)?;
        let token = match control_token {
            Some(token) => token,
            None => tether_ipc::token::publish(&args.profile)?,
        };
        info!(endpoint = %local, "control channel listening");
        Some((listener, token))
    };
    info!(device = %ctx.me().to_hex(), name = %ctx.name(), port, members = ctx.lock().log.trust().members.len(), "tetherd started (type /help for commands)");

    let (local_tx, mut local_rx) = mpsc::unbounded_channel::<LocalCopy>();
    let (line_tx, mut line_rx) = mpsc::unbounded_channel::<Line>();
    if args.stdin {
        drop(clip_tx);
        input::spawn_stdout(clip_rx);
    } else {
        input::spawn_clipboard(local_tx, clip_tx, clip_rx);
    }
    input::spawn_stdin(line_tx, args.stdin, !args.managed);

    if let Some((listener, token)) = control {
        tokio::spawn(ipc::serve(listener, token, ctx.clone(), endpoint.clone()));
    }
    tokio::spawn(net::accept_loop(ctx.clone(), endpoint.clone()));
    tokio::spawn(pulse::sample_loop(ctx.clone()));
    ctx.shelf_changed(); // what may be served, from the log as loaded
    tokio::spawn(shelf::shelf_loop(ctx.clone()));
    tokio::spawn(jobs::jobs_loop(ctx.clone()));
    // The localhost bridge: its self-test (a real loopback connection) decides
    // whether it runs here at all.
    if let Some(saved) = bridge_saved {
        ctx.bridge.load(&saved);
    }
    let unavailable = tokio::task::spawn_blocking(bridge::self_test).await?;
    ctx.bridge.start(endpoint.clone(), unavailable);
    ctx.ports_changed(); // shares, from the log as loaded
    tokio::spawn(bridge::bridge_loop(ctx.clone()));
    tokio::spawn(net::reconnect_loop(ctx.clone(), endpoint.clone(), args.peer.clone()));
    let _mdns = if args.no_mdns { None } else { Some(discovery::start(ctx.clone(), port)?) };

    loop {
        tokio::select! {
            Some(copy) = local_rx.recv() => copied(&ctx, copy),
            Some(line) = line_rx.recv() => match line {
                Line::Command(cmd) => control::handle(&ctx, &endpoint, &cmd).await,
                Line::Text(text) => copied(&ctx, LocalCopy { text, private: false }),
                Line::Closed if args.managed => {
                    info!("the app that started this daemon has gone");
                    break;
                }
                Line::Closed => {}
            },
            _ = tokio::signal::ctrl_c() => break,
        }
    }

    info!("shutting down");
    if !args.ephemeral {
        // The token is useless once we stop; don't leave it behind.
        let _ = tether_ipc::token::withdraw(&args.profile);
    }
    endpoint.close(0u32.into(), b"shutdown");
    endpoint.wait_idle().await;
    let _ = std::fs::remove_dir_all(&job_dirs.work); // inputs and outputs of jobs never left behind
    if let (true, Some(base)) = (args.ephemeral, job_dirs.tools.parent()) {
        drop(_alive); // let go of the marker, then the whole folder goes
        let _ = std::fs::remove_dir_all(base);
    }
    Ok(())
}

/// Where Compute keeps its tool and runs jobs: beside the database, or for an
/// ephemeral daemon in a private temporary folder. The jobs folder is emptied
/// at start: a crash may have left a job's input in it, unencrypted.
fn job_dirs(args: &Args) -> Result<(jobs::JobDirs, Option<std::fs::File>)> {
    let (base, alive) = if args.ephemeral {
        let temp = std::env::temp_dir();
        sweep_ephemeral(&temp);
        let random = getrandom::u64().unwrap_or(0);
        let base = temp.join(format!("tether-{}-{random:016x}", args.profile));
        std::fs::create_dir_all(&base).with_context(|| format!("creating {}", base.display()))?;
        (base.clone(), Some(hold_alive(&base.join(ALIVE))?))
    } else {
        (data_dir(&args.profile)?, None)
    };
    let dirs = jobs::JobDirs { tools: base.join("tools"), work: base.join("jobs") };
    let _ = std::fs::remove_dir_all(&dirs.work);
    std::fs::create_dir_all(&dirs.work).with_context(|| format!("creating {}", dirs.work.display()))?;
    std::fs::create_dir_all(&dirs.tools).with_context(|| format!("creating {}", dirs.tools.display()))?;
    Ok((dirs, alive))
}

/// An ephemeral daemon's marker: held open for its whole life, so that no
/// other daemon can delete it (and its folder) while it runs.
const ALIVE: &str = "alive";

#[cfg(windows)]
fn hold_alive(path: &std::path::Path) -> Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    // No sharing: while this handle is open, nobody can delete the file.
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .share_mode(0)
        .open(path)
        .context("marking the folder in use")
}

#[cfg(not(windows))]
fn hold_alive(path: &std::path::Path) -> Result<std::fs::File> {
    std::fs::OpenOptions::new().write(true).create(true).truncate(true).open(path).context("marking the folder in use")
}

/// Ephemeral daemons that were killed (tests do that) leave their folder in
/// %TEMP%, with a copy of each tool (ffmpeg alone is over 200 MB). Remove
/// those nobody uses: on Windows, one whose marker can be deleted (a running
/// daemon holds its own); elsewhere, where an open file does not stop that,
/// one untouched for a day. Only folders named as an ephemeral daemon names
/// them: `tether-<profile>-<16 hex digits>`.
fn sweep_ephemeral(temp: &std::path::Path) {
    let Ok(entries) = std::fs::read_dir(temp) else { return };
    let mut removed = 0;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let ours = name.starts_with("tether-")
            && name
                .rsplit_once('-')
                .is_some_and(|(_, tail)| tail.len() == 16 && tail.bytes().all(|b| b.is_ascii_hexdigit()));
        let path = entry.path();
        if !ours || !path.is_dir() || path.symlink_metadata().map_or(true, |m| m.file_type().is_symlink()) {
            continue;
        }
        let age = path.metadata().and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok()).unwrap_or_default();
        let marker = path.join(ALIVE);
        let unused = if cfg!(windows) && marker.exists() {
            std::fs::remove_file(&marker).is_ok() // fails while its daemon holds it
        } else if cfg!(windows) {
            age > std::time::Duration::from_secs(3600) // from before markers, or being set up
        } else {
            age > std::time::Duration::from_secs(24 * 3600)
        };
        if unused && std::fs::remove_dir_all(&path).is_ok() {
            removed += 1;
        }
    }
    if removed > 0 {
        info!(folders = removed, "removed folders left by ephemeral daemons that were stopped");
    }
}

/// A local copy: record it (unless it must stay local) and push it to peers.
fn copied(ctx: &Ctx, copy: LocalCopy) {
    if let Some(op) = ctx.local_copy(copy.text, copy.private) {
        net::broadcast(ctx, op);
    }
}
