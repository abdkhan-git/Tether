//! The localhost bridge (F3): share a TCP port on this device's loopback with
//! chosen devices, and listen on this device's loopback for ports others share
//! with it. Design and threat model: docs/bridge-design.md.
//!
//! - **Sharing side.** A peer opens a stream on its bridge connection (ALPN
//!   `tether-bridge/1`, never the sync connection) with a 4-byte header naming
//!   a port. The port must be shared with that peer *by this device*
//!   (`Shares::may_open`, from the log). Only this device's loopback is
//!   dialled, at that port. The program on the other end of that exact TCP
//!   connection must be the one the share is bound to; another one pauses
//!   the share. Then the stream and the TCP connection are a pipe.
//! - **Listening side.** For each port another device shares with this one,
//!   while that device is connected and this device's switch is on, listen on
//!   `127.0.0.1` and `[::1]` (the same number if nothing listens on it here,
//!   otherwise one the OS picks). Each local connection must come from a
//!   program run by this user, and an HTTP request on it must name this
//!   machine by a loopback name (DNS rebinding); then it gets a stream.
//! - **Withdrawal.** Whenever grants, labels or membership change, every open
//!   bridged connection is judged again and those no longer allowed are reset.
//!
//! The bridge's lock is a plain `std::sync::Mutex`, never held across an
//! `.await` and never taken while the state lock is held (or the reverse).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Result};
use quinn::{Connection, Endpoint, RecvStream, SendStream, VarInt};
use serde::{Deserialize, Serialize};
use tether_core::bridge::{self as core, Answer, HostCheck, Shares, MAX_PEEK, MAX_SHARES};
use tether_core::compute::Capability;
use tether_core::{DeviceId, Op, OpKind};
use tether_ipc::{Event, MyPort, Ports, TheirPort};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Notify};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tracing::{debug, info, warn};

use crate::ctx::Ctx;
use crate::net::{Budget, HANDSHAKE_TIMEOUT};
use crate::tls;

/// A stream's header, and its answer, must arrive within this.
const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
/// Dialling the shared port on loopback.
const DIAL_TIMEOUT: Duration = Duration::from_secs(3);
/// An HTTP request's headers must be complete within this of its first byte.
const PEEK_TIMEOUT: Duration = Duration::from_secs(5);
/// A bridge connection this device dialled is closed after this long unused.
const IDLE_CLOSE: Duration = Duration::from_secs(60);
/// Bridged connections from one peer at once (its bridge connection's stream limit).
const MAX_STREAMS: u32 = 128;
/// New bridged connections the sharing side takes from one peer: up to
/// `SHARE_BURST` at once, then `MAX_NEW_PER_SECOND` a second. Past that each
/// new one is refused as `Busy` and the open ones carry on.
const MAX_NEW_PER_SECOND: u32 = 32;
const SHARE_BURST: u32 = 48;
/// A peer opening this many in one second is misbehaving (an honest one
/// paces itself under the limit above): its bridge connection is closed.
const CUT_OFF_PER_SECOND: u32 = 4 * MAX_NEW_PER_SECOND;
/// The listening side's own pace for new bridged connections to one device:
/// up to `PACE_BURST` at once, then `PACE_RATE` a second, strictly inside the
/// sharing side's limit so honest connections are never refused; the gap
/// (16 at once, 4 a second) absorbs network jitter of over half a second.
/// Found by measurement: a burst of 48 new connections used to get the whole
/// bridge connection closed, resetting every open one; and a first, stricter
/// pace (12 a second) made 20 new connections a second wait 80 ms each.
const PACE_BURST: u32 = 32;
const PACE_RATE: u32 = 28;
/// A local connection that would wait longer than this for its turn is
/// dropped, so a flood of local connections cannot pile up.
const PACE_MAX_WAIT: Duration = Duration::from_secs(10);
/// Copy buffer, each way. Backpressure is QUIC's flow control: nothing is read
/// from one side faster than the other side accepts it.
const BUF: usize = 64 << 10;
/// How often the listeners are reconciled even with nothing to wake them.
const RECHECK: Duration = Duration::from_secs(5);
/// The reply to an HTTP request addressed to another name (DNS rebinding).
const MISDIRECTED: &[u8] = b"HTTP/1.1 421 Misdirected Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// The bridge's settings on this device, sealed in the store.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct Saved {
    /// The program each shared port is bound to (its full path).
    programs: BTreeMap<u16, PathBuf>,
    /// Shares paused because another program took the port.
    paused: BTreeSet<u16>,
    /// Ports other devices share that this device's user chose not to listen for.
    off: BTreeSet<(DeviceId, u16)>,
}

pub struct Bridge {
    inner: Mutex<Inner>,
    /// Something changed: reconcile the listeners now.
    pub wake: Notify,
    /// The QUIC endpoint, to dial bridge connections.
    endpoint: OnceLock<Endpoint>,
    /// Why the bridge cannot run here (its self-test failed, or the platform
    /// lacks the connection lookup); `None` when it can.
    unavailable: OnceLock<Option<String>>,
    /// One dial at a time, so many local connections at once make one bridge connection.
    dial: tokio::sync::Mutex<()>,
    next: AtomicU64,
}

#[derive(Default)]
struct Inner {
    shares: Shares,
    saved: Saved,
    open: HashMap<u64, Open>,
    listening: HashMap<(DeviceId, u16), Listening>,
    /// Why a port shared with this device listens on another number, or not at all.
    notes: HashMap<(DeviceId, u16), String>,
    /// Bridge connections this device dialled, by the device dialled.
    outgoing: HashMap<DeviceId, Outgoing>,
    /// Bridge connections other devices dialled, by connection.
    incoming: HashMap<usize, (DeviceId, Connection)>,
    /// The pace of new bridged connections this device opens, per device.
    pace: HashMap<DeviceId, Pace>,
}

/// A generic cell rate limiter: each new connection is given a time slot
/// `1 / rate` after the previous one, and may go up to `burst - 1` slots early.
#[derive(Debug, Clone, Copy)]
struct Pace {
    /// When the next slot would be, if nobody had gone early.
    next: Instant,
}

impl Pace {
    fn new(now: Instant) -> Self {
        Pace { next: now }
    }

    /// How long a new connection must wait for its slot, or `None` when that
    /// would be longer than `max_wait` (no slot is taken then).
    fn slot(&mut self, now: Instant, burst: u32, rate: u32, max_wait: Duration) -> Option<Duration> {
        let every = Duration::from_secs(1) / rate;
        let early = every * burst.saturating_sub(1);
        let next = self.next.max(now);
        let wait = next.saturating_duration_since(now + early);
        if wait > max_wait {
            return None;
        }
        self.next = next + every;
        Some(wait)
    }
}

/// One bridged connection, open now.
struct Open {
    /// The device whose port it reaches, and the device it comes from.
    on: DeviceId,
    from: DeviceId,
    port: u16,
    /// Dropping it resets the connection.
    _close: oneshot::Sender<()>,
}

struct Listening {
    local_port: u16,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for Listening {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

struct Outgoing {
    conn: Connection,
    active: Arc<AtomicUsize>,
    last_used: Instant,
}

impl Bridge {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            wake: Notify::new(),
            endpoint: OnceLock::new(),
            unavailable: OnceLock::new(),
            dial: tokio::sync::Mutex::new(()),
            next: AtomicU64::new(1),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The settings saved by an earlier run (unreadable ones are dropped).
    pub fn load(&self, bytes: &[u8]) {
        match postcard::from_bytes::<Saved>(bytes) {
            Ok(saved) => self.lock().saved = saved,
            Err(e) => warn!(error = %e, "the bridge's saved settings could not be read; starting without them"),
        }
    }

    /// Set at start: the endpoint to dial with, and whether the bridge works here.
    pub fn start(&self, endpoint: Endpoint, unavailable: Option<String>) {
        let _ = self.endpoint.set(endpoint);
        if let Some(why) = &unavailable {
            warn!(reason = %why, "the localhost bridge is off on this system");
        }
        let _ = self.unavailable.set(unavailable);
    }

    fn unavailable(&self) -> Option<String> {
        match self.unavailable.get() {
            Some(why) => why.clone(),
            None => Some("the bridge has not started".into()),
        }
    }

    /// Record an open bridged connection, unless `allowed` says no under the
    /// lock (so a withdrawal cannot slip in between the check and the record).
    fn register(
        self: &Arc<Self>,
        on: DeviceId,
        from: DeviceId,
        port: u16,
        allowed: impl FnOnce(&Inner) -> bool,
    ) -> Option<(OpenGuard, oneshot::Receiver<()>)> {
        let (tx, rx) = oneshot::channel();
        let mut b = self.lock();
        if !allowed(&b) {
            return None;
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        b.open.insert(id, Open { on, from, port, _close: tx });
        Some((OpenGuard { bridge: self.clone(), id }, rx))
    }
}

impl Default for Bridge {
    fn default() -> Self {
        Self::new()
    }
}

/// Removes an open connection's record when its pipe ends.
struct OpenGuard {
    bridge: Arc<Bridge>,
    id: u64,
}

impl Drop for OpenGuard {
    fn drop(&mut self) {
        self.bridge.lock().open.remove(&self.id);
    }
}

/// Counts a use of a dialled bridge connection while it lasts.
struct Active(Arc<AtomicUsize>);

impl Drop for Active {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Whether the bridge can run on this system: the connection lookup exists
/// and finds this process at the other end of its own connection.
pub fn self_test() -> Option<String> {
    if !tether_os::net::supported() {
        return Some("finding which program holds a connection is not built for this system yet".into());
    }
    tether_os::net::self_test().err().map(|e| format!("the connection lookup failed its self-test: {e}"))
}

impl Ctx {
    /// Grants, labels or membership changed (or this device's own settings):
    /// resolve the shares again, reset every open bridged connection no
    /// longer allowed, close bridge connections to devices no longer trusted,
    /// and reconcile the listeners.
    pub fn ports_changed(&self) {
        let (shares, me) = {
            let s = self.lock();
            (Shares::from_log(&s.log), s.log.me())
        };
        let (reset, closing) = {
            // Tests only: a compromised device keeps its forced connections
            // open, so a test can prove the sharing side resets them itself.
            #[cfg(debug_assertions)]
            let forced = forced_listens();
            #[cfg(not(debug_assertions))]
            let forced: Vec<(DeviceId, u16)> = Vec::new();
            let mut b = self.bridge.lock();
            b.shares = shares;
            let doomed: Vec<u64> = b
                .open
                .iter()
                .filter(|(_, o)| !(o.from == me && forced.contains(&(o.on, o.port))))
                .filter(|(_, o)| {
                    b.shares.may_open(o.on, o.from, o.port).is_err() || o.on == me && b.saved.paused.contains(&o.port)
                })
                .map(|(id, _)| *id)
                .collect();
            for id in &doomed {
                b.open.remove(id); // dropping its sender resets it
            }
            let mut closing: Vec<Connection> = Vec::new();
            b.outgoing.retain(|device, o| {
                let keep = self.is_trusted(*device);
                if !keep {
                    closing.push(o.conn.clone());
                }
                keep
            });
            b.incoming.retain(|_, (device, conn)| {
                let keep = self.is_trusted(*device);
                if !keep {
                    closing.push(conn.clone());
                }
                keep
            });
            (doomed.len(), closing)
        };
        for conn in closing {
            conn.close(1u32.into(), b"not trusted");
        }
        if reset > 0 {
            info!(reset, "closed bridged connections no longer allowed");
        }
        self.bridge.wake.notify_one();
        self.emit(Event::PortsChanged);
    }

    fn save_bridge(&self) {
        let bytes = postcard::to_stdvec(&self.bridge.lock().saved).expect("serializable");
        Ctx::save_bridge_bytes(&mut self.lock(), &bytes);
    }

    /// The bridge, as the Devices page shows it.
    pub fn ports_view(&self) -> Ports {
        let me = self.me();
        let b = self.bridge.lock();
        let open = |on: DeviceId, from: Option<DeviceId>, port: u16| {
            b.open.values().filter(|o| o.on == on && o.port == port && from.map_or(true, |f| o.from == f)).count()
                as u32
        };
        let mine = b
            .shares
            .shared_by(me)
            .into_iter()
            .map(|s| MyPort {
                port: s.port,
                label: s.label.clone(),
                to: s.to.iter().copied().collect(),
                program: b.saved.programs.get(&s.port).map(|p| p.display().to_string()),
                paused: b.saved.paused.contains(&s.port),
                open: open(me, None, s.port),
            })
            .collect();
        #[allow(unused_mut)] // debug builds add forced listeners below
        let mut theirs: Vec<TheirPort> = b
            .shares
            .shared_with(me)
            .into_iter()
            .map(|s| TheirPort {
                on: s.on,
                port: s.port,
                label: s.label.clone(),
                enabled: !b.saved.off.contains(&(s.on, s.port)),
                local_port: b.listening.get(&(s.on, s.port)).map(|l| l.local_port),
                open: open(s.on, Some(me), s.port),
                note: b.notes.get(&(s.on, s.port)).cloned(),
            })
            .collect();
        // Tests only: listeners forced by `TETHER_TEST_FORCE_LISTEN`.
        #[cfg(debug_assertions)]
        let shared: HashSet<(DeviceId, u16)> = theirs.iter().map(|t| (t.on, t.port)).collect();
        #[cfg(debug_assertions)]
        for ((on, port), l) in b.listening.iter().filter(|(k, _)| !shared.contains(k)) {
            theirs.push(TheirPort {
                on: *on,
                port: *port,
                label: Some("forced by a test".into()),
                enabled: true,
                local_port: Some(l.local_port),
                open: open(*on, Some(me), *port),
                note: b.notes.get(&(*on, *port)).cloned(),
            });
        }
        Ports { unavailable: self.bridge.unavailable(), mine, theirs }
    }

    /// Share this device's `port` with exactly `to`. Returns the operations
    /// to broadcast.
    pub fn port_share(&self, port: u16, label: Option<String>, to: Vec<DeviceId>, confirm: bool) -> Result<Vec<Op>> {
        if let Some(why) = self.bridge.unavailable() {
            bail!("the localhost bridge is off on this system: {why}");
        }
        if !core::shareable(port) {
            bail!("ports below {} cannot be shared", core::MIN_PORT);
        }
        if let (Some(what), false) = (core::control_port(port), confirm) {
            bail!("port {port} is usually {what}: anyone it is shared with could control this computer. Confirm to share it anyway");
        }
        let label = label.map(|l| core::clean_label(&l));
        let now = self.clock.now_ms();
        let (ops, fresh) = {
            let mut s = self.lock();
            let me = s.log.me();
            let trust = s.log.trust().clone();
            let to: BTreeSet<DeviceId> = to.into_iter().collect();
            if let Some(bad) = to.iter().find(|d| **d == me || !trust.is_active(**d)) {
                bail!("{bad} is not another active device of this group");
            }
            let shares = Shares::from_log(&s.log);
            let current: BTreeSet<DeviceId> =
                shares.shared_by(me).into_iter().find(|sh| sh.port == port).map(|sh| sh.to.clone()).unwrap_or_default();
            let old_label = shares.shared_by(me).into_iter().find(|sh| sh.port == port).and_then(|sh| sh.label.clone());
            if current.is_empty() && !to.is_empty() && shares.shared_by(me).len() >= MAX_SHARES {
                bail!("this device already shares {MAX_SHARES} ports; stop one first");
            }
            let mut kinds: Vec<OpKind> = Vec::new();
            for d in to.difference(&current) {
                kinds.push(OpKind::Grant { to: *d, cap: Capability::PortsConnect(port), allowed: true });
            }
            for d in current.difference(&to) {
                kinds.push(OpKind::Grant { to: *d, cap: Capability::PortsConnect(port), allowed: false });
            }
            if let Some(l) = label.filter(|l| Some(l) != old_label.as_ref() && !(l.is_empty() && old_label.is_none())) {
                kinds.push(OpKind::PortLabel { port, label: l });
            }
            let mut ops = Vec::new();
            for kind in kinds {
                ops.push(s.log.append_local(kind, now).map_err(|e| anyhow!("{e:?}"))?);
            }
            Ctx::persist_all(&mut s, &ops);
            (ops, current.is_empty())
        };
        if fresh {
            // A new share binds to whichever program listens there next.
            let mut b = self.bridge.lock();
            b.saved.programs.remove(&port);
            b.saved.paused.remove(&port);
        }
        self.save_bridge();
        info!(port, ops = ops.len(), "port share changed");
        self.ports_changed();
        Ok(ops)
    }

    /// Stop sharing `port` with every device.
    pub fn port_stop(&self, port: u16) -> Result<Vec<Op>> {
        let ops = self.port_share(port, None, Vec::new(), true)?;
        {
            let mut b = self.bridge.lock();
            b.saved.programs.remove(&port);
            b.saved.paused.remove(&port);
        }
        self.save_bridge();
        self.ports_changed();
        Ok(ops)
    }

    /// Listen here for the port `on` shares with this device, or stop.
    pub fn port_listen(&self, on: DeviceId, port: u16, enabled: bool) {
        {
            let mut b = self.bridge.lock();
            if enabled {
                b.saved.off.remove(&(on, port));
            } else {
                b.saved.off.insert((on, port));
            }
        }
        self.save_bridge();
        self.ports_changed();
    }

    /// "Share again": the paused share binds to whichever program listens next.
    pub fn port_reshare(&self, port: u16) {
        {
            let mut b = self.bridge.lock();
            b.saved.paused.remove(&port);
            b.saved.programs.remove(&port);
        }
        self.save_bridge();
        self.ports_changed();
    }

    /// Check the program on the other end of a new connection to shared `port`
    /// against the one the share is bound to; bind it if none is yet. A
    /// different program, or one that cannot be identified, pauses the share.
    fn check_program(&self, port: u16, exe: Option<PathBuf>) -> Result<(), Answer> {
        let recorded = self.bridge.lock().saved.programs.get(&port).cloned();
        let verdict = match (&recorded, &exe) {
            (_, None) => Err(()),
            (None, Some(_)) => Ok(true),
            (Some(r), Some(e)) => {
                if tether_os::net::same_file(r, e) {
                    Ok(false)
                } else {
                    Err(())
                }
            }
        };
        match verdict {
            Ok(false) => Ok(()),
            Ok(true) => {
                let exe = exe.expect("checked above");
                info!(port, program = %exe.display(), "shared port bound to its program");
                self.bridge.lock().saved.programs.insert(port, exe);
                self.save_bridge();
                self.emit(Event::PortsChanged);
                Ok(())
            }
            Err(()) => {
                let now =
                    exe.as_ref().map_or("a program Tether cannot identify".to_string(), |e| e.display().to_string());
                warn!(port, now = %now, "a different program holds a shared port; sharing it is paused");
                self.bridge.lock().saved.paused.insert(port);
                self.save_bridge();
                self.ports_changed();
                Err(Answer::ProgramChanged)
            }
        }
    }

    /// The listeners this device should have: ports shared with it by
    /// connected devices whose switch is on here. Start the missing ones,
    /// stop the rest (resetting their connections).
    async fn reconcile_listeners(&self) {
        let me = self.me();
        let connected: HashSet<DeviceId> = self.lock().peers.keys().copied().collect();
        let available = self.bridge.unavailable().is_none();
        let missing = {
            let mut b = self.bridge.lock();
            #[cfg_attr(not(debug_assertions), allow(unused_mut))] // extended in debug builds only
            let mut wanted: BTreeSet<(DeviceId, u16)> = b
                .shares
                .shared_with(me)
                .into_iter()
                .filter(|s| available && connected.contains(&s.on) && !b.saved.off.contains(&(s.on, s.port)))
                .map(|s| (s.on, s.port))
                .collect();
            // Tests only: play a compromised device that listens for ports
            // nobody shared with it, to prove the sharing side refuses them.
            #[cfg(debug_assertions)]
            wanted.extend(forced_listens().into_iter().filter(|(on, _)| connected.contains(on)));
            let before = b.listening.len();
            b.listening.retain(|key, _| wanted.contains(key));
            let doomed: Vec<u64> = b
                .open
                .iter()
                .filter(|(_, o)| o.from == me && !wanted.contains(&(o.on, o.port)))
                .map(|(id, _)| *id)
                .collect();
            for id in doomed {
                b.open.remove(&id);
            }
            b.notes.retain(|key, _| wanted.contains(key));
            if b.listening.len() != before {
                info!(listening = b.listening.len(), "stopped listening for ports no longer shared here");
            }
            wanted.iter().filter(|k| !b.listening.contains_key(k)).copied().collect::<Vec<_>>()
        };
        for (on, port) in missing {
            self.listen(on, port).await;
        }
    }

    /// Listen for the port `on` shares with this device.
    async fn listen(&self, on: DeviceId, port: u16) {
        let bound = tokio::task::spawn_blocking(move || match tether_os::net::bind_loopback_both(port) {
            Ok(pair) => Ok((pair, None)),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => tether_os::net::bind_loopback_both(0)
                .map(|pair| (pair, Some(format!("port {port} is in use on this computer")))),
            Err(e) => Err(e),
        })
        .await;
        let ((v4, v6), why) = match bound {
            Ok(Ok(b)) => b,
            Ok(Err(e)) => {
                warn!(port, error = %e, "could not listen for a shared port");
                self.bridge.lock().notes.insert((on, port), format!("could not listen here: {e}"));
                return;
            }
            Err(_) => return,
        };
        let local_port = v4.local_addr().map(|a| a.port()).unwrap_or(0);
        let mut tasks = Vec::new();
        for l in std::iter::once(v4).chain(v6) {
            let Ok(l) = TcpListener::from_std(l) else { continue };
            let ctx = self.clone();
            tasks.push(tokio::spawn(async move {
                while let Ok((tcp, _)) = l.accept().await {
                    let ctx = ctx.clone();
                    tokio::spawn(async move {
                        if let Err(e) = ctx.serve_local(on, port, tcp).await {
                            debug!(port, error = %e, "a local bridged connection ended");
                        }
                    });
                }
            }));
        }
        info!(%on, port, local_port, "listening for a shared port");
        {
            let mut b = self.bridge.lock();
            match why {
                Some(why) => b.notes.insert((on, port), format!("{why}; using {local_port} instead")),
                None => b.notes.remove(&(on, port)),
            };
            b.listening.insert((on, port), Listening { local_port, tasks });
        }
        self.emit(Event::PortsChanged);
    }

    /// A local program connected to a forwarded port: check it, then carry
    /// the connection to the device that shares the port.
    async fn serve_local(&self, on: DeviceId, port: u16, tcp: TcpStream) -> Result<()> {
        let (local, remote) = (tcp.local_addr()?, tcp.peer_addr()?);
        let peer = tokio::task::spawn_blocking(move || tether_os::net::loopback_peer(local, remote)).await??;
        if !peer.same_user {
            warn!(port, "refused a local connection from a program of another user");
            return Ok(());
        }
        let now = Instant::now();
        let slot = self.bridge.lock().pace.entry(on).or_insert_with(|| Pace::new(now)).slot(
            now,
            PACE_BURST,
            PACE_RATE,
            PACE_MAX_WAIT,
        );
        let Some(wait) = slot else { bail!("too many new connections to {on} at once; dropped this one") };
        if !wait.is_zero() {
            // Not even a zero sleep otherwise: on Windows a timer waits for the
            // next clock tick (15.6 ms by default), measured as +10 ms a connection.
            tokio::time::sleep(wait).await;
        }
        let (conn, active) = self.bridge_conn(on).await?;
        let _active = Active(active);
        let (mut send, mut recv) =
            timeout(HEADER_TIMEOUT, conn.open_bi()).await.map_err(|_| anyhow!("no stream"))??;
        send.write_all(&core::header(port)).await?;
        let mut answer = [0u8; 1];
        timeout(HEADER_TIMEOUT, recv.read_exact(&mut answer)).await.map_err(|_| anyhow!("no answer"))??;
        match Answer::from_byte(answer[0]) {
            Some(Answer::Open) => {}
            // Over the sharing side's pace: nothing the user needs to see.
            Some(Answer::Busy) => bail!("the other device is busy"),
            other => {
                let why = match other {
                    Some(Answer::ProgramChanged) => "paused on the other device: another program took the port",
                    Some(Answer::NoListener) => "nothing listens on that port on the other device",
                    Some(Answer::NotShareable) => {
                        "the other device cannot share that port: it is one Tether forwards there from another device"
                    }
                    Some(Answer::NotShared | Answer::NotMember) => "no longer shared",
                    _ => "refused by the other device",
                };
                self.bridge.lock().notes.insert((on, port), why.to_string());
                self.emit(Event::PortsChanged);
                bail!("refused: {why}");
            }
        }
        let me = self.me();
        let registered = self.bridge.register(on, me, port, |b| b.listening.contains_key(&(on, port)));
        let Some((_guard, close)) = registered else { bail!("no longer listening") };
        pipe(tcp, send, recv, close, true).await
    }

    /// The bridge connection to `on`, dialled if there is none.
    async fn bridge_conn(&self, on: DeviceId) -> Result<(Connection, Arc<AtomicUsize>)> {
        let _one = self.bridge.dial.lock().await;
        let take = |b: &mut Inner| {
            b.outgoing.get_mut(&on).filter(|o| o.conn.close_reason().is_none()).map(|o| {
                o.last_used = Instant::now();
                o.active.fetch_add(1, Ordering::Relaxed);
                (o.conn.clone(), o.active.clone())
            })
        };
        if let Some(found) = take(&mut self.bridge.lock()) {
            return Ok(found);
        }
        let addr =
            self.lock().peers.get(&on).map(|c| c.remote_address()).ok_or_else(|| anyhow!("{on} is not connected"))?;
        let endpoint = self.bridge.endpoint.get().ok_or_else(|| anyhow!("the bridge has not started"))?.clone();
        let config = tls::bridge_client_config(&self.tls, self.gate.clone(), on)?;
        let conn = timeout(HANDSHAKE_TIMEOUT, endpoint.connect_with(config, addr, "tether")?)
            .await
            .map_err(|_| anyhow!("bridge handshake timed out"))??;
        if tls::peer_id(&conn) != Some(on) {
            conn.close(1u32.into(), b"wrong device");
            bail!("the bridge connection reached another device");
        }
        info!(%on, %addr, "bridge connection open");
        let active = Arc::new(AtomicUsize::new(0));
        let mut b = self.bridge.lock();
        b.outgoing.insert(on, Outgoing { conn, active, last_used: Instant::now() });
        take(&mut b).ok_or_else(|| anyhow!("the bridge connection closed at once"))
    }

    /// Close bridge connections this device dialled that have been unused for a while.
    fn close_idle_bridges(&self) {
        let mut closing = Vec::new();
        self.bridge.lock().outgoing.retain(|on, o| {
            let idle = o.active.load(Ordering::Relaxed) == 0 && o.last_used.elapsed() >= IDLE_CLOSE;
            let dead = o.conn.close_reason().is_some();
            if idle {
                debug!(%on, "closing an idle bridge connection");
                closing.push(o.conn.clone());
            }
            !(idle || dead)
        });
        let now = Instant::now();
        self.bridge.lock().pace.retain(|_, p| p.next > now); // a pace in the past is a fresh one
        for c in closing {
            c.close(0u32.into(), b"idle");
        }
    }
}

/// Debug builds only (tests): `TETHER_TEST_FORCE_LISTEN=<device hex>:<port>,...`
/// makes this daemon listen for those ports whatever the log says, as a
/// compromised device would. Release builds have no such switch.
#[cfg(debug_assertions)]
fn forced_listens() -> Vec<(DeviceId, u16)> {
    let Ok(list) = std::env::var("TETHER_TEST_FORCE_LISTEN") else { return Vec::new() };
    list.split(',')
        .filter_map(|item| {
            let (id, port) = item.trim().split_once(':')?;
            Some((id.parse().ok()?, port.parse().ok()?))
        })
        .collect()
}

/// Reconcile the listeners whenever something changes, and every few seconds.
pub async fn bridge_loop(ctx: Ctx) {
    loop {
        tokio::select! {
            _ = ctx.bridge.wake.notified() => {}
            _ = tokio::time::sleep(RECHECK) => {}
        }
        ctx.reconcile_listeners().await;
        ctx.close_idle_bridges();
    }
}

/// Serve a bridge connection another device dialled (already authenticated
/// and trusted): each stream is one bridged TCP connection.
pub async fn serve_connection(ctx: Ctx, conn: Connection, peer: DeviceId) {
    conn.set_max_concurrent_bi_streams(VarInt::from_u32(MAX_STREAMS));
    let id = conn.stable_id();
    ctx.bridge.lock().incoming.insert(id, (peer, conn.clone()));
    let (mut pace, mut cut_off) = (Pace::new(Instant::now()), Budget::new(CUT_OFF_PER_SECOND));
    while let Ok((mut send, recv)) = conn.accept_bi().await {
        if !cut_off.take() {
            warn!(%peer, "far too many bridged connections at once; closing its bridge connection");
            conn.close(2u32.into(), b"rate limited");
            break;
        }
        if pace.slot(Instant::now(), SHARE_BURST, MAX_NEW_PER_SECOND, Duration::ZERO).is_none() {
            debug!(%peer, "too many new bridged connections this second; refused one as busy");
            drop(recv);
            tokio::spawn(async move {
                let _ = send.write_all(&[Answer::Busy as u8]).await;
                let _ = send.finish();
            });
            continue;
        }
        let ctx = ctx.clone();
        tokio::spawn(async move {
            if let Err(e) = ctx.serve_stream(peer, send, recv).await {
                debug!(%peer, error = %e, "a bridged connection ended");
            }
        });
    }
    ctx.bridge.lock().incoming.remove(&id);
}

impl Ctx {
    /// One bridged connection from `peer` to a port of this device.
    async fn serve_stream(&self, peer: DeviceId, mut send: SendStream, mut recv: RecvStream) -> Result<()> {
        let mut header = [0u8; 4];
        timeout(HEADER_TIMEOUT, recv.read_exact(&mut header)).await.map_err(|_| anyhow!("no header"))??;
        let refuse = |mut send: SendStream, a: Answer| async move {
            let _ = send.write_all(&[a as u8]).await;
            let _ = send.finish();
            Err(anyhow!("refused: {a:?}"))
        };
        if !self.is_trusted(peer) {
            return refuse(send, Answer::NotMember).await;
        }
        let Some(port) = core::parse_header(header) else { return refuse(send, Answer::Busy).await };
        let me = self.me();
        let verdict = {
            let b = self.bridge.lock();
            if self.bridge.unavailable().is_some() {
                Err(Answer::Busy)
            } else if let Err(r) = b.shares.may_open(me, peer, port) {
                Err(Answer::from(r))
            } else if b.saved.paused.contains(&port) {
                Err(Answer::ProgramChanged)
            } else {
                Ok(())
            }
        };
        if let Err(a) = verdict {
            return refuse(send, a).await;
        }
        let Some(tcp) = dial(port).await else { return refuse(send, Answer::NoListener).await };
        let (local, remote) = (tcp.local_addr()?, tcp.peer_addr()?);
        let other = tokio::task::spawn_blocking(move || tether_os::net::loopback_peer(local, remote)).await?;
        let exe = other.ok().and_then(|p| p.exe);
        // A port Tether itself listens on (another device's port forwarded
        // here) is never passed on: that would hand a service to devices its
        // owner never chose, or loop a connection through Tether (found in
        // the release-app check, with both daemons on one machine).
        if exe.as_ref().is_some_and(|e| std::env::current_exe().is_ok_and(|me| tether_os::net::same_file(e, &me))) {
            warn!(port, "refused: that port is one Tether itself forwards; it cannot be shared on");
            return refuse(send, Answer::NotShareable).await;
        }
        if let Err(a) = self.check_program(port, exe) {
            return refuse(send, a).await;
        }
        let allowed = move |b: &Inner| b.shares.may_open(me, peer, port).is_ok() && !b.saved.paused.contains(&port);
        let Some((_guard, close)) = self.bridge.register(me, peer, port, allowed) else {
            return refuse(send, Answer::NotShared).await;
        };
        send.write_all(&[Answer::Open as u8]).await?;
        pipe(tcp, send, recv, close, false).await
    }
}

/// This device's loopback at `port`: `127.0.0.1`, then `[::1]` (some dev
/// servers listen on one only). Never any other address: the type of `port`
/// is the whole of what a peer chooses.
async fn dial(port: u16) -> Option<TcpStream> {
    for ip in [IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V6(Ipv6Addr::LOCALHOST)] {
        if let Ok(Ok(tcp)) = timeout(DIAL_TIMEOUT, TcpStream::connect(SocketAddr::new(ip, port))).await {
            return Some(tcp);
        }
    }
    None
}

/// Why a pipe stopped early.
#[derive(Debug)]
enum Stop {
    /// An HTTP request named another host (DNS rebinding): answer 421.
    Misdirected,
    Io(anyhow::Error),
}

impl<E: Into<anyhow::Error>> From<E> for Stop {
    fn from(e: E) -> Self {
        Stop::Io(e.into())
    }
}

/// Copy both ways until both sides have finished. A TCP FIN finishes the
/// stream's sending side and a finished stream shuts down the TCP sending
/// side (half-close works). An error, a reset, or `close` firing resets both.
/// With `check_host`, bytes from the local program are held until
/// [`core::check_host`] passes them.
async fn pipe(
    mut tcp: TcpStream,
    mut send: SendStream,
    mut recv: RecvStream,
    close: oneshot::Receiver<()>,
    check_host: bool,
) -> Result<()> {
    let _ = tcp.set_nodelay(true);
    let result = {
        let (mut tr, mut tw) = tcp.split();
        let send = &mut send;
        let recv = &mut recv;
        let up = async {
            let mut buf = vec![0u8; BUF];
            let mut held: Vec<u8> = Vec::new();
            let mut judged = !check_host;
            let mut deadline: Option<tokio::time::Instant> = None;
            loop {
                let n = match (judged, deadline) {
                    (false, Some(at)) => match tokio::time::timeout_at(at, tr.read(&mut buf)).await {
                        Ok(r) => r?,
                        Err(_) => return Err(Stop::Misdirected), // headers never completed
                    },
                    _ => tr.read(&mut buf).await?,
                };
                if n == 0 {
                    if !judged && !held.is_empty() {
                        return Err(Stop::Misdirected); // closed mid-request
                    }
                    send.finish()?;
                    return Ok::<(), Stop>(());
                }
                if judged {
                    send.write_all(&buf[..n]).await?;
                    continue;
                }
                held.extend_from_slice(&buf[..n]);
                deadline.get_or_insert_with(|| tokio::time::Instant::now() + PEEK_TIMEOUT);
                match core::check_host(&held) {
                    HostCheck::NeedMore if held.len() <= MAX_PEEK => {}
                    HostCheck::Local | HostCheck::NotHttp => {
                        send.write_all(&held).await?;
                        held = Vec::new();
                        judged = true;
                    }
                    HostCheck::NeedMore | HostCheck::Foreign => return Err(Stop::Misdirected),
                }
            }
        };
        let down = async {
            let mut buf = vec![0u8; BUF];
            loop {
                match recv.read(&mut buf).await? {
                    Some(n) => tw.write_all(&buf[..n]).await?,
                    None => {
                        tw.shutdown().await?;
                        return Ok::<(), Stop>(());
                    }
                }
            }
        };
        tokio::select! {
            r = async { tokio::try_join!(up, down) } => r.map(|_| ()),
            _ = close => Err(Stop::Io(anyhow!("withdrawn"))),
        }
    };
    match result {
        Ok(()) => Ok(()),
        Err(stop) => {
            let _ = send.reset(0u32.into());
            let _ = recv.stop(0u32.into());
            match stop {
                Stop::Misdirected => {
                    debug!("refused an HTTP request addressed to another host (DNS rebinding)");
                    let _ = tcp.write_all(MISDIRECTED).await;
                    let _ = tcp.shutdown().await;
                    Ok(())
                }
                Stop::Io(e) => {
                    // A reset, not a clean end: drop with no linger sends RST.
                    let _ = tcp.set_zero_linger();
                    Err(e)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::RwLock;

    use tether_core::DeviceKey;

    use super::*;
    use crate::tls::{Expect, Gate};

    fn gate(trusted: DeviceId) -> tls::SharedGate {
        Arc::new(RwLock::new(Gate { trusted: [trusted].into_iter().collect(), pairing_until: None }))
    }

    /// When each of `n` connections, all arriving at `now`, would start.
    fn starts(n: usize) -> Vec<Duration> {
        let now = Instant::now();
        let mut pace = Pace::new(now);
        (0..n).map(|_| pace.slot(now, PACE_BURST, PACE_RATE, PACE_MAX_WAIT).expect("a slot")).collect()
    }

    #[test]
    fn the_pace_lets_a_burst_through_then_spaces_the_rest() {
        let s = starts(40);
        assert!(s[..PACE_BURST as usize].iter().all(|w| w.is_zero()), "the first {PACE_BURST} go at once");
        let every = Duration::from_secs(1) / PACE_RATE;
        assert_eq!(s[PACE_BURST as usize], every);
        assert_eq!(s[39] - s[38], every);
    }

    #[test]
    fn the_sharing_side_takes_every_connection_the_listening_side_paced_even_with_jitter() {
        // Bursts, pauses and steady streams from local programs, paced by the
        // listening side, then each delayed by up to 500 ms on the way (so
        // some arrive bunched up): the sharing side must refuse none.
        let start = Instant::now();
        let mut pace = Pace::new(start);
        let mut sent = Vec::new();
        let mut arrivals: Vec<(u64, usize)> = vec![(0, 100), (2_000, 5), (2_050, 60), (9_000, 400)];
        arrivals.extend((0..300).map(|i| (20_000 + i * 30, 1))); // 33 a second for 9 s
        for (at_ms, n) in arrivals {
            let now = start + Duration::from_millis(at_ms);
            for _ in 0..n {
                if let Some(w) = pace.slot(now, PACE_BURST, PACE_RATE, PACE_MAX_WAIT) {
                    sent.push(now + w);
                }
            }
        }
        assert!(sent.len() > 600, "the test pushed the pace: {}", sent.len());
        // The worst jitter bunches them up: everything sent before `cut` is
        // 500 ms late and everything after is on time. Try many cuts.
        for cut in sent.iter().step_by(5) {
            let mut arrive: Vec<Instant> =
                sent.iter().map(|t| if t < cut { *t + Duration::from_millis(500) } else { *t }).collect();
            arrive.sort();
            let mut sharing = Pace::new(start);
            let refused = arrive
                .iter()
                .filter(|t| sharing.slot(**t, SHARE_BURST, MAX_NEW_PER_SECOND, Duration::ZERO).is_none())
                .count();
            assert_eq!(refused, 0, "of {} paced connections, cut at {:?}", arrive.len(), *cut - start);
        }
        // And a peer that does not pace itself is refused past the limit.
        let mut sharing = Pace::new(start);
        let flood = (0..100).filter(|_| sharing.slot(start, SHARE_BURST, MAX_NEW_PER_SECOND, Duration::ZERO).is_some());
        assert_eq!(flood.count(), SHARE_BURST as usize);
    }

    #[test]
    fn a_connection_that_would_wait_too_long_is_dropped_without_taking_a_slot() {
        let now = Instant::now();
        let mut pace = Pace::new(now);
        let fit = PACE_BURST + PACE_MAX_WAIT.as_secs() as u32 * PACE_RATE;
        for _ in 0..fit {
            assert!(pace.slot(now, PACE_BURST, PACE_RATE, PACE_MAX_WAIT).is_some());
        }
        let before = pace.next;
        assert_eq!(pace.slot(now, PACE_BURST, PACE_RATE, PACE_MAX_WAIT), None);
        assert_eq!(pace.next, before, "a refusal takes no slot");
        // Once time passes, slots free up again.
        let later = now + Duration::from_secs(2);
        assert!(pace.slot(later, PACE_BURST, PACE_RATE, PACE_MAX_WAIT).is_some());
    }

    /// A server that, per stream, either never reads past its first byte
    /// (`S`, a stalled reader) or answers `P` with "pong" (a sync message).
    async fn server(endpoint: Endpoint) {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                if tls::alpn_of(&conn).as_deref() == Some(core::ALPN) {
                    conn.set_max_concurrent_bi_streams(VarInt::from_u32(MAX_STREAMS));
                }
                while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    tokio::spawn(async move {
                        let mut kind = [0u8; 1];
                        if recv.read_exact(&mut kind).await.is_err() {
                            return;
                        }
                        if kind[0] == b'P' {
                            let _ = recv.read_to_end(1024).await;
                            let _ = send.write_all(b"pong").await;
                            let _ = send.finish();
                        } else {
                            // Never read: hold the stream (and its window) until the end.
                            tokio::time::sleep(Duration::from_secs(60)).await;
                            drop((send, recv));
                        }
                    });
                }
            });
        }
    }

    /// Stall six streams with 4 MiB each, on the main connection or on a
    /// bridge connection of their own; then time one small request on the
    /// main connection. `None` if it did not get through within 3 s.
    async fn ping_while_stalled(separate: bool) -> Option<Duration> {
        let (ka, kb) = (DeviceKey::for_test(1), DeviceKey::for_test(2));
        let (ia, ib) = (tls::identity(&ka).unwrap(), tls::identity(&kb).unwrap());
        let mut server_end =
            Endpoint::server(tls::server_config(&ia, gate(kb.id())).unwrap(), "127.0.0.1:0".parse().unwrap()).unwrap();
        server_end.set_default_client_config(tls::client_config(&ia, gate(kb.id()), Expect::AnyTrusted).unwrap());
        let addr = server_end.local_addr().unwrap();
        tokio::spawn(server(server_end));
        let client = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let main_cfg = tls::client_config(&ib, gate(ka.id()), Expect::Device(ka.id())).unwrap();
        let main = client.connect_with(main_cfg, addr, "tether").unwrap().await.unwrap();
        let stalled = if separate {
            let cfg = tls::bridge_client_config(&ib, gate(ka.id()), ka.id()).unwrap();
            client.connect_with(cfg, addr, "tether").unwrap().await.unwrap()
        } else {
            main.clone()
        };
        let chunk = vec![7u8; 4 << 20];
        for _ in 0..6 {
            let (mut send, _recv) = stalled.open_bi().await.unwrap();
            let chunk = chunk.clone();
            tokio::spawn(async move {
                let _ = send.write_all(b"S").await;
                let _ = send.write_all(&chunk).await; // blocks once the windows are full
                let _keep = _recv;
            });
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        let started = Instant::now();
        let ping = async {
            let (mut send, mut recv) = main.open_bi().await.ok()?;
            send.write_all(b"P").await.ok()?;
            send.write_all(&[1u8; 200]).await.ok()?;
            send.finish().ok()?;
            recv.read_to_end(16).await.ok()
        };
        match timeout(Duration::from_secs(3), ping).await {
            Ok(Some(reply)) if reply == b"pong" => Some(started.elapsed()),
            _ => None,
        }
    }

    /// The reason the bridge has its own connection (docs/bridge-design.md):
    /// stalled bridged streams on the main connection fill its flow-control
    /// window and stop sync; on a connection of their own they cannot.
    #[tokio::test(flavor = "multi_thread")]
    async fn stalled_bridged_streams_do_not_hold_up_the_sync_connection() {
        let separate = ping_while_stalled(true).await;
        println!("ping beside stalls on a bridge connection: {separate:?}");
        assert!(separate.is_some_and(|d| d < Duration::from_secs(1)), "sync waited: {separate:?}");
        // The control: the same stalls on the main connection do hold it up.
        let shared = ping_while_stalled(false).await;
        println!("ping beside stalls on the main connection: {shared:?}");
        assert!(shared.is_none(), "the control got through, so this test proves nothing: {shared:?}");
    }
}
