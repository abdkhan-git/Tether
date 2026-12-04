//! End-to-end tests of the ocalhost bridge (F3): two real `tetherd`
//! processes over loopback QUIC, driven through the control channel. A
//! service on "the desktop" (A) is an echo server in this test process; the
//! "laptop" (B) listens for it on this machine's loopback, on another number,
//! because the service already holds its own (one machine). Design and threat
//! model: docs/bridge-design.md.
//!
//! Windows only for now: the connection lookup the bridge needs has run only
//! there (Linux is compiled, not yet run; macOS is not built).
//!
//! The "different program" test runs a copy of this test binary under another
//! name as the service: with `TETHER_ECHO_PORT=<port>` in its environment, the
//! `helper_echo_server` test below serves an echo on that port until its
//! stdin closes. Without the variable it does nothing.

#![cfg(windows)]

mod common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::{Control, Daemon};
use tether_core::DeviceId;
use tether_ipc::{Client, Ports, Reply, Request};

async fn client(c: &Control) -> Client {
    Client::connect_to(&c.endpoint, &c.token).await.expect("authenticated client")
}

async fn me(c: &mut Client) -> DeviceId {
    match c.request(&Request::Status).await.unwrap() {
        Reply::Status(s) => s.device,
        other => panic!("unexpected {other:?}"),
    }
}

async fn ports(c: &mut Client, request: Request) -> Ports {
    match c.request(&request).await.unwrap() {
        Reply::Ports(p) => p,
        other => panic!("unexpected {other:?}"),
    }
}

/// Poll `Ports` until `f` picks something out, within `limit`.
async fn until<T>(c: &mut Client, limit: Duration, mut f: impl FnMut(&Ports) -> Option<T>) -> T {
    let deadline = Instant::now() + limit;
    loop {
        let p = ports(c, Request::Ports).await;
        if let Some(t) = f(&p) {
            return t;
        }
        assert!(Instant::now() < deadline, "timed out; last view: {p:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The local port B listens on for A's `port`.
async fn listening_for(cb: &mut Client, on: DeviceId, port: u16) -> u16 {
    until(cb, Duration::from_secs(15), |p| {
        p.theirs.iter().find(|t| t.on == on && t.port == port).and_then(|t| t.local_port)
    })
    .await
}

/// An echo server on `127.0.0.1:0`: each connection gets back what it sends,
/// and a half-close is answered with a half-close. Returns its port.
fn echo_server() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || serve_echo(l));
    port
}

fn serve_echo(l: std::net::TcpListener) {
    for s in l.incoming() {
        let Ok(mut s) = s else { break };
        std::thread::spawn(move || {
            let mut r = s.try_clone().unwrap();
            let _ = std::io::copy(&mut r, &mut s);
            let _ = s.shutdown(std::net::Shutdown::Write);
        });
    }
}

#[test]
fn helper_echo_server() {
    let Ok(port) = std::env::var("TETHER_ECHO_PORT") else { return };
    let l = std::net::TcpListener::bind(format!("127.0.0.1:{port}")).unwrap();
    std::thread::spawn(move || serve_echo(l));
    println!("SERVING");
    let _ = std::io::stdin().read_to_end(&mut Vec::new());
}

fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// Send `data` through `addr`, half-close, and read everything back.
fn round_trip(addr: SocketAddr, data: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut s = TcpStream::connect(addr)?;
    s.set_read_timeout(Some(Duration::from_secs(30)))?;
    let mut w = s.try_clone()?;
    let data = data.to_vec();
    let writer = std::thread::spawn(move || {
        w.write_all(&data)?;
        w.shutdown(std::net::Shutdown::Write)
    });
    let mut back = Vec::new();
    s.read_to_end(&mut back)?;
    writer.join().unwrap()?;
    Ok(back)
}

/// A and B paired, B's and A's clients, and their ids.
async fn pair_two() -> (Daemon, Daemon, Client, Client, DeviceId, DeviceId) {
    let (mut a, ctl_a) = Daemon::with_control("alpha");
    let (mut b, ctl_b) = Daemon::with_control("bravo");
    common::pair(&mut a, &mut b);
    let (mut ca, mut cb) = (client(&ctl_a).await, client(&ctl_b).await);
    let (id_a, id_b) = (me(&mut ca).await, me(&mut cb).await);
    (a, b, ca, cb, id_a, id_b)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_shared_port_opens_on_the_other_device_byte_for_byte() {
    let (_a, _b, mut ca, mut cb, id_a, id_b) = pair_two().await;
    let service = echo_server();

    let view = ports(
        &mut ca,
        Request::PortShare { port: service, label: Some("Echo".into()), to: vec![id_b], confirm: false },
    )
    .await;
    assert_eq!(view.unavailable, None, "the bridge's self-test passed");
    assert_eq!(view.mine.len(), 1);
    let local = listening_for(&mut cb, id_a, service).await;
    assert_ne!(local, service, "the service holds its own number on this machine, so B picked another");
    let theirs = ports(&mut cb, Request::Ports).await.theirs;
    assert_eq!(theirs[0].label.as_deref(), Some("Echo"));
    assert!(theirs[0].note.as_deref().unwrap_or("").contains("in use"), "{theirs:?}");

    // Sizes from nothing to 8 MiB, and 16 connections at once, each byte for byte.
    let addr: SocketAddr = format!("127.0.0.1:{local}").parse().unwrap();
    for (i, len) in [0usize, 1, 65_537, 8 << 20].into_iter().enumerate() {
        let data = noise(len, i as u64);
        let back =
            tokio::task::spawn_blocking(move || round_trip(addr, &data).map(|b| (b, data))).await.unwrap().unwrap();
        assert!(back.0 == back.1, "{len} bytes came back different");
    }
    let started = Instant::now();
    let many: Vec<_> = (0..16)
        .map(|i| {
            std::thread::spawn(move || {
                let data = noise(256 << 10, 100 + i);
                round_trip(addr, &data).map(|back| back == data)
            })
        })
        .collect();
    for t in many {
        assert!(t.join().unwrap().unwrap(), "a concurrent connection came back different");
    }
    println!("16 x 256 KiB echoed in {:?}", started.elapsed());

    // `localhost` may mean [::1] to a browser: that works too.
    let v6: SocketAddr = format!("[::1]:{local}").parse().unwrap();
    let back = tokio::task::spawn_blocking(move || round_trip(v6, b"over IPv6")).await.unwrap().unwrap();
    assert_eq!(back, b"over IPv6");

    // A bound the share to the program it found: this test.
    let mine = ports(&mut ca, Request::Ports).await.mine;
    let program = mine[0].program.clone().expect("a program recorded");
    assert!(tether_os::net::same_file(program.as_ref(), &std::env::current_exe().unwrap()), "{program}");
}

/// A connection held open through the bridge; `closed_within` says how long
/// until the far side ends it.
struct Held(TcpStream);

impl Held {
    fn open(addr: SocketAddr) -> Held {
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(b"ping").unwrap();
        let mut back = [0u8; 4];
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        s.read_exact(&mut back).unwrap();
        assert_eq!(&back, b"ping");
        Held(s)
    }

    /// Wait until the connection is ended from the other side (EOF or reset).
    fn closed_within(mut self, limit: Duration) -> Duration {
        let started = Instant::now();
        self.0.set_read_timeout(Some(limit)).unwrap();
        let mut buf = [0u8; 16];
        match self.0.read(&mut buf) {
            Ok(0) | Err(_) if started.elapsed() < limit => started.elapsed(),
            other => panic!("still open after {limit:?}: {other:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn stopping_a_share_or_revoking_the_device_closes_its_connections_within_a_second() {
    let (_a, _b, mut ca, mut cb, id_a, id_b) = pair_two().await;
    let service = echo_server();

    ports(&mut ca, Request::PortShare { port: service, label: None, to: vec![id_b], confirm: false }).await;
    let local = listening_for(&mut cb, id_a, service).await;
    let addr: SocketAddr = format!("127.0.0.1:{local}").parse().unwrap();
    let held = tokio::task::spawn_blocking(move || Held::open(addr)).await.unwrap();
    until(&mut ca, Duration::from_secs(5), |p| (p.mine[0].open == 1).then_some(())).await;

    let asked = Instant::now();
    ports(&mut ca, Request::PortStop { port: service }).await;
    let closed = tokio::task::spawn_blocking(move || held.closed_within(Duration::from_secs(5))).await.unwrap();
    println!("stop: closed {:?} after asking", asked.elapsed());
    assert!(asked.elapsed() < Duration::from_secs(1), "{closed:?}");
    // And B stops listening.
    until(&mut cb, Duration::from_secs(10), |p| p.theirs.is_empty().then_some(())).await;
    assert!(TcpStream::connect_timeout(&addr, Duration::from_secs(1)).is_err(), "still listening after the stop");

    // Shared again, then B is revoked.
    ports(&mut ca, Request::PortShare { port: service, label: None, to: vec![id_b], confirm: false }).await;
    let local = listening_for(&mut cb, id_a, service).await;
    let addr: SocketAddr = format!("127.0.0.1:{local}").parse().unwrap();
    let held = tokio::task::spawn_blocking(move || Held::open(addr)).await.unwrap();
    let asked = Instant::now();
    match ca.request(&Request::Revoke { device: id_b }).await.unwrap() {
        Reply::Revoked => {}
        other => panic!("unexpected {other:?}"),
    }
    tokio::task::spawn_blocking(move || held.closed_within(Duration::from_secs(5))).await.unwrap();
    println!("revoke: closed {:?} after asking", asked.elapsed());
    assert!(asked.elapsed() < Duration::from_secs(1));
    assert!(ports(&mut ca, Request::Ports).await.mine.is_empty(), "nothing is shared with a revoked device");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_different_program_on_the_port_pauses_the_share() {
    let (_a, _b, mut ca, mut cb, id_a, id_b) = pair_two().await;

    // The service, first run by this test.
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let service = l.local_addr().unwrap().port();
    let first = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut r = s.try_clone().unwrap();
        let _ = std::io::copy(&mut r, &mut s);
        // The listener is dropped here: the port is free for another program.
    });
    ports(&mut ca, Request::PortShare { port: service, label: None, to: vec![id_b], confirm: false }).await;
    let local = listening_for(&mut cb, id_a, service).await;
    let addr: SocketAddr = format!("127.0.0.1:{local}").parse().unwrap();
    let back = tokio::task::spawn_blocking(move || round_trip(addr, b"first")).await.unwrap().unwrap();
    assert_eq!(back, b"first");
    first.join().unwrap();

    // Another program takes the port: a copy of this test binary under another name.
    let dir = std::env::temp_dir().join(format!("tether-bridge-{}", getrandom::u64().unwrap()));
    std::fs::create_dir_all(&dir).unwrap();
    let other = dir.join("other-server.exe");
    std::fs::copy(std::env::current_exe().unwrap(), &other).unwrap();
    let mut child = Command::new(&other)
        .args(["--exact", "helper_echo_server", "--nocapture", "--test-threads=1"])
        .env("TETHER_ECHO_PORT", service.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = std::io::BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    while !line.contains("SERVING") {
        line.clear();
        assert!(std::io::BufRead::read_line(&mut out, &mut line).unwrap() > 0, "the helper ended");
    }

    // Its connection is refused, and the share is paused on A.
    let refused = tokio::task::spawn_blocking(move || round_trip(addr, b"second")).await.unwrap();
    assert!(refused.map_or(true, |b| b.is_empty()), "bytes reached a program the share was not bound to");
    let mine = until(&mut ca, Duration::from_secs(5), |p| p.mine.first().filter(|m| m.paused).cloned()).await;
    let bound = mine.program.expect("still bound to the first program");
    assert!(tether_os::net::same_file(bound.as_ref(), &std::env::current_exe().unwrap()), "{bound}");

    // "Share again": the new program is let through and bound.
    ports(&mut ca, Request::PortReshare { port: service }).await;
    let back = tokio::task::spawn_blocking(move || round_trip(addr, b"third")).await.unwrap().unwrap();
    assert_eq!(back, b"third");
    let mine = ports(&mut ca, Request::Ports).await.mine;
    assert!(!mine[0].paused);
    assert!(tether_os::net::same_file(mine[0].program.as_deref().unwrap().as_ref(), &other));

    drop(child.stdin.take());
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
}

/// B plays a compromised device: it listens for A's port although A never
/// shared it (a debug-only switch), so its requests reach A. A must refuse
/// them itself, and the service must never see a byte.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_asking_for_a_port_not_shared_with_it_gets_nothing() {
    let log = ("RUST_LOG", "info,tetherd::net=debug,tetherd::bridge=debug");
    let (mut a, ctl_a) = Daemon::with_control_env("alpha", &[log]);
    let mut ca = client(&ctl_a).await;
    let id_a = me(&mut ca).await;
    let (seen_tx, seen_rx) = std::sync::mpsc::channel::<usize>();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let service = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { break };
            let tx = seen_tx.clone();
            std::thread::spawn(move || {
                let mut got = Vec::new();
                let _ = s.read_to_end(&mut got);
                let _ = tx.send(got.len());
            });
        }
    });
    let force = format!("{}:{service}", id_a.to_hex());
    let (mut b, ctl_b) = Daemon::with_control_env("bravo", &[("TETHER_TEST_FORCE_LISTEN", &force), log]);
    common::pair(&mut a, &mut b);
    let mut cb = client(&ctl_b).await;

    // Nothing shared, but B listens anyway.
    let local = listening_for(&mut cb, id_a, service).await;
    let addr: SocketAddr = format!("127.0.0.1:{local}").parse().unwrap();
    let back = tokio::task::spawn_blocking(move || round_trip(addr, b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"))
        .await
        .unwrap();
    assert!(back.map_or(true, |b| b.is_empty()), "the unshared port answered");
    let note = until(&mut cb, Duration::from_secs(5), |p| p.theirs.first().and_then(|t| t.note.clone())).await;
    assert!(note.contains("no longer shared"), "{note}");
    // A shared it with nobody, and the service saw nothing at all (not even a connection's bytes).
    assert!(ports(&mut ca, Request::Ports).await.mine.is_empty());
    assert!(seen_rx.recv_timeout(Duration::from_millis(500)).is_err(), "the service was reached");
    // A refused it as not shared (B is a member: membership reached the bridge at pairing).
    assert!(a.since(0).contains("refused: NotShared"), "A did not refuse it as not shared");
}

/// The sharing side resets connections on withdrawal by itself: B plays a
/// compromised device that keeps listening and never resets its end.
#[tokio::test(flavor = "multi_thread")]
async fn the_sharing_side_closes_connections_itself_when_a_share_is_withdrawn() {
    let (mut a, ctl_a) = Daemon::with_control("alpha");
    let mut ca = client(&ctl_a).await;
    let id_a = me(&mut ca).await;
    let service = echo_server();
    let force = format!("{}:{service}", id_a.to_hex());
    let (mut b, ctl_b) = Daemon::with_control_env("bravo", &[("TETHER_TEST_FORCE_LISTEN", &force)]);
    common::pair(&mut a, &mut b);
    let mut cb = client(&ctl_b).await;
    let id_b = me(&mut cb).await;

    ports(&mut ca, Request::PortShare { port: service, label: None, to: vec![id_b], confirm: false }).await;
    let local = listening_for(&mut cb, id_a, service).await;
    let addr: SocketAddr = format!("127.0.0.1:{local}").parse().unwrap();
    let held = tokio::task::spawn_blocking(move || Held::open(addr)).await.unwrap();
    let asked = Instant::now();
    ports(&mut ca, Request::PortStop { port: service }).await;
    tokio::task::spawn_blocking(move || held.closed_within(Duration::from_secs(5))).await.unwrap();
    println!("closed by the sharing side {:?} after asking", asked.elapsed());
    assert!(asked.elapsed() < Duration::from_secs(1));
}

/// A port Tether itself forwards is never shared on: B shares its service
/// with A; A then tries to share the local port it listens on for it with B.
/// The program on that port is A's own daemon, so A refuses, and binds
/// nothing. (Found in the release-app check: with both daemons on one
/// machine, a share whose service had died reached the other daemon's
/// listener instead, a loop through Tether.)
#[tokio::test(flavor = "multi_thread")]
async fn a_port_tether_forwards_is_not_shared_on() {
    let (_a, _b, mut ca, mut cb, id_a, id_b) = pair_two().await;
    let service = echo_server();
    ports(&mut cb, Request::PortShare { port: service, label: None, to: vec![id_a], confirm: false }).await;
    let forwarded = listening_for(&mut ca, id_b, service).await;

    // A shares the port it listens on for B's service, back to B.
    ports(&mut ca, Request::PortShare { port: forwarded, label: None, to: vec![id_b], confirm: false }).await;
    let back = listening_for(&mut cb, id_a, forwarded).await;
    let addr: SocketAddr = format!("127.0.0.1:{back}").parse().unwrap();
    let got = tokio::task::spawn_blocking(move || round_trip(addr, b"loop")).await.unwrap();
    assert!(got.map_or(true, |b| b.is_empty()), "a forwarded port was passed on");
    let note = until(&mut cb, Duration::from_secs(5), |p| {
        p.theirs.iter().find(|t| t.port == forwarded).and_then(|t| t.note.clone())
    })
    .await;
    assert!(note.contains("Tether forwards"), "{note}");
    let mine = ports(&mut ca, Request::Ports).await.mine;
    let share = mine.iter().find(|m| m.port == forwarded).unwrap();
    assert!(share.program.is_none() && !share.paused, "it bound or paused on Tether's own listener: {share:?}");

    // The direct way still works.
    let direct: SocketAddr = format!("127.0.0.1:{forwarded}").parse().unwrap();
    let echoed = tokio::task::spawn_blocking(move || round_trip(direct, b"direct")).await.unwrap().unwrap();
    assert_eq!(echoed, b"direct");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_naming_another_host_is_refused_before_it_reaches_the_service() {
    let (_a, _b, mut ca, mut cb, id_a, id_b) = pair_two().await;
    let service = echo_server();
    ports(&mut ca, Request::PortShare { port: service, label: None, to: vec![id_b], confirm: false }).await;
    let local = listening_for(&mut cb, id_a, service).await;
    let addr: SocketAddr = format!("127.0.0.1:{local}").parse().unwrap();

    // A page that rebound evil.example to 127.0.0.1: 421, and the echo
    // service never sees the request (else it would come back).
    let rebound = b"GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n";
    let back = tokio::task::spawn_blocking(move || round_trip(addr, rebound)).await.unwrap().unwrap();
    assert!(back.starts_with(b"HTTP/1.1 421"), "{}", String::from_utf8_lossy(&back));
    assert!(!back.windows(12).any(|w| w == b"evil.example"), "the request reached the service");

    // The same request to localhost goes through.
    let local_req = format!("GET / HTTP/1.1\r\nHost: localhost:{local}\r\n\r\n").into_bytes();
    let expect = local_req.clone();
    let back = tokio::task::spawn_blocking(move || round_trip(addr, &local_req)).await.unwrap().unwrap();
    assert_eq!(back, expect);

    // Not HTTP: passes unchecked.
    let tls_hello = vec![0x16, 0x03, 0x01, 0x00, 0x05, 1, 2, 3, 4, 5];
    let expect = tls_hello.clone();
    let back = tokio::task::spawn_blocking(move || round_trip(addr, &tls_hello)).await.unwrap().unwrap();
    assert_eq!(back, expect);
}
