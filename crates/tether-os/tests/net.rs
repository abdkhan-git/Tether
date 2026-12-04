//! `tether_os::net` against real loopback connections.
//!
//! The "another program" test runs this test binary a second time as a client:
//! with `TETHER_NET_CONNECT=<addr>` in its environment, the `helper_client`
//! test below connects to that address, prints its end of the connection, and
//! holds it open until its stdin closes. Without the variable it does nothing.

use std::io::{BufRead, BufReader, Read};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use tether_os::net::{bind_loopback, loopback_peer, same_file, self_test, supported};

#[test]
fn helper_client() {
    let Ok(addr) = std::env::var("TETHER_NET_CONNECT") else { return };
    let stream = TcpStream::connect(addr.parse::<SocketAddr>().unwrap()).unwrap();
    println!("CONNECTED {}", stream.local_addr().unwrap());
    let mut rest = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut rest); // hold until the parent lets go
    drop(stream);
}

fn accept(listener: &TcpListener) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let until = Instant::now() + Duration::from_secs(30);
    loop {
        match listener.accept() {
            Ok((s, _)) => return s,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < until => {
                std::thread::sleep(Duration::from_millis(10))
            }
            Err(e) => panic!("accept: {e}"),
        }
    }
}

#[test]
fn the_self_test_passes_here() {
    if !supported() {
        return;
    }
    self_test().unwrap();
}

#[test]
fn finds_this_process_at_the_other_end_of_its_own_connection() {
    if !supported() {
        return;
    }
    let exe = std::env::current_exe().unwrap();
    for v6 in [false, true] {
        let listener = bind_loopback(0, v6).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let server = accept(&listener);
        // Asked from the server's side: the client's end.
        let peer = loopback_peer(server.local_addr().unwrap(), server.peer_addr().unwrap()).unwrap();
        assert_eq!(peer.pid, Some(std::process::id()), "v6={v6}");
        assert!(peer.exe.as_deref().is_some_and(|p| same_file(p, &exe)), "{peer:?}");
        assert!(peer.same_user);
        // And from the client's side: the server's end, also this process.
        let back = loopback_peer(client.local_addr().unwrap(), client.peer_addr().unwrap()).unwrap();
        assert_eq!(back.pid, Some(std::process::id()));
    }
}

#[test]
fn finds_another_program_holding_the_other_end() {
    if !supported() {
        return;
    }
    let listener = bind_loopback(0, false).unwrap();
    let addr = listener.local_addr().unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "helper_client", "--nocapture", "--test-threads=1"])
        .env("TETHER_NET_CONNECT", addr.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let child_end: SocketAddr = loop {
        let Some(Ok(line)) = lines.next() else {
            let _ = child.kill();
            panic!("the helper ended without printing its address");
        };
        // libtest prints "test helper_client ... " on the same line first.
        if let Some((_, a)) = line.split_once("CONNECTED ") {
            break a.trim().parse().unwrap();
        }
    };
    let server = accept(&listener);
    assert_eq!(server.peer_addr().unwrap(), child_end);

    let peer = loopback_peer(server.local_addr().unwrap(), server.peer_addr().unwrap()).unwrap();
    assert_eq!(peer.pid, Some(child.id()), "the child, not this process: {peer:?}");
    assert_ne!(peer.pid, Some(std::process::id()));
    assert!(peer.exe.as_deref().is_some_and(|p| same_file(p, &std::env::current_exe().unwrap())));
    assert!(peer.same_user);

    drop(child.stdin.take()); // let it go
    child.wait().unwrap();
}

#[test]
fn a_port_another_program_listens_on_is_never_taken() {
    if !supported() {
        return;
    }
    // A program listening on every address, as dev servers often do.
    for wildcard in ["0.0.0.0:0", "[::]:0"] {
        let theirs = TcpListener::bind(wildcard).unwrap();
        let port = theirs.local_addr().unwrap().port();
        for v6 in [false, true] {
            let err = bind_loopback(port, v6).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse, "{wildcard} v6={v6}: {err}");
        }
    }
    // And one on loopback only.
    let theirs = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = theirs.local_addr().unwrap().port();
    assert_eq!(bind_loopback(port, true).unwrap_err().kind(), std::io::ErrorKind::AddrInUse);
    // A free port is taken, at the number asked for.
    drop(theirs);
    let ours = bind_loopback(port, false).unwrap();
    assert_eq!(ours.local_addr().unwrap().port(), port);
    drop(ours);
    // Both families at one number, the check made once.
    let (v4, v6) = tether_os::net::bind_loopback_both(port).unwrap();
    assert_eq!(v4.local_addr().unwrap().port(), port);
    assert_eq!(v6.expect("IPv6 loopback").local_addr().unwrap().port(), port);
}

/// A client that sends its request and half-closes at once is in FIN_WAIT by
/// the time it is looked up (found by the bridge's end-to-end tests: the
/// first version accepted only ESTABLISHED and dropped such clients).
#[test]
fn a_client_that_already_half_closed_is_still_found() {
    if !supported() {
        return;
    }
    let listener = bind_loopback(0, false).unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    client.shutdown(std::net::Shutdown::Write).unwrap();
    let server = accept(&listener);
    std::thread::sleep(Duration::from_millis(50)); // let the FIN arrive
    let peer = loopback_peer(server.local_addr().unwrap(), server.peer_addr().unwrap()).unwrap();
    assert_eq!(peer.pid, Some(std::process::id()));
    drop(client);
}

#[test]
fn a_closed_connection_is_not_found() {
    if !supported() {
        return;
    }
    let listener = bind_loopback(0, false).unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let server = accept(&listener);
    let (local, remote) = (server.local_addr().unwrap(), server.peer_addr().unwrap());
    drop(client);
    drop(server);
    let err = loopback_peer(local, remote).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::NotFound, "{err}");
}
