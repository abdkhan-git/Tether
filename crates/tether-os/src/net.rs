//! Loopback TCP for the localhost bridge (F3; docs/bridge-design.md).
//!
//! - [`loopback_peer`]: which program, run by which user, holds the other end
//!   of a loopback TCP connection. The sharing device checks that it is the
//!   program the port was shared with; the listening device checks that it
//!   runs as this user. It asks about the exact connection, after it exists,
//!   so no other program can slip in between the check and the use.
//! - [`bind_loopback`]: a listener on `127.0.0.1` or `[::1]` only, bound
//!   exclusively on Windows (no other program can bind the same address over it).
//!
//! **Windows:** `GetExtendedTcpTable` (owner PIDs), `QueryFullProcessImageNameW`
//! and the process token's user. **Linux:** `/proc/net/tcp` and `tcp6` (uid,
//! inode), then `/proc/*/fd` for the process and `/proc/<pid>/exe`; compiled,
//! not yet run. **macOS:** not built yet (and `tether-os` does not build for
//! macOS today); [`supported`] is false there, so the bridge refuses (fails
//! closed), as the job sandbox does.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

/// The program at the other end of a loopback connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    /// Its process id, when it could be found (on Linux the process of
    /// another user may not be).
    pub pid: Option<u32>,
    /// Its executable's full path, when this user may read it. `None` never
    /// matches a recorded program.
    pub exe: Option<PathBuf>,
    /// It runs as the same OS user as this process. False when that cannot be
    /// read (another user's process, or an elevated one): fail closed.
    pub same_user: bool,
}

/// Can [`loopback_peer`] work on this platform at all? (See also [`self_test`].)
pub fn supported() -> bool {
    cfg!(any(windows, target_os = "linux"))
}

/// Who holds the other end of a loopback TCP connection. `local` and `remote`
/// are this side's addresses (`local_addr` and `peer_addr` of the socket this
/// process holds). Both must be loopback. `NotFound` when no such established
/// connection exists (it closed in the meantime).
pub fn loopback_peer(local: SocketAddr, remote: SocketAddr) -> io::Result<Peer> {
    let (local, remote) = (unmap(local), unmap(remote));
    if !local.ip().is_loopback() || !remote.ip().is_loopback() || local.is_ipv4() != remote.is_ipv4() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a loopback connection"));
    }
    imp_peer(local, remote)
}

#[cfg(windows)]
fn imp_peer(local: SocketAddr, remote: SocketAddr) -> io::Result<Peer> {
    windows::peer(local, remote)
}

#[cfg(target_os = "linux")]
fn imp_peer(local: SocketAddr, remote: SocketAddr) -> io::Result<Peer> {
    linux::peer(local, remote)
}

#[cfg(not(any(windows, target_os = "linux")))]
fn imp_peer(_: SocketAddr, _: SocketAddr) -> io::Result<Peer> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "finding a connection's program is not built for this platform"))
}

/// Check, with a real connection inside this process, that [`loopback_peer`]
/// works here: it must find this very process, its program and its user. The
/// bridge runs this at start and stays off if it fails.
pub fn self_test() -> io::Result<()> {
    let listener = bind_loopback(0, false)?;
    listener.set_nonblocking(false)?;
    let client = TcpStream::connect(listener.local_addr()?)?;
    let (server, _) = listener.accept()?;
    let peer = loopback_peer(server.local_addr()?, server.peer_addr()?)?;
    let me = std::process::id();
    let exe = std::env::current_exe()?;
    let same_exe = peer.exe.as_ref().is_some_and(|p| same_file(p, &exe));
    drop((client, server));
    if peer.pid == Some(me) && same_exe && peer.same_user {
        Ok(())
    } else {
        Err(io::Error::other(format!("the connection's program was misread: {peer:?}")))
    }
}

/// Do two paths name the same file (after resolving `\\?\` prefixes and links)?
pub fn same_file(a: &std::path::Path, b: &std::path::Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Listen on `127.0.0.1:port` (or `[::1]:port` when `v6`), never on another
/// address; 0 lets the OS choose. `AddrInUse` when any socket already listens
/// on that port, on any address of either family: Windows would let ours be
/// bound over a program's `0.0.0.0` or `[::]` listener and quietly take its
/// loopback connections. On Windows the address is taken exclusively
/// (`SO_EXCLUSIVEADDRUSE`). The listener is non-blocking, ready for tokio.
pub fn bind_loopback(port: u16, v6: bool) -> io::Result<TcpListener> {
    if port != 0 && port_listened(port)? {
        return Err(io::Error::new(io::ErrorKind::AddrInUse, "another program listens on that port"));
    }
    bind_unchecked(port, v6)
}

/// As [`bind_loopback`] on `127.0.0.1`, then also `[::1]` at the same number
/// when it can be had (so `localhost` works whichever address a browser
/// tries). The check runs once, before either bind.
pub fn bind_loopback_both(port: u16) -> io::Result<(TcpListener, Option<TcpListener>)> {
    let v4 = bind_loopback(port, false)?;
    let actual = v4.local_addr()?.port();
    let v6 = bind_unchecked(actual, true).ok();
    Ok((v4, v6))
}

fn bind_unchecked(port: u16, v6: bool) -> io::Result<TcpListener> {
    let addr = if v6 {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    };
    #[cfg(windows)]
    let listener = windows::bind_exclusive(addr)?;
    // Unix: std's listener sets SO_REUSEADDR only, which lets a new listener
    // reuse a port in TIME_WAIT but never take one that is listening.
    #[cfg(not(windows))]
    let listener = TcpListener::bind(addr)?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

/// Does any socket listen on `port`, on any address of either family?
/// (A check, then a bind: a program that starts listening in between is not
/// seen. It would then get only non-loopback connections, never ours.)
pub fn port_listened(port: u16) -> io::Result<bool> {
    #[cfg(windows)]
    return windows::port_listened(port);
    #[cfg(target_os = "linux")]
    return linux::port_listened(port);
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = port;
        Err(io::Error::new(io::ErrorKind::Unsupported, "listener lookup is not built for this platform"))
    }
}

/// `::ffff:127.0.0.1` is `127.0.0.1`.
fn unmap(a: SocketAddr) -> SocketAddr {
    match a {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => a,
        },
        v4 => v4,
    }
}

/// `/proc/net/tcp` and `tcp6`, parsed. Pure, so it is tested on every platform.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod procfs {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    /// TCP_ESTABLISHED and TCP_LISTEN in the kernel's `st` column.
    pub const ESTABLISHED: u8 = 1;
    pub const LISTEN: u8 = 0x0A;

    /// A connection still owned by its process: established, or closing in
    /// either direction (FIN_WAIT1 4, FIN_WAIT2 5, CLOSE_WAIT 8, LAST_ACK 9,
    /// CLOSING 0B). Not TIME_WAIT (6), CLOSE (7), LISTEN or a handshake.
    pub fn owned(state: u8) -> bool {
        matches!(state, ESTABLISHED | 4 | 5 | 8 | 9 | 0x0B)
    }
    /// Lines read at most, so a huge table cannot keep us busy.
    pub const MAX_LINES: usize = 1 << 20;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Row {
        pub local: SocketAddr,
        pub remote: SocketAddr,
        pub state: u8,
        pub uid: u32,
        pub inode: u64,
    }

    /// Every well-formed row of a `/proc/net/tcp` (`v6` false) or `tcp6`
    /// table; malformed lines are skipped.
    pub fn parse(text: &str, v6: bool) -> Vec<Row> {
        text.lines().skip(1).take(MAX_LINES).filter_map(|l| row(l, v6)).collect()
    }

    fn row(line: &str, v6: bool) -> Option<Row> {
        // sl local rem st tx:rx tr:when retrnsmt uid timeout inode ...
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 {
            return None;
        }
        Some(Row {
            local: addr(f[1], v6)?,
            remote: addr(f[2], v6)?,
            state: u8::from_str_radix(f[3], 16).ok()?,
            uid: f[7].parse().ok()?,
            inode: f[9].parse().ok()?,
        })
    }

    /// `0100007F:0BB8` is 127.0.0.1:3000: the address as the kernel's raw
    /// words printed in hex (so in this machine's byte order), the port in
    /// host order.
    fn addr(s: &str, v6: bool) -> Option<SocketAddr> {
        let (ip, port) = s.split_once(':')?;
        let port = u16::from_str_radix(port, 16).ok()?;
        let word = |i: usize| -> Option<[u8; 4]> {
            let hex = ip.get(i * 8..i * 8 + 8)?;
            Some(u32::from_str_radix(hex, 16).ok()?.to_ne_bytes())
        };
        let ip = if v6 {
            if ip.len() != 32 {
                return None;
            }
            let mut b = [0u8; 16];
            for i in 0..4 {
                b[i * 4..i * 4 + 4].copy_from_slice(&word(i)?);
            }
            IpAddr::V6(Ipv6Addr::from(b))
        } else {
            if ip.len() != 8 {
                return None;
            }
            IpAddr::V4(Ipv4Addr::from(word(0)?))
        };
        Some(SocketAddr::new(ip, port))
    }

    #[cfg(all(test, target_endian = "little"))]
    mod tests {
        use super::*;

        #[test]
        fn reads_the_kernels_tables() {
            let v4 = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0BB8 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 41231 1 0000000000000000 100 0 0 10 0
   1: 0100007F:0BB8 0100007F:D431 01 00000000:00000000 00:00000000 00000000  1000        0 41999 1 0000000000000000 20 4 30 10 -1
   2: garbage
";
            let rows = parse(v4, false);
            assert_eq!(rows.len(), 2, "the malformed line is skipped");
            assert_eq!(rows[1].local, "127.0.0.1:3000".parse().unwrap());
            assert_eq!(rows[1].remote, "127.0.0.1:54321".parse().unwrap());
            assert_eq!((rows[1].state, rows[1].uid, rows[1].inode), (ESTABLISHED, 1000, 41999));
            assert_eq!(rows[0].state, LISTEN, "listening");

            let v6 = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:1435 00000000000000000000000001000000:C350 01 00000000:00000000 00:00000000 00000000  1001        0 7777 1 0000000000000000 20 4 0 10 -1
";
            let rows = parse(v6, true);
            assert_eq!(rows[0].local, "[::1]:5173".parse().unwrap());
            assert_eq!(rows[0].remote, "[::1]:50000".parse().unwrap());
            assert_eq!(rows[0].uid, 1001);
            assert!(parse(v6, false).is_empty(), "a v6 table read as v4 yields nothing");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_loopback_connections_are_looked_up() {
        let lan: SocketAddr = "192.168.1.5:3000".parse().unwrap();
        let lo: SocketAddr = "127.0.0.1:3000".parse().unwrap();
        let lo6: SocketAddr = "[::1]:3000".parse().unwrap();
        for (a, b) in [(lan, lo), (lo, lan), (lo, lo6)] {
            assert_eq!(loopback_peer(a, b).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        }
        let mapped: SocketAddr = "[::ffff:127.0.0.1]:3000".parse().unwrap();
        assert_eq!(unmap(mapped), lo);
    }

    #[test]
    fn the_listener_is_on_loopback_only() {
        for v6 in [false, true] {
            let l = bind_loopback(0, v6).unwrap();
            assert!(l.local_addr().unwrap().ip().is_loopback());
            assert_ne!(l.local_addr().unwrap().port(), 0);
        }
    }
}
