//! Who holds a loopback TCP connection, and exclusive loopback listeners.

use std::io;
use std::mem::{offset_of, size_of};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{AsRawHandle, AsRawSocket, FromRawHandle, OwnedHandle};
use std::path::PathBuf;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicU32, Ordering};

use socket2::{Domain, Protocol, Socket, Type};
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, HANDLE, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
    MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_LAST_ACK, MIB_TCP_STATE_LISTEN, TCP_TABLE_OWNER_PID_CONNECTIONS,
    TCP_TABLE_OWNER_PID_LISTENER,
};
use windows_sys::Win32::Networking::WinSock::{setsockopt, AF_INET, AF_INET6, SOCKET, SOL_SOCKET, SO_EXCLUSIVEADDRUSE};
use windows_sys::Win32::Security::TOKEN_QUERY;
use windows_sys::Win32::System::Threading::{
    OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

use super::Peer;
use crate::local::windows::{current_user_sid, token_user_sid};

/// Times the table is fetched again when it grew between asking its size and
/// reading it.
const TABLE_TRIES: usize = 5;
/// The largest remembered table size (bytes): a hint never makes a fetch
/// allocate more than this up front (about 40,000 IPv4 rows).
const MAX_HINT: u32 = 1 << 20;
/// A connection still owned by its process: established, or closing in either
/// direction (a client that sent its request and half-closed at once is in
/// FIN_WAIT by the time it is looked up). Not listening, not TIME_WAIT (whose
/// owner is gone).
fn owned(state: u32) -> bool {
    (MIB_TCP_STATE_ESTAB as u32..=MIB_TCP_STATE_LAST_ACK as u32).contains(&state)
}
const LISTENING: u32 = MIB_TCP_STATE_LISTEN as u32;

/// One TCP socket from the table: its two ends, its state and its owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Row {
    local: SocketAddr,
    remote: SocketAddr,
    state: u32,
    pid: u32,
}

/// Does any socket listen on `port`, on any address of either family?
/// (Windows lets a listener on `127.0.0.1:port` be bound over one on
/// `0.0.0.0:port` or `[::]:port`, and the more specific one then takes every
/// loopback connection: binding there would quietly take a local program's
/// own traffic.)
pub(super) fn port_listened(port: u16) -> io::Result<bool> {
    for v6 in [false, true] {
        if rows(v6, true)?.iter().any(|r| r.state == LISTENING && r.local.port() == port) {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) fn peer(local: SocketAddr, remote: SocketAddr) -> io::Result<Peer> {
    // The other end is the connection whose local end is our remote one.
    let find = || -> io::Result<u32> {
        rows(local.is_ipv6(), false)?
            .into_iter()
            .find(|r| owned(r.state) && r.local == remote && r.remote == local)
            .map(|r| r.pid)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such connection"))
    };
    let pid = find()?;
    describe(pid, || {
        // While we hold a handle, the id cannot be reused. Check the
        // connection still belongs to it, so a process that ended between the
        // table and `OpenProcess` cannot be mistaken for a new one with its id.
        if find()? == pid {
            Ok(())
        } else {
            Err(io::Error::new(io::ErrorKind::NotFound, "the connection changed hands"))
        }
    })
}

/// Process `pid`'s program and whether it runs as this user. `still_it` runs
/// while the process is held open, to confirm the id still means the same
/// process. A process this user may not open is another user's (or an
/// elevated one): `same_user` false, no path.
fn describe(pid: u32, still_it: impl FnOnce() -> io::Result<()>) -> io::Result<Peer> {
    let process = match open(pid) {
        Ok(h) => h,
        Err(e) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => {
            return Ok(Peer { pid: Some(pid), exe: None, same_user: false });
        }
        Err(e) => return Err(e),
    };
    still_it()?;
    let exe = image_path(&process).ok();
    let same_user = process_user(&process).is_ok_and(|sid| current_user_sid().is_ok_and(|me| me == sid));
    Ok(Peer { pid: Some(pid), exe, same_user })
}

fn open(pid: u32) -> io::Result<OwnedHandle> {
    // SAFETY: plain call; a null result is checked below.
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `h` is a process handle we just opened and own.
    Ok(unsafe { OwnedHandle::from_raw_handle(h) })
}

fn image_path(process: &OwnedHandle) -> io::Result<PathBuf> {
    // Long paths can exceed MAX_PATH; 32,767 is the longest Windows path.
    let mut buf = vec![0u16; 32_768];
    let mut len = buf.len() as u32;
    // SAFETY: `buf` is writable for `len` UTF-16 units; `len` is in-out.
    if unsafe { QueryFullProcessImageNameW(process.as_raw_handle(), PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) }
        == 0
    {
        return Err(io::Error::last_os_error());
    }
    let len = (len as usize).min(buf.len());
    Ok(PathBuf::from(std::ffi::OsString::from_wide(&buf[..len])))
}

fn process_user(process: &OwnedHandle) -> io::Result<String> {
    let mut raw: HANDLE = null_mut();
    // SAFETY: `process` is a valid process handle; `raw` is a valid out-pointer.
    if unsafe { OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY, &mut raw) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call succeeded, so `raw` is a token handle we own.
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    token_user_sid(&token)
}

/// Every TCP connection (or, with `listeners`, every listening socket) of one
/// address family, with its owner.
fn rows(v6: bool, listeners: bool) -> io::Result<Vec<Row>> {
    // The buffer size that last worked for this table. Starting from it saves
    // asking the size first: each fetch walks the whole table, and with a few
    // thousand connections (mostly TIME_WAIT) that is most of a lookup's cost
    // (measured: 3.4 ms a lookup with two fetches per read, on 2,100 rows).
    static SIZE_HINT: [AtomicU32; 4] = [const { AtomicU32::new(0) }; 4];
    let hint = &SIZE_HINT[usize::from(v6) * 2 + usize::from(listeners)];
    let class = if listeners { TCP_TABLE_OWNER_PID_LISTENER } else { TCP_TABLE_OWNER_PID_CONNECTIONS };
    let family = u32::from(if v6 { AF_INET6 } else { AF_INET });
    let mut size = hint.load(Ordering::Relaxed).min(MAX_HINT);
    for _ in 0..TABLE_TRIES {
        // u64 elements: generous alignment for the table's u32 fields.
        let mut buf = vec![0u64; (size as usize).div_ceil(8).max(1)];
        let mut have = (buf.len() * 8) as u32;
        // SAFETY: `buf` is writable for `have` bytes; `have` is in-out and
        // receives the size needed when the buffer is too small.
        let rc = unsafe { GetExtendedTcpTable(buf.as_mut_ptr().cast(), &mut have, 0, family, class, 0) };
        if rc == ERROR_INSUFFICIENT_BUFFER {
            size = have + 4096; // room for a few new connections
            continue;
        }
        if rc != NO_ERROR {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        hint.store(size, Ordering::Relaxed);
        // SAFETY: `buf` is a live, initialised allocation of `buf.len() * 8` bytes.
        let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), buf.len() * 8) };
        let bytes = &bytes[..(have as usize).min(bytes.len())];
        return Ok(if v6 { parse_v6(bytes) } else { parse_v4(bytes) });
    }
    Err(io::Error::other("the connection table kept growing"))
}

/// `count` rows of `T` after a `u32` count, each read only if it lies within `bytes`.
fn table<T: Copy>(bytes: &[u8], first: usize) -> Vec<T> {
    let Some(count) = bytes.get(..4).map(|b| u32::from_ne_bytes([b[0], b[1], b[2], b[3]]) as usize) else {
        return Vec::new();
    };
    (0..count)
        .map_while(|i| {
            let at = first.checked_add(i.checked_mul(size_of::<T>())?)?;
            let row = bytes.get(at..at.checked_add(size_of::<T>())?)?;
            // SAFETY: `row` is exactly `size_of::<T>()` readable bytes, and `T`
            // is a plain C struct of integers and byte arrays, valid for any bits.
            Some(unsafe { row.as_ptr().cast::<T>().read_unaligned() })
        })
        .collect()
}

/// A port as the table stores it: network order in the low 16 bits.
fn port(dw: u32) -> u16 {
    let b = dw.to_ne_bytes();
    u16::from_be_bytes([b[0], b[1]])
}

fn parse_v4(bytes: &[u8]) -> Vec<Row> {
    table::<MIB_TCPROW_OWNER_PID>(bytes, offset_of!(MIB_TCPTABLE_OWNER_PID, table))
        .into_iter()
        .map(|r| Row {
            local: SocketAddr::new(IpAddr::V4(Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes())), port(r.dwLocalPort)),
            remote: SocketAddr::new(IpAddr::V4(Ipv4Addr::from(r.dwRemoteAddr.to_ne_bytes())), port(r.dwRemotePort)),
            state: r.dwState,
            pid: r.dwOwningPid,
        })
        .collect()
}

fn parse_v6(bytes: &[u8]) -> Vec<Row> {
    table::<MIB_TCP6ROW_OWNER_PID>(bytes, offset_of!(MIB_TCP6TABLE_OWNER_PID, table))
        .into_iter()
        .map(|r| Row {
            local: SocketAddr::new(IpAddr::V6(Ipv6Addr::from(r.ucLocalAddr)), port(r.dwLocalPort)),
            remote: SocketAddr::new(IpAddr::V6(Ipv6Addr::from(r.ucRemoteAddr)), port(r.dwRemotePort)),
            state: r.dwState,
            pid: r.dwOwningPid,
        })
        .collect()
}

/// A listener that holds `addr` exclusively: `SO_EXCLUSIVEADDRUSE` is set
/// before binding, so no socket, even one with `SO_REUSEADDR`, can bind the
/// same address while this one lives.
pub(super) fn bind_exclusive(addr: SocketAddr) -> io::Result<TcpListener> {
    let domain = if addr.is_ipv6() { Domain::IPV6 } else { Domain::IPV4 };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    let on: i32 = 1;
    // SAFETY: the socket is open for the whole call; `on` is a live i32 and
    // its size is passed.
    let rc = unsafe {
        setsockopt(
            socket.as_raw_socket() as SOCKET,
            SOL_SOCKET,
            SO_EXCLUSIVEADDRUSE,
            (&on as *const i32).cast(),
            size_of::<i32>() as i32,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    socket.bind(&addr.into())?;
    socket.listen(128)?;
    Ok(socket.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_and_rows_decode() {
        // 3000 is 0x0BB8, stored in network order: the bytes 0B B8.
        assert_eq!(port(u32::from_ne_bytes([0x0B, 0xB8, 0, 0])), 3000);
        let row = MIB_TCPROW_OWNER_PID {
            dwState: MIB_TCP_STATE_ESTAB as u32,
            dwLocalAddr: u32::from_ne_bytes([127, 0, 0, 1]),
            dwLocalPort: u32::from_ne_bytes([0x0B, 0xB8, 0, 0]),
            dwRemoteAddr: u32::from_ne_bytes([127, 0, 0, 1]),
            dwRemotePort: u32::from_ne_bytes([0xD4, 0x31, 0, 0]),
            dwOwningPid: 42,
        };
        let mut bytes = 2u32.to_ne_bytes().to_vec(); // claims two rows, holds one
                                                     // SAFETY: reading a plain C struct as its bytes.
        bytes.extend_from_slice(unsafe {
            std::slice::from_raw_parts(
                (&row as *const MIB_TCPROW_OWNER_PID).cast::<u8>(),
                size_of::<MIB_TCPROW_OWNER_PID>(),
            )
        });
        let rows = parse_v4(&bytes);
        assert_eq!(rows.len(), 1, "a row past the end is not read");
        assert_eq!(rows[0].local, "127.0.0.1:3000".parse().unwrap());
        assert_eq!(rows[0].remote, "127.0.0.1:54321".parse().unwrap());
        assert_eq!(rows[0].pid, 42);
        assert!(parse_v4(&[1, 0]).is_empty(), "a truncated count reads nothing");
    }

    /// Another program's socket, perhaps with `SO_REUSEADDR`, bound and listening.
    fn other(addr: SocketAddr, reuse: bool) -> io::Result<Socket> {
        let s = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
        s.set_reuse_address(reuse)?;
        s.bind(&addr.into())?;
        s.listen(16)?;
        s.set_nonblocking(true)?;
        Ok(s)
    }

    /// What Windows 11 does, measured (2026-11-30): binding a listener's exact
    /// address is refused whether or not it is exclusive (so there is no
    /// control that shows `SO_EXCLUSIVEADDRUSE` changing it here; it is kept
    /// as the documented defence); a wildcard socket on the same port may be
    /// bound and listen even over an exclusive one, but loopback connections
    /// still reach the more specific listener, ours.
    #[test]
    fn an_exclusive_listener_keeps_its_address_and_its_connections() {
        let ours = bind_exclusive("127.0.0.1:0".parse().unwrap()).unwrap();
        ours.set_nonblocking(true).unwrap();
        let addr = ours.local_addr().unwrap();
        assert!(other(addr, false).is_err() && other(addr, true).is_err(), "bound over our address");
        assert!(bind_exclusive(addr).is_err());

        let wildcard = other(format!("0.0.0.0:{}", addr.port()).parse().unwrap(), true).unwrap();
        for _ in 0..5 {
            let _c = std::net::TcpStream::connect(addr).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(20));
            assert!(ours.accept().is_ok(), "a loopback connection missed our listener");
            assert!(wildcard.accept().is_err(), "the wildcard listener took a loopback connection");
        }
    }

    /// No test runs as a second account, but Windows always has listeners of
    /// other users (RPC on 135 as a service account, SMB on 445 as System).
    /// At least one must be told apart from this user; this process must not.
    #[test]
    fn processes_of_other_users_are_not_this_user() {
        let listeners: Vec<u32> = [false, true]
            .into_iter()
            .flat_map(|v6| rows(v6, true).unwrap())
            .filter(|r| r.state == LISTENING)
            .map(|r| r.pid)
            .collect();
        let others = listeners.iter().filter_map(|pid| describe(*pid, || Ok(())).ok()).filter(|p| !p.same_user).count();
        assert!(others > 0, "no listener of another user among {} listeners", listeners.len());
        assert!(describe(std::process::id(), || Ok(())).unwrap().same_user);
    }

    /// The reason for `port_listened`: Windows lets a loopback listener be
    /// bound over a wildcard one, which then loses its loopback connections.
    #[test]
    fn a_wildcard_listener_is_seen_and_would_otherwise_be_shadowed() {
        let theirs = TcpListener::bind("0.0.0.0:0").unwrap();
        let port = theirs.local_addr().unwrap().port();
        assert!(port_listened(port).unwrap());
        let shadow = bind_exclusive(format!("127.0.0.1:{port}").parse().unwrap());
        assert!(shadow.is_ok(), "the control: Windows allows the shadowing bind");

        let free = TcpListener::bind("127.0.0.1:0").unwrap();
        let unused = free.local_addr().unwrap().port();
        drop(free);
        assert!(!port_listened(unused).unwrap());
    }
}
