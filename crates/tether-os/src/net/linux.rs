//! Who holds a loopback TCP connection, from `/proc`. Compiled and
//! clippy-checked from Windows; not yet run on a Linux machine (CI runs its
//! tests).

use std::io;
use std::net::SocketAddr;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

use super::procfs::{parse, ESTABLISHED, LISTEN};
use super::Peer;

/// Processes and descriptors looked at, at most, to find a socket's owner.
const MAX_FDS: usize = 1 << 20;

pub(super) fn peer(local: SocketAddr, remote: SocketAddr) -> io::Result<Peer> {
    let table = if local.is_ipv6() { "/proc/net/tcp6" } else { "/proc/net/tcp" };
    let text = std::fs::read_to_string(table)?;
    let row = parse(&text, local.is_ipv6())
        .into_iter()
        .find(|r| r.state == ESTABLISHED && r.local == remote && r.remote == local)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such connection"))?;
    // The kernel names the socket's owner by uid in the table itself.
    let me = std::fs::metadata("/proc/self")?.uid();
    let pid = owner_of(row.inode);
    let exe = pid.and_then(|p| std::fs::read_link(format!("/proc/{p}/exe")).ok());
    Ok(Peer { pid, exe, same_user: row.uid == me })
}

/// Does any socket listen on `port`, on any address of either family?
pub(super) fn port_listened(port: u16) -> io::Result<bool> {
    for (table, v6) in [("/proc/net/tcp", false), ("/proc/net/tcp6", true)] {
        let text = match std::fs::read_to_string(table) {
            Ok(t) => t,
            // No IPv6 in this kernel: nothing listens there.
            Err(e) if v6 && e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        if parse(&text, v6).iter().any(|r| r.state == LISTEN && r.local.port() == port) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The process holding socket `inode`, if this user may see its descriptors.
fn owner_of(inode: u64) -> Option<u32> {
    let target = PathBuf::from(format!("socket:[{inode}]"));
    let mut seen = 0usize;
    for proc in std::fs::read_dir("/proc").ok()?.flatten() {
        let Some(pid) = proc.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
        let Ok(fds) = std::fs::read_dir(proc.path().join("fd")) else { continue };
        for fd in fds.flatten() {
            seen += 1;
            if seen > MAX_FDS {
                return None;
            }
            if std::fs::read_link(fd.path()).is_ok_and(|l| l == target) {
                return Some(pid);
            }
        }
    }
    None
}
