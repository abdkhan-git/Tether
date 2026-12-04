//! The localhost bridge (F3): share a TCP port on this device's loopback with
//! chosen devices. Design: docs/bridge-design.md.
//!
//! What every device must agree on lives here and in the log: which ports a
//! device shares and with whom (a [`crate::OpKind::Grant`] of
//! [`Capability::PortsConnect`] per device, which, like every grant, is about
//! the device that signed it), their labels ([`crate::OpKind::PortLabel`]),
//! and the decision the sharing device makes for each new connection
//! ([`Shares::may_open`]). Nothing here opens a socket: the daemon does that,
//! and only to its own loopback.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::compute::Capability;
use crate::{DeviceId, OpLog};

/// Ports below this cannot be shared: they belong to the system (SMB, RPC,
/// HTTP servers run as services), never to a dev server.
pub const MIN_PORT: u16 = 1024;
/// Most ports one device shares; and most ports from one device that another
/// listens for, whatever the log says (a compromised device cannot make its
/// peers open thousands of listeners).
pub const MAX_SHARES: usize = 32;
/// Longest label, in bytes.
pub const MAX_LABEL_BYTES: usize = 64;

/// Can `port` be shared at all?
pub fn shareable(port: u16) -> bool {
    port >= MIN_PORT
}

/// Ports that give control of the machine. Sharing one needs a second
/// confirmation, with this reason shown.
pub fn control_port(port: u16) -> Option<&'static str> {
    match port {
        3389 => Some("Remote Desktop"),
        5900..=5903 => Some("VNC remote control"),
        5985 | 5986 => Some("Windows Remote Management"),
        2375 | 2376 => Some("the Docker engine"),
        9222 => Some("a browser's debugger"),
        9229 => Some("Node's debugger"),
        5037 => Some("Android Debug Bridge"),
        _ => None,
    }
}

/// A label as typed, made safe to store and show: one line, no control or
/// bidirectional-override characters, trimmed, at most [`MAX_LABEL_BYTES`]
/// (cut at a character boundary). A label in an operation must already be
/// clean, or the operation is out of limits.
pub fn clean_label(label: &str) -> String {
    let mut out = String::new();
    for c in label.chars().filter(|c| !c.is_control() && !bidi_control(*c)) {
        if out.len() + c.len_utf8() > MAX_LABEL_BYTES {
            break;
        }
        out.push(c);
    }
    out.trim().to_string()
}

fn bidi_control(c: char) -> bool {
    matches!(c, '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// Why a connection to a shared port is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Refuse {
    /// The port cannot be shared at all.
    NotShareable,
    /// The device asking is not an active member.
    NotMember,
    /// This device has not shared the port with the device asking.
    NotShared,
}

/// One port a device shares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Share {
    pub on: DeviceId,
    pub port: u16,
    /// The latest label its device gave it, if any.
    pub label: Option<String>,
    /// The devices that may reach it (all active members).
    pub to: BTreeSet<DeviceId>,
}

/// Every share in force, resolved from one log. A function of the operations
/// held, so every device that holds the same operations has equal `Shares`.
/// Built once per change to the log; the daemon keeps one and asks it for
/// every new connection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Shares {
    members: BTreeSet<DeviceId>,
    shares: BTreeMap<(DeviceId, u16), Share>,
}

impl Shares {
    pub fn from_log(log: &OpLog) -> Shares {
        let mut shares: BTreeMap<(DeviceId, u16), Share> = BTreeMap::new();
        for (on, to, cap) in log.grants() {
            // A grant for a port that cannot be shared is out of limits and
            // never stored; this is a second line.
            let Capability::PortsConnect(port) = cap else { continue };
            if !shareable(port) {
                continue;
            }
            shares
                .entry((on, port))
                .or_insert_with(|| Share { on, port, label: None, to: BTreeSet::new() })
                .to
                .insert(to);
        }
        for ((on, port), label) in log.port_labels() {
            if let Some(share) = shares.get_mut(&(on, port)) {
                share.label = Some(label);
            }
        }
        let members = log.trust().members.keys().copied().filter(|id| log.trust().is_active(*id)).collect();
        Shares { members, shares }
    }

    /// The decision device `on` makes when `from` opens a connection to its
    /// `port`. Checked for every new connection, and again for every open one
    /// whenever the log changes.
    pub fn may_open(&self, on: DeviceId, from: DeviceId, port: u16) -> Result<(), Refuse> {
        if !shareable(port) {
            return Err(Refuse::NotShareable);
        }
        // A device does not bridge to itself: it can dial its own loopback.
        if !self.members.contains(&from) || from == on {
            return Err(Refuse::NotMember);
        }
        match self.shares.get(&(on, port)) {
            Some(share) if share.to.contains(&from) => Ok(()),
            _ => Err(Refuse::NotShared),
        }
    }

    /// The ports `on` shares, lowest first, with whom.
    pub fn shared_by(&self, on: DeviceId) -> Vec<&Share> {
        self.shares.range((on, 0)..=(on, u16::MAX)).map(|(_, s)| s).collect()
    }

    /// What `to` should listen for: every port another device shares with it,
    /// at most [`MAX_SHARES`] per sharing device (the lowest ports), sorted by
    /// device, then port.
    pub fn shared_with(&self, to: DeviceId) -> Vec<&Share> {
        let mut out = Vec::new();
        let mut per_device: BTreeMap<DeviceId, usize> = BTreeMap::new();
        for share in self.shares.values().filter(|s| s.on != to && s.to.contains(&to)) {
            let n = per_device.entry(share.on).or_default();
            if *n < MAX_SHARES {
                *n += 1;
                out.push(share);
            }
        }
        out
    }

    pub fn all(&self) -> impl Iterator<Item = &Share> {
        self.shares.values()
    }
}

/// The bridge connection's ALPN: a QUIC connection used only for bridged
/// streams, never for sync.
pub const ALPN: &[u8] = b"tether-bridge/1";
/// First byte of a stream header.
pub const STREAM_VERSION: u8 = 1;
/// Second byte: what is carried. Only TCP for now.
pub const KIND_TCP: u8 = 0;

/// The header that opens a bridged stream: version, kind, port (big-endian).
pub fn header(port: u16) -> [u8; 4] {
    let [hi, lo] = port.to_be_bytes();
    [STREAM_VERSION, KIND_TCP, hi, lo]
}

/// The port a stream header asks for, if it is a header this version speaks.
pub fn parse_header(h: [u8; 4]) -> Option<u16> {
    (h[0] == STREAM_VERSION && h[1] == KIND_TCP).then(|| u16::from_be_bytes([h[2], h[3]]))
}

/// The one byte that answers a stream header. After `Open` the stream is a pipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Answer {
    Open = 0,
    NotShared = 1,
    NotMember = 2,
    NotShareable = 3,
    /// A different program holds the port now; the share is paused.
    ProgramChanged = 4,
    /// Nothing listens on the port on the sharing device.
    NoListener = 5,
    /// Too many bridged connections, or a malformed header.
    Busy = 6,
}

impl Answer {
    pub fn from_byte(b: u8) -> Option<Answer> {
        Some(match b {
            0 => Answer::Open,
            1 => Answer::NotShared,
            2 => Answer::NotMember,
            3 => Answer::NotShareable,
            4 => Answer::ProgramChanged,
            5 => Answer::NoListener,
            6 => Answer::Busy,
            _ => return None,
        })
    }
}

impl From<Refuse> for Answer {
    fn from(r: Refuse) -> Answer {
        match r {
            Refuse::NotShareable => Answer::NotShareable,
            Refuse::NotMember => Answer::NotMember,
            Refuse::NotShared => Answer::NotShared,
        }
    }
}

/// Most bytes read from a new local connection to judge its `Host` header.
pub const MAX_PEEK: usize = 8192;

/// What the first bytes of a new local connection say about DNS rebinding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostCheck {
    /// Not enough bytes yet to tell.
    NeedMore,
    /// Not an HTTP/1.x request: a browser cannot send it, so it passes.
    NotHttp,
    /// An HTTP request addressed to this machine by a loopback name.
    Local,
    /// An HTTP request addressed to another name (a rebinding page), with no
    /// `Host`, with several, or with headers past [`MAX_PEEK`]: refused.
    Foreign,
}

const METHODS: [&str; 9] = ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE"];

/// Judge the first bytes of a connection to a forwarded port. A web page the
/// user visits can make the browser connect to `localhost:3000` under the
/// page's own name (DNS rebinding); every such request carries that name in
/// `Host`. Only loopback names pass: `localhost`, `*.localhost`, `127.0.0.1`
/// and `[::1]`, any port.
pub fn check_host(bytes: &[u8]) -> HostCheck {
    let longest = METHODS.iter().map(|m| m.len()).max().unwrap_or(0);
    let token_end = bytes.iter().position(|b| *b == b' ');
    let token = &bytes[..token_end.unwrap_or(bytes.len())];
    if !token.iter().all(u8::is_ascii_uppercase) || token.len() > longest {
        return HostCheck::NotHttp;
    }
    let Some(_) = token_end else {
        // An uppercase word with no space yet: wait, unless it cannot be a method.
        let prefix = METHODS.iter().any(|m| m.as_bytes().starts_with(token));
        return if prefix { HostCheck::NeedMore } else { HostCheck::NotHttp };
    };
    if !METHODS.iter().any(|m| m.as_bytes() == token) {
        return HostCheck::NotHttp;
    }
    let Some(end) = find(bytes, b"\r\n\r\n") else {
        return if bytes.len() >= MAX_PEEK { HostCheck::Foreign } else { HostCheck::NeedMore };
    };
    if end > MAX_PEEK {
        return HostCheck::Foreign;
    }
    let Ok(head) = std::str::from_utf8(&bytes[..end]) else { return HostCheck::Foreign };
    let hosts: Vec<&str> = head
        .split("\r\n")
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| name.trim().eq_ignore_ascii_case("host"))
        .map(|(_, value)| value.trim())
        .collect();
    match hosts.as_slice() {
        [one] if local_name(one) => HostCheck::Local,
        _ => HostCheck::Foreign,
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// `localhost:3000`, `app.localhost`, `127.0.0.1:5173`, `[::1]:8080`.
fn local_name(host: &str) -> bool {
    let name = if let Some(rest) = host.strip_prefix('[') {
        match rest.split_once(']') {
            Some((inside, port)) if port.is_empty() || port.starts_with(':') => return inside == "::1",
            _ => return false,
        }
    } else {
        host.split(':').next().unwrap_or("")
    };
    let name = name.to_ascii_lowercase();
    name == "localhost" || name.ends_with(".localhost") || name == "127.0.0.1"
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DeviceKey, Op, OpKind};

    #[test]
    fn headers_round_trip_and_answers_decode() {
        for port in [1024, 3000, u16::MAX] {
            assert_eq!(parse_header(header(port)), Some(port));
        }
        assert_eq!(parse_header([2, 0, 0x0B, 0xB8]), None, "another version");
        assert_eq!(parse_header([1, 1, 0x0B, 0xB8]), None, "another kind");
        for b in 0..=6 {
            assert_eq!(Answer::from_byte(b).map(|a| a as u8), Some(b));
        }
        assert_eq!(Answer::from_byte(7), None);
    }

    #[test]
    fn only_requests_to_loopback_names_pass_the_host_check() {
        let req = |host: &str| format!("GET / HTTP/1.1\r\nHost: {host}\r\nAccept: */*\r\n\r\n").into_bytes();
        for ok in ["localhost:3000", "LOCALHOST", "app.localhost:5173", "127.0.0.1:8080", "[::1]:3000", "[::1]"] {
            assert_eq!(check_host(&req(ok)), HostCheck::Local, "{ok}");
        }
        for bad in [
            "evil.example",
            "evil.example:3000",
            "127.0.0.1.evil.example",
            "localhost.evil.example",
            "[::2]:3000",
            "192.168.1.5:3000",
            "[::1]x",
            "",
        ] {
            assert_eq!(check_host(&req(bad)), HostCheck::Foreign, "{bad}");
        }
        // No Host, or two of them.
        assert_eq!(check_host(b"GET / HTTP/1.0\r\n\r\n"), HostCheck::Foreign);
        let two = b"GET / HTTP/1.1\r\nHost: localhost\r\nhost: evil.example\r\n\r\n";
        assert_eq!(check_host(two), HostCheck::Foreign);
        // WebSocket upgrades are requests too.
        let ws = b"GET /hmr HTTP/1.1\r\nHost: evil.example\r\nUpgrade: websocket\r\n\r\n";
        assert_eq!(check_host(ws), HostCheck::Foreign);
    }

    #[test]
    fn the_host_check_waits_for_whole_headers_and_lets_other_protocols_through() {
        assert_eq!(check_host(b""), HostCheck::NeedMore);
        assert_eq!(check_host(b"GE"), HostCheck::NeedMore);
        assert_eq!(check_host(b"GET / HTTP/1.1\r\nHost: localhost"), HostCheck::NeedMore);
        assert_eq!(check_host(&[0x16, 0x03, 0x01, 0x02, 0x00]), HostCheck::NotHttp, "a TLS hello");
        assert_eq!(check_host(b"PRI * HTTP/2.0\r\n"), HostCheck::NotHttp);
        assert_eq!(check_host(b"SSH-2.0-OpenSSH\r\n"), HostCheck::NotHttp);
        assert_eq!(check_host(b"XYZ"), HostCheck::NotHttp, "not the start of any method");
        // Headers that never end within the limit are refused.
        let mut long = b"GET / HTTP/1.1\r\nX: ".to_vec();
        long.resize(MAX_PEEK, b'a');
        assert_eq!(check_host(&long), HostCheck::Foreign);
    }

    #[test]
    fn labels_are_cleaned_and_bounded() {
        assert_eq!(clean_label("  Vite dev  "), "Vite dev");
        assert_eq!(clean_label("a\u{202E}b\nc\u{0007}"), "abc");
        let long = "é".repeat(40); // 80 bytes
        let cut = clean_label(&long);
        assert!(cut.len() <= MAX_LABEL_BYTES && cut.chars().all(|c| c == 'é'));
        assert_eq!(clean_label(&cut), cut, "cleaning is idempotent");
    }

    #[test]
    fn only_unprivileged_ports_are_shareable_and_control_ports_are_named() {
        assert!(!shareable(0) && !shareable(80) && !shareable(445) && !shareable(1023));
        assert!(shareable(1024) && shareable(3000) && shareable(u16::MAX));
        assert!(control_port(3389).is_some() && control_port(9229).is_some());
        assert!(control_port(3000).is_none() && control_port(5173).is_none());
    }

    /// Three paired devices: A (root), B and C, all holding the same log.
    fn group() -> Vec<OpLog> {
        let mut logs: Vec<OpLog> = (1..=3).map(|i| OpLog::new(DeviceKey::for_test(i))).collect();
        let root = logs[0].me();
        for i in 1..3 {
            let id = logs[i].me();
            logs[0].append_local(OpKind::DeviceAdded { device: id, name: format!("d{i}") }, 1_000).unwrap();
            logs[i].set_root(root);
        }
        sync_all(&mut logs, 1_000);
        logs
    }

    fn sync_all(logs: &mut [OpLog], t: u64) {
        let all: Vec<Op> = logs.iter().flat_map(|l| l.all_ops().cloned().collect::<Vec<_>>()).collect();
        for log in logs.iter_mut() {
            log.apply_batch(all.clone(), t);
        }
    }

    fn share(log: &mut OpLog, to: DeviceId, port: u16, allowed: bool, t: u64) {
        log.append_local(OpKind::Grant { to, cap: Capability::PortsConnect(port), allowed }, t).unwrap();
    }

    #[test]
    fn a_port_is_reachable_only_by_the_devices_its_own_device_shared_it_with() {
        let mut logs = group();
        let (a, b, c) = (logs[0].me(), logs[1].me(), logs[2].me());
        share(&mut logs[0], b, 3000, true, 2_000);
        // C shares *its own* 3000 with B. That gives B nothing on A.
        share(&mut logs[2], b, 3000, true, 2_000);
        share(&mut logs[2], b, 5173, true, 2_000);
        logs[0].append_local(OpKind::PortLabel { port: 3000, label: "Vite".into() }, 2_000).unwrap();
        sync_all(&mut logs, 2_000);

        for log in &logs {
            let s = Shares::from_log(log);
            assert_eq!(s.may_open(a, b, 3000), Ok(()));
            assert_eq!(s.may_open(a, c, 3000), Err(Refuse::NotShared), "not shared with C");
            assert_eq!(s.may_open(a, b, 3001), Err(Refuse::NotShared), "another port");
            assert_eq!(s.may_open(a, b, 5173), Err(Refuse::NotShared), "C sharing its 5173 opens nothing on A");
            assert_eq!(s.may_open(c, b, 3000), Ok(()), "C's own share");
            assert_eq!(s.may_open(c, a, 3000), Err(Refuse::NotShared));
            assert_eq!(s.may_open(a, b, 80), Err(Refuse::NotShareable));
            assert_eq!(s.shared_by(a)[0].label.as_deref(), Some("Vite"));
            let for_b: Vec<(DeviceId, u16)> = s.shared_with(b).iter().map(|s| (s.on, s.port)).collect();
            assert_eq!(for_b.len(), 3);
            assert!(for_b.contains(&(a, 3000)) && for_b.contains(&(c, 3000)));
            assert!(s.shared_with(a).is_empty() && s.shared_with(c).is_empty());
        }
        assert_eq!(Shares::from_log(&logs[0]), Shares::from_log(&logs[1]));
        assert_eq!(Shares::from_log(&logs[1]), Shares::from_log(&logs[2]));
    }

    #[test]
    fn stopping_a_share_and_revoking_a_device_take_effect() {
        let mut logs = group();
        let (a, b, c) = (logs[0].me(), logs[1].me(), logs[2].me());
        share(&mut logs[0], b, 5173, true, 2_000);
        share(&mut logs[0], c, 5173, true, 2_000);
        sync_all(&mut logs, 2_000);
        assert_eq!(Shares::from_log(&logs[0]).may_open(a, b, 5173), Ok(()));

        // Unticking B leaves C.
        share(&mut logs[0], b, 5173, false, 3_000);
        let s = Shares::from_log(&logs[0]);
        assert_eq!(s.may_open(a, b, 5173), Err(Refuse::NotShared));
        assert_eq!(s.may_open(a, c, 5173), Ok(()));

        // Revoking C: refused, as a non-member, and nothing is shared with it.
        let cutoff = logs[0].ops_from(c).len() as u64;
        logs[0].append_local(OpKind::DeviceRevoked { device: c, after_seq: cutoff }, 4_000).unwrap();
        let s = Shares::from_log(&logs[0]);
        assert_eq!(s.may_open(a, c, 5173), Err(Refuse::NotMember));
        assert!(s.shared_by(a).is_empty());
    }

    #[test]
    fn the_latest_grant_wins_whatever_order_they_arrive_in() {
        let mut logs = group();
        let (a, b) = (logs[0].me(), logs[1].me());
        share(&mut logs[0], b, 8080, true, 2_000);
        share(&mut logs[0], b, 8080, false, 3_000);
        share(&mut logs[0], b, 8080, true, 4_000);
        let mut ops: Vec<Op> = logs[0].ops_from(a).to_vec();
        ops.reverse();
        logs[1].apply_batch(ops, 5_000);
        assert_eq!(Shares::from_log(&logs[1]).may_open(a, b, 8080), Ok(()));
    }

    #[test]
    fn a_listener_takes_at_most_max_shares_from_one_device() {
        let mut logs = group();
        let (a, b, c) = (logs[0].me(), logs[1].me(), logs[2].me());
        for port in 0..(MAX_SHARES as u16 + 10) {
            share(&mut logs[0], b, 4000 + port, true, 2_000);
        }
        share(&mut logs[2], b, 9000, true, 2_000);
        sync_all(&mut logs, 2_000);
        let s = Shares::from_log(&logs[1]);
        let from_a: Vec<u16> = s.shared_with(b).iter().filter(|s| s.on == a).map(|s| s.port).collect();
        assert_eq!(from_a, (4000..4000 + MAX_SHARES as u16).collect::<Vec<_>>(), "the lowest ports");
        assert!(s.shared_with(b).iter().any(|s| s.on == c), "another device's share still counts");
    }

    #[test]
    fn grants_for_privileged_ports_and_dirty_labels_are_refused() {
        let mut logs = group();
        let b = logs[1].me();
        let cap = Capability::PortsConnect(445);
        assert!(logs[0].append_local(OpKind::Grant { to: b, cap, allowed: true }, 2_000).is_err());
        let dirty = OpKind::PortLabel { port: 3000, label: "a\u{202E}b".into() };
        assert!(logs[0].append_local(dirty, 2_000).is_err());
        let long = OpKind::PortLabel { port: 3000, label: "x".repeat(MAX_LABEL_BYTES + 1) };
        assert!(logs[0].append_local(long, 2_000).is_err());
        let low = OpKind::PortLabel { port: 22, label: "ssh".into() };
        assert!(logs[0].append_local(low, 2_000).is_err());
        // The same, signed by a member and received, is not stored.
        let key = DeviceKey::for_test(1);
        let forged = Op::sign(
            &key,
            1 + logs[0].ops_from(key.id()).len() as u64,
            logs[1].clock(),
            OpKind::Grant { to: b, cap, allowed: true },
        );
        assert!(!crate::limits::op_within_limits(&forged));
    }

    #[test]
    fn a_device_never_bridges_to_itself() {
        let mut logs = group();
        let a = logs[0].me();
        share(&mut logs[0], a, 3000, true, 2_000);
        assert_eq!(Shares::from_log(&logs[0]).may_open(a, a, 3000), Err(Refuse::NotMember));
    }
}
