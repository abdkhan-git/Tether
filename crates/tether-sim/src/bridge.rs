//! The localhost bridge (F3) in the simulator: devices share ports with
//! chosen devices, untick some, stop, label them; devices open connections to
//! ports, mostly ones their own log says are shared with them, sometimes any
//! port of any device; a revoked device keeps trying.
//!
//! The sharing device decides with [`Shares::may_open`] (the code the daemon
//! runs), and re-checks its open connections whenever its log changes, as the
//! daemon will. Every connection that is open at the start of a step is
//! judged against what the sharing device itself signed (its own latest grant
//! to that device for that port, not the log's resolution of grants) and its
//! view of membership. At the end, every honest device must resolve the same
//! shares, and labels equal to an oracle over what the devices did.

use std::collections::BTreeMap;

use tether_core::bridge::{clean_label, shareable, Shares};
use tether_core::compute::Capability;
use tether_core::{DeviceId, Op, OpKind, Timestamp, Trust, VersionVector};

use super::{physical, Device, Report, Rng};

/// Ports the devices use; 80 cannot be shared, so nothing may ever reach it.
const PORTS: [u16; 6] = [3000, 5173, 8000, 8080, 1234, 80];

/// Open connections and when each device's connections were last re-checked.
#[derive(Default)]
pub(crate) struct Bridge {
    conns: Vec<Conn>,
    /// Per device, what its log held (operations and membership) at its last re-check.
    seen: BTreeMap<usize, (VersionVector, Trust)>,
}

#[derive(Clone, Copy, Debug)]
struct Conn {
    /// Index of the sharing device.
    on: usize,
    from: DeviceId,
    port: u16,
}

/// One bridge action by a random device.
pub(crate) fn step(
    devices: &mut [Device],
    bridge: &mut Bridge,
    marks: &mut Vec<Op>,
    report: &mut Report,
    now: u64,
    rng: &mut Rng,
) -> Result<(), String> {
    let n = devices.len();
    let d = rng.below(n as u64) as usize;
    let t = physical(now, devices[d].skew_ms);
    let me = devices[d].log.me();
    let others: Vec<DeviceId> = devices.iter().map(|x| x.log.me()).filter(|id| *id != me).collect();
    // Often a port someone is connected to right now, so that changes hit
    // open connections; otherwise any shareable one.
    let busy: Vec<u16> = bridge.conns.iter().filter(|c| c.on == d).map(|c| c.port).collect();
    let port = if !busy.is_empty() && rng.chance(0.6) {
        busy[rng.below(busy.len() as u64) as usize]
    } else {
        PORTS[rng.below(PORTS.len() as u64 - 1) as usize]
    };
    match rng.below(10) {
        // Share a port: each other device ticked or unticked, or left alone.
        0..=1 => {
            for to in others {
                if rng.chance(0.6) {
                    let allowed = rng.chance(0.75);
                    sign(&mut devices[d], OpKind::Grant { to, cap: Capability::PortsConnect(port), allowed }, t, marks);
                    report.port_grants += 1;
                }
            }
        }
        // Stop sharing it with everyone.
        2 => {
            for to in others {
                sign(
                    &mut devices[d],
                    OpKind::Grant { to, cap: Capability::PortsConnect(port), allowed: false },
                    t,
                    marks,
                );
                report.port_grants += 1;
            }
        }
        // Label it (sometimes with characters that must be cleaned first, or
        // clear the label).
        3 => {
            let typed = match rng.below(3) {
                0 => String::new(),
                1 => format!(" dev\u{202E}{}\n", rng.below(100)),
                _ => format!("app {}", rng.below(100)),
            };
            sign(&mut devices[d], OpKind::PortLabel { port, label: clean_label(&typed) }, t, marks);
            report.port_labels += 1;
        }
        // Open a connection: mostly to something this device's log says is
        // shared with it, otherwise to any port of any other device.
        _ => {
            let listed: Vec<(DeviceId, u16)> =
                Shares::from_log(&devices[d].log).shared_with(me).iter().map(|s| (s.on, s.port)).collect();
            let (on_id, port) = if !listed.is_empty() && rng.chance(0.85) {
                listed[rng.below(listed.len() as u64) as usize]
            } else {
                (others[rng.below(others.len() as u64) as usize], PORTS[rng.below(PORTS.len() as u64) as usize])
            };
            let on = devices.iter().position(|x| x.log.me() == on_id).expect("a device of the run");
            if devices[d].partitioned || devices[on].partitioned || devices[on].revoked_after.is_some() {
                return Ok(());
            }
            report.bridge_opens += 1;
            match Shares::from_log(&devices[on].log).may_open(on_id, me, port) {
                Ok(()) => {
                    allowed(&devices[on], me, port)?;
                    bridge.conns.push(Conn { on, from: me, port });
                    report.bridge_accepted += 1;
                }
                Err(_) => report.bridge_refused += 1,
            }
        }
    }
    devices[d].created = devices[d].log.ops_from(me).len() as u64;
    Ok(())
}

/// Between steps: some connections end by themselves; each device whose log
/// changed re-checks its open connections and closes those no longer allowed
/// (the daemon's behaviour); then every open connection is judged.
pub(crate) fn after_step(
    devices: &[Device],
    bridge: &mut Bridge,
    report: &mut Report,
    rng: &mut Rng,
) -> Result<(), String> {
    bridge.conns.retain(|_| !rng.chance(0.01));
    for (on, device) in devices.iter().enumerate() {
        if !bridge.conns.iter().any(|c| c.on == on) {
            continue;
        }
        // "The log changed" means any change to what it holds or to
        // membership. A count of operations is not enough: a revocation adds
        // one operation and can prune exactly one (seed 188 of the first run).
        let held = (device.log.version_vector(), device.log.trust().clone());
        if bridge.seen.get(&on) == Some(&held) {
            continue;
        }
        bridge.seen.insert(on, held);
        let shares = Shares::from_log(&device.log);
        let on_id = device.log.me();
        let before = bridge.conns.len();
        bridge.conns.retain(|c| c.on != on || shares.may_open(on_id, c.from, c.port).is_ok());
        report.bridge_withdrawn += before - bridge.conns.len();
    }
    for c in &bridge.conns {
        if devices[c.on].revoked_after.is_none() {
            allowed(&devices[c.on], c.from, c.port)?;
        }
    }
    Ok(())
}

/// May `from` be connected to `on`'s `port`, judged from what `on` itself
/// signed: its own latest grant to `from` for that port says allowed, `from`
/// is an active member in `on`'s view, and the port is shareable.
fn allowed(on: &Device, from: DeviceId, port: u16) -> Result<(), String> {
    let me = on.log.me();
    let granted = on
        .log
        .ops_from(me)
        .iter()
        .rev()
        .find_map(|op| match op.kind {
            OpKind::Grant { to, cap: Capability::PortsConnect(p), allowed } if to == from && p == port => Some(allowed),
            _ => None,
        })
        .unwrap_or(false);
    if !shareable(port) {
        return Err(format!("{me} let {from} reach port {port}, which cannot be shared"));
    }
    if !granted {
        return Err(format!("{me} let {from} reach port {port} without its own grant"));
    }
    if from == me || !on.log.trust().is_active(from) {
        return Err(format!("{me} let {from} reach port {port}, but it is not an active member"));
    }
    Ok(())
}

fn sign(d: &mut Device, kind: OpKind, t: u64, marks: &mut Vec<Op>) {
    marks.push(d.log.append_local(kind, t).expect("within limits"));
}

/// At the end: every honest device resolves the same shares, and labels equal
/// an oracle over what the devices signed. (Grants themselves are checked
/// against an oracle by the compute model, which covers every capability.)
pub(crate) fn check(devices: &[Device], marks: &[Op]) -> Option<String> {
    let cutoffs: BTreeMap<DeviceId, u64> =
        devices.iter().filter_map(|d| Some((d.log.me(), d.revoked_after?))).collect();
    type Key = (Timestamp, DeviceId, u64);
    let mut latest: BTreeMap<(DeviceId, u16), (Key, &str)> = BTreeMap::new();
    for op in marks.iter().filter(|op| cutoffs.get(&op.device).map_or(true, |c| op.seq <= *c)) {
        if let OpKind::PortLabel { port, label } = &op.kind {
            let key = (op.ts, op.device, op.seq);
            let slot = latest.entry((op.device, *port)).or_insert((key, label));
            if key > slot.0 {
                *slot = (key, label);
            }
        }
    }
    let labels: BTreeMap<(DeviceId, u16), String> =
        latest.into_iter().filter(|(_, (_, l))| !l.is_empty()).map(|(k, (_, l))| (k, l.to_string())).collect();

    let honest: Vec<&Device> = devices.iter().filter(|d| d.revoked_after.is_none()).collect();
    let first = Shares::from_log(&honest[0].log);
    for d in &honest {
        if d.log.port_labels() != labels {
            return Some(format!("{} holds port labels {:?}, expected {labels:?}", d.log.me(), d.log.port_labels()));
        }
        if Shares::from_log(&d.log) != first {
            return Some(format!("{} and {} resolve different shares", d.log.me(), honest[0].log.me()));
        }
    }
    for share in first.all() {
        if !shareable(share.port) || share.to.contains(&share.on) || share.to.is_empty() {
            return Some(format!("an impossible share: {share:?}"));
        }
        if share.label.as_ref() != labels.get(&(share.on, share.port)) {
            return Some(format!("share {:?} shows the wrong label", (share.on, share.port)));
        }
    }
    None
}
