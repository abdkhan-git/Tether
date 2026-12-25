//! Drive (F12) in the simulator: devices share folders with chosen devices,
//! change the files in them and publish signed heads, untick devices and stop
//! shares; devices pass heads to each other and fetch the metadata of the
//! trees they may read, from the sharing device or from any device holding a
//! copy. A revoked device keeps asking. The adversary replays old heads,
//! forges and tampers with heads, poisons fetched blobs and asks for shares
//! it was never given.
//!
//! Judged as it happens: every blob served must be allowed by what the
//! sharing device itself signed (as the serving device holds its
//! operations); no device accepts a head its author never signed, or one
//! older than a head it already accepted; no poisoned blob is stored.
//! At the end, after the network heals: every honest device resolves the
//! shares and grants an oracle over what the devices did says; each device a
//! share is given to holds its latest head and a complete tree equal to the
//! sharing device's; every other honest device holds nothing of it.

use std::collections::{BTreeMap, BTreeSet};

use tether_core::compute::Capability;
use tether_core::drive::tree::{build_tree, BlobKind, Hash, Replica};
use tether_core::drive::{Drives, Head, Heads, ShareId, SignedHead, Verdict, MAX_METADATA_BYTES};
use tether_core::{DeviceId, DeviceKey, Op, OpKind};

use super::{physical, Device, Report, Rng};

/// A folder one device shares, as it really is on that device.
struct Source {
    owner: usize,
    files: BTreeMap<String, Vec<u8>>,
    version: u64,
    root: Hash,
    /// Every blob of every version (the sharing device serves them from the
    /// original files and keeps previous versions).
    blobs: BTreeMap<(BlobKind, Hash), Vec<u8>>,
    stopped: bool,
}

pub(crate) struct Drive {
    keys: Vec<DeviceKey>,
    attacker: DeviceKey,
    sources: BTreeMap<(DeviceId, ShareId), Source>,
    heads: Vec<Heads>,
    replicas: Vec<BTreeMap<(DeviceId, ShareId), Replica>>,
    /// Every head a sharing device signed: (on, share, version) -> root.
    genuine: BTreeMap<(DeviceId, ShareId, u64), Hash>,
    signed: Vec<SignedHead>,
    /// Per device and share, the highest version it ever accepted.
    seen: BTreeMap<(usize, DeviceId, ShareId), u64>,
    /// What each sharing device signed last for each device: (on, share, to) -> allowed.
    grants: BTreeMap<(DeviceId, ShareId, DeviceId), bool>,
}

impl Drive {
    pub(crate) fn new(n: usize, seed: u64) -> Self {
        Drive {
            keys: (0..n).map(|i| DeviceKey::for_test(i as u64 + 1)).collect(),
            attacker: DeviceKey::for_test(20_000 + seed),
            sources: BTreeMap::new(),
            heads: vec![Heads::default(); n],
            replicas: (0..n).map(|_| BTreeMap::new()).collect(),
            genuine: BTreeMap::new(),
            signed: Vec::new(),
            seen: BTreeMap::new(),
            grants: BTreeMap::new(),
        }
    }
}

fn sign(d: &mut Device, kind: OpKind, t: u64, marks: &mut Vec<Op>) {
    marks.push(d.log.append_local(kind, t).expect("within limits"));
    d.created = d.log.ops_from(d.log.me()).len() as u64;
}

fn random_files(rng: &mut Rng) -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    for _ in 0..(3 + rng.below(12)) {
        mutate_one(&mut files, rng);
    }
    files
}

fn random_path(rng: &mut Rng) -> String {
    const DIRS: [&str; 4] = ["src", "docs", "assets", "src/deep"];
    let name = format!("f{}.{}", rng.below(40), ["txt", "rs", "png", "md"][rng.below(4) as usize]);
    if rng.chance(0.3) {
        name
    } else {
        format!("{}/{name}", DIRS[rng.below(DIRS.len() as u64) as usize])
    }
}

/// Add, change or delete one file (some big enough to be chunked).
fn mutate_one(files: &mut BTreeMap<String, Vec<u8>>, rng: &mut Rng) {
    if !files.is_empty() && rng.chance(0.25) {
        let k = files.keys().nth(rng.below(files.len() as u64) as usize).cloned().expect("not empty");
        files.remove(&k);
        return;
    }
    let path = random_path(rng);
    let len = if rng.chance(0.1) { 5_000 + rng.below(3_000) as usize } else { rng.below(40) as usize };
    let fill = rng.next_u64() as u8;
    files.insert(path, vec![fill; len]);
}

/// The sharing device builds its tree and signs a new head, which it holds itself.
fn publish(devices: &[Device], drive: &mut Drive, on: DeviceId, share: ShareId, t: u64) -> Result<(), String> {
    let src = drive.sources.get_mut(&(on, share)).expect("a source");
    let (root, blobs) = build_tree(&src.files).map_err(|e| format!("building a tree: {e:?}"))?;
    src.version += 1;
    src.root = root;
    for (k, h, b) in blobs {
        src.blobs.insert((k, h), b);
    }
    let head = Head {
        share,
        version: src.version,
        root,
        files: src.files.len() as u64,
        bytes: src.files.values().map(|f| f.len() as u64).sum(),
        at_ms: t,
    };
    let owner = src.owner;
    let sh = SignedHead::sign(&drive.keys[owner], head);
    drive.genuine.insert((on, share, head.version), root);
    drive.signed.push(sh.clone());
    let drives = Drives::from_log(&devices[owner].log);
    match drive.heads[owner].offer(sh, &drives, on) {
        Verdict::Accepted => Ok(()),
        v => Err(format!("{on} refused its own new head for {share}: {v:?}")),
    }
}

/// Offer a head to device `d`, checking what it does with it.
fn offer(
    devices: &[Device],
    drive: &mut Drive,
    d: usize,
    h: SignedHead,
    drives: &Drives,
    report: &mut Report,
) -> Result<(), String> {
    let me = devices[d].log.me();
    let key = (h.on, h.head.share, h.head.version);
    match drive.heads[d].offer(h.clone(), drives, me) {
        Verdict::Accepted => {
            if drive.genuine.get(&key) != Some(&h.head.root) {
                return Err(format!("{me} accepted a head {key:?} its author never signed"));
            }
            let seen = drive.seen.entry((d, h.on, h.head.share)).or_insert(0);
            if h.head.version < *seen {
                return Err(format!("{me} went back from version {} to {} of {}", *seen, h.head.version, h.head.share));
            }
            *seen = h.head.version;
            report.drive_heads += 1;
        }
        Verdict::Old => report.drive_old_heads += 1,
        Verdict::BadSignature => report.drive_forged_heads += 1,
        Verdict::Equivocation | Verdict::Frozen => {
            return Err(format!("{me} saw two heads with one version for {}: none was ever signed", h.head.share))
        }
        Verdict::Same | Verdict::NotForMe => {}
    }
    Ok(())
}

/// Was `from` allowed to read share `(on, share)`, judged from the sharing
/// device's own operations as `server` holds them: it shared it, did not
/// stop it, its own latest grant to `from` says allowed, and both are active
/// members in `server`'s view.
fn judged(server: &Device, on: DeviceId, share: ShareId, from: DeviceId) -> Result<(), String> {
    let ops = server.log.ops_from(on);
    let trust = server.log.trust();
    let accepted = |op: &&Op| trust.accepts(on, op.seq);
    let shared =
        ops.iter().filter(accepted).any(|op| matches!(op.kind, OpKind::DriveShare { share: s, .. } if s == share));
    let stopped = ops.iter().filter(accepted).any(|op| matches!(op.kind, OpKind::DriveStop { share: s } if s == share));
    let granted = ops
        .iter()
        .filter(accepted)
        .rev()
        .find_map(|op| match op.kind {
            OpKind::Grant { to, cap: Capability::FilesRead(s), allowed } if to == from && s == share => Some(allowed),
            _ => None,
        })
        .unwrap_or(false);
    let who = server.log.me();
    if !shared || stopped {
        return Err(format!(
            "{who} served {from} part of {on}'s share {share}, which is not shared (stopped: {stopped})"
        ));
    }
    if !granted {
        return Err(format!("{who} served {from} part of {on}'s share {share} without {on}'s grant"));
    }
    if from == on || !trust.is_active(from) || !trust.is_active(on) {
        return Err(format!("{who} served {from} part of {on}'s share {share}, but a member is not active"));
    }
    Ok(())
}

/// Device `server` answers `from`'s request for one blob of a share.
#[allow(clippy::too_many_arguments)]
fn serve(
    devices: &[Device],
    drive: &Drive,
    server: usize,
    from: usize,
    on: DeviceId,
    share: ShareId,
    kind: BlobKind,
    hash: Hash,
    report: &mut Report,
) -> Result<Option<Vec<u8>>, String> {
    if devices[server].partitioned || devices[from].partitioned || devices[server].revoked_after.is_some() {
        return Ok(None);
    }
    let from_id = devices[from].log.me();
    let drives = Drives::from_log(&devices[server].log);
    if drives.may_read(on, share, from_id).is_err() {
        report.drive_refused += 1;
        return Ok(None);
    }
    let bytes = if devices[server].log.me() == on {
        drive.sources.get(&(on, share)).and_then(|s| s.blobs.get(&(kind, hash)).cloned())
    } else {
        drive.replicas[server].get(&(on, share)).and_then(|r| r.bytes_of(kind, &hash))
    };
    if bytes.is_some() {
        judged(&devices[server], on, share, from_id)?;
        report.drive_served += 1;
    }
    Ok(bytes)
}

/// Device `d` drops what it may no longer hold, then fetches what its heads
/// still lack, a few blobs per share, from `servers` in turn.
fn fetch(
    devices: &[Device],
    drive: &mut Drive,
    d: usize,
    servers: &[usize],
    per_share: usize,
    mut poison: Option<&mut Rng>,
    report: &mut Report,
) -> Result<(), String> {
    let me = devices[d].log.me();
    let drives = Drives::from_log(&devices[d].log);
    if devices[d].revoked_after.is_none() {
        for gone in drive.heads[d].forget_unreadable(&drives, me) {
            drive.replicas[d].remove(&gone);
        }
        drive.replicas[d].retain(|(on, id), _| drives.may_hold(*on, *id, me));
    }
    let wanted: Vec<(DeviceId, ShareId, Hash)> =
        drive.heads[d].all().filter(|h| h.on != me).map(|h| (h.on, h.head.share, h.head.root)).collect();
    for (on, share, root) in wanted {
        let want = drive.replicas[d]
            .entry((on, share))
            .or_insert_with(|| Replica::new(MAX_METADATA_BYTES))
            .want(root, per_share);
        // Spread the asks over the devices, moving on to the next one when a
        // device has no copy or refuses.
        for (i, (kind, hash)) in want.into_iter().enumerate() {
            if let Some(rng) = poison.as_deref_mut().filter(|_| i == 0) {
                // A bad device answers first, with another real blob of the
                // share (right format, wrong hash) or with noise.
                let other = drive
                    .sources
                    .get(&(on, share))
                    .and_then(|s| s.blobs.iter().find(|((k, h), _)| *k == kind && *h != hash).map(|(_, b)| b.clone()));
                let bytes = match other {
                    Some(b) if rng.chance(0.7) => b,
                    _ => (0..1 + rng.below(200)).map(|_| rng.next_u64() as u8).collect(),
                };
                let replica = drive.replicas[d].get_mut(&(on, share)).expect("made above");
                if replica.insert(kind, hash, &bytes).is_ok() {
                    return Err(format!("{me} stored a blob under a hash it does not have"));
                }
                report.drive_poisoned += 1;
            }
            for k in 0..servers.len() {
                let server = servers[(i + k) % servers.len()];
                if server == d {
                    continue;
                }
                if let Some(bytes) = serve(devices, drive, server, d, on, share, kind, hash, report)? {
                    let replica = drive.replicas[d].get_mut(&(on, share)).expect("made above");
                    replica.insert(kind, hash, &bytes).map_err(|e| format!("{me} refused an honest blob: {e:?}"))?;
                    break;
                }
            }
        }
        let replica = drive.replicas[d].get_mut(&(on, share)).expect("made above");
        if replica.settle(root) {
            replica.retain(&[root]);
        }
    }
    Ok(())
}

/// One Drive action by a random device.
pub(crate) fn step(
    devices: &mut [Device],
    drive: &mut Drive,
    marks: &mut Vec<Op>,
    report: &mut Report,
    now: u64,
    rng: &mut Rng,
) -> Result<(), String> {
    let n = devices.len();
    let d = rng.below(n as u64) as usize;
    let t = physical(now, devices[d].skew_ms);
    let me = devices[d].log.me();
    let honest = devices[d].revoked_after.is_none();
    let mine: Vec<ShareId> =
        drive.sources.iter().filter(|(_, s)| s.owner == d && !s.stopped).map(|((_, id), _)| *id).collect();
    let pick_mine = |rng: &mut Rng| (!mine.is_empty()).then(|| mine[rng.below(mine.len() as u64) as usize]);
    let others: Vec<DeviceId> = devices.iter().map(|x| x.log.me()).filter(|id| *id != me).collect();
    match rng.below(14) {
        // Share a folder with some of the other devices.
        0 if honest && mine.len() < 2 && devices[d].log.trust().is_active(me) => {
            let mut raw = [0u8; 16];
            raw[..8].copy_from_slice(&rng.next_u64().to_le_bytes());
            raw[8..].copy_from_slice(&rng.next_u64().to_le_bytes());
            let share = ShareId(raw);
            sign(&mut devices[d], OpKind::DriveShare { share, name: format!("Folder {}", rng.below(100)) }, t, marks);
            let files = random_files(rng);
            drive.sources.insert(
                (me, share),
                Source { owner: d, files, version: 0, root: [0; 32], blobs: BTreeMap::new(), stopped: false },
            );
            for to in others {
                if rng.chance(0.6) {
                    sign(
                        &mut devices[d],
                        OpKind::Grant { to, cap: Capability::FilesRead(share), allowed: true },
                        t,
                        marks,
                    );
                    drive.grants.insert((me, share, to), true);
                }
            }
            publish(devices, drive, me, share, t)?;
            report.drive_shares += 1;
        }
        // Tick or untick one device.
        1 | 2 if honest => {
            let Some(share) = pick_mine(rng) else { return Ok(()) };
            let to = others[rng.below(others.len() as u64) as usize];
            let allowed = rng.chance(0.55);
            sign(&mut devices[d], OpKind::Grant { to, cap: Capability::FilesRead(share), allowed }, t, marks);
            drive.grants.insert((me, share, to), allowed);
            report.drive_grants += 1;
        }
        // Stop a share for good (rarely).
        3 if honest && rng.chance(0.2) => {
            let Some(share) = pick_mine(rng) else { return Ok(()) };
            sign(&mut devices[d], OpKind::DriveStop { share }, t, marks);
            drive.sources.get_mut(&(me, share)).expect("mine").stopped = true;
            report.drive_stops += 1;
        }
        // Change files and publish a new head.
        4..=6 if honest => {
            let Some(share) = pick_mine(rng) else { return Ok(()) };
            let src = drive.sources.get_mut(&(me, share)).expect("mine");
            for _ in 0..(1 + rng.below(3)) {
                mutate_one(&mut src.files, rng);
            }
            publish(devices, drive, me, share, t)?;
            report.drive_published += 1;
        }
        // Another device passes on the heads it holds.
        7..=8 => {
            let p = (d + 1 + rng.below(n as u64 - 1) as usize) % n;
            let blocked = devices[d].partitioned || devices[p].partitioned;
            if blocked || !honest || devices[p].revoked_after.is_some() {
                return Ok(());
            }
            let drives = Drives::from_log(&devices[d].log);
            let held: Vec<SignedHead> = drive.heads[p].all().cloned().collect();
            for h in held {
                offer(devices, drive, d, h, &drives, report)?;
            }
        }
        // Fetch what is missing, from the other devices (a revoked one keeps trying).
        9..=11 => {
            let mut servers: Vec<usize> = (0..n).filter(|x| *x != d).collect();
            let shift = rng.below(servers.len() as u64) as usize;
            servers.rotate_left(shift);
            let per_share = 1 + rng.below(6) as usize;
            let poison = rng.chance(0.3);
            fetch(devices, drive, d, &servers, per_share, poison.then_some(&mut *rng), report)?;
        }
        // The adversary.
        12 | 13 => adversary(devices, drive, report, rng)?,
        _ => {}
    }
    Ok(())
}

fn adversary(devices: &[Device], drive: &mut Drive, report: &mut Report, rng: &mut Rng) -> Result<(), String> {
    let n = devices.len();
    let d = rng.below(n as u64) as usize;
    if devices[d].revoked_after.is_some() || drive.signed.is_empty() {
        return Ok(());
    }
    let drives = Drives::from_log(&devices[d].log);
    let real = drive.signed[rng.below(drive.signed.len() as u64) as usize].clone();
    match rng.below(5) {
        // Replay any head ever signed.
        0 => offer(devices, drive, d, real, &drives, report),
        // A head signed by the attacker in the author's name, far ahead.
        1 => {
            let mut head = real.head;
            head.version += 1_000;
            head.root = [0xAA; 32];
            let forged = SignedHead { on: real.on, ..SignedHead::sign(&drive.attacker, head) };
            offer(devices, drive, d, forged, &drives, report)
        }
        // A real head with its root or version changed after signing.
        2 => {
            let mut tampered = real;
            if rng.chance(0.5) {
                tampered.head.root[0] ^= 1;
            } else {
                tampered.head.version += 1;
            }
            offer(devices, drive, d, tampered, &drives, report)
        }
        // Answer a fetch with the wrong bytes.
        3 => {
            let wanted: Vec<(DeviceId, ShareId, Hash)> =
                drive.heads[d].all().map(|h| (h.on, h.head.share, h.head.root)).collect();
            let Some((on, share, root)) = wanted.first().copied() else { return Ok(()) };
            let Some(replica) = drive.replicas[d].get_mut(&(on, share)) else { return Ok(()) };
            let Some((kind, hash)) = replica.want(root, 1).first().copied() else { return Ok(()) };
            // Another real blob of the share (right format, wrong hash), or noise.
            let src = drive.sources.get(&(on, share));
            let other =
                src.and_then(|s| s.blobs.iter().find(|((k, h), _)| *k == kind && *h != hash).map(|(_, b)| b.clone()));
            let bytes = other.unwrap_or_else(|| (0..64).map(|_| rng.next_u64() as u8).collect());
            match replica.insert(kind, hash, &bytes) {
                Ok(_) => Err(format!("{} stored a blob under a hash it does not have", devices[d].log.me())),
                Err(_) => {
                    report.drive_poisoned += 1;
                    Ok(())
                }
            }
        }
        // A device asks a sharing device for a share's top directory, given or not.
        _ => {
            let Some(((on, share), src)) =
                drive.sources.iter().nth(rng.below(drive.sources.len().max(1) as u64) as usize)
            else {
                return Ok(());
            };
            let (owner, root) = (src.owner, src.root);
            if owner == d {
                return Ok(());
            }
            let (on, share) = (*on, *share);
            serve(devices, drive, owner, d, on, share, BlobKind::Node, root, report).map(|_| ())
        }
    }
}

/// After the network heals: every pair passes heads and fetches until
/// nothing moves (or a bound is hit, which fails the check).
pub(crate) fn converge(
    devices: &[Device],
    drive: &mut Drive,
    report: &mut Report,
    rng: &mut Rng,
) -> Result<(), String> {
    let n = devices.len();
    for _ in 0..40 {
        for d in 0..n {
            if devices[d].revoked_after.is_some() {
                continue;
            }
            let drives = Drives::from_log(&devices[d].log);
            for p in (0..n).filter(|p| *p != d && devices[*p].revoked_after.is_none()) {
                let held: Vec<SignedHead> = drive.heads[p].all().cloned().collect();
                for h in held {
                    offer(devices, drive, d, h, &drives, report)?;
                }
            }
            let servers: Vec<usize> = (0..n).filter(|x| *x != d).collect();
            let poison = rng.chance(0.3);
            fetch(devices, drive, d, &servers, 64, poison.then_some(&mut *rng), report)?;
        }
    }
    Ok(())
}

/// At the end: shares and grants against the oracle; each reader holds the
/// latest head and a complete, equal tree; everyone else holds nothing.
pub(crate) fn check(devices: &[Device], drive: &Drive) -> Option<String> {
    let honest: Vec<usize> = (0..devices.len()).filter(|d| devices[*d].revoked_after.is_none()).collect();
    let active = |id: DeviceId| devices.iter().any(|x| x.log.me() == id && x.revoked_after.is_none());
    let mut expected: BTreeMap<(DeviceId, ShareId), BTreeSet<DeviceId>> = BTreeMap::new();
    for ((on, share), src) in &drive.sources {
        if src.stopped || !active(*on) {
            continue;
        }
        let to = drive
            .grants
            .iter()
            .filter(|((o, s, to), allowed)| o == on && s == share && **allowed && active(*to) && to != on)
            .map(|((_, _, to), _)| *to)
            .collect();
        expected.insert((*on, *share), to);
    }
    for &d in &honest {
        let me = devices[d].log.me();
        let drives = Drives::from_log(&devices[d].log);
        let resolved: BTreeMap<(DeviceId, ShareId), BTreeSet<DeviceId>> =
            drives.all().map(|s| ((s.on, s.id), s.to.clone())).collect();
        if resolved != expected {
            return Some(format!("{me} resolves shares {resolved:?}, expected {expected:?}"));
        }
        for replica in drive.replicas[d].values() {
            if !replica.is_consistent() {
                return Some(format!("{me} holds a blob that fails its hash"));
            }
        }
        for ((on, share), src) in &drive.sources {
            let readable = expected.get(&(*on, *share)).is_some_and(|to| to.contains(&me));
            let held = drive.heads[d].get(*on, *share);
            if *on == me {
                continue;
            }
            if !readable {
                if held.is_some() || drive.replicas[d].contains_key(&(*on, *share)) {
                    return Some(format!("{me} still holds {on}'s share {share}, which it may not read"));
                }
                continue;
            }
            let Some(h) = held else { return Some(format!("{me} holds no head for {share}, shared with it")) };
            if h.head.version != src.version || h.head.root != src.root {
                return Some(format!(
                    "{me} holds version {} of {share}, the latest is {}",
                    h.head.version, src.version
                ));
            }
            let Some(replica) = drive.replicas[d].get(&(*on, *share)) else {
                return Some(format!("{me} holds no tree for {share}"));
            };
            if !replica.is_complete(&src.root) {
                return Some(format!(
                    "{me} holds an incomplete tree for {share}: wants {:?}, has root {}",
                    replica.want(src.root, 4),
                    replica.has(BlobKind::Node, &src.root)
                ));
            }
            let mut fresh = Replica::new(MAX_METADATA_BYTES);
            let (root, blobs) = build_tree(&src.files).expect("built before");
            for (k, h, b) in blobs {
                fresh.insert(k, h, &b).expect("honest blobs");
            }
            fresh.settle(root);
            if replica.walk(src.root).ok() != fresh.walk(root).ok() {
                return Some(format!("{me}'s copy of {share} differs from the folder"));
            }
        }
    }
    None
}
