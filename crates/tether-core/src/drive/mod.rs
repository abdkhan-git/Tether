//! Drive (F12): shared folders on demand. Design: docs/drive-design.md.
//!
//! What every device must agree on lives here and in the log: which folders
//! a device shares ([`crate::OpKind::DriveShare`], ended for good by
//! [`crate::OpKind::DriveStop`]), with whom (a [`crate::OpKind::Grant`] of
//! [`Capability::FilesRead`] per device, which, like every grant, is about
//! the device that signed it), and the decision a device makes for every
//! request ([`Drives::may_read`]). A share is named by its author **and** its
//! id, so no device can take over or hide another's share by reusing its id.
//!
//! The current state of a share is not in the log: it is a [`SignedHead`],
//! exchanged directly and passed on by any device, signed by the share's
//! author, with a version that only goes up ([`Heads`] refuses anything
//! older than what it has seen). The folder itself is a Merkle tree
//! ([`tree`]); what may be shared and what is left out is in [`rules`].

pub mod rules;
pub mod tree;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::compute::Capability;
use crate::shelf::safe_name;
use crate::{DeviceId, DeviceKey, OpLog, Signature, Timestamp};

pub use tree::Hash;

/// Most folders one device shares (resolved: past this, its newest are left out).
pub const MAX_SHARES: usize = 32;
/// Longest share name, in bytes (a folder's own name, cleaned).
pub const MAX_SHARE_NAME_BYTES: usize = crate::shelf::MAX_NAME_BYTES;
/// Most entries in one share.
pub const MAX_SHARE_ENTRIES: u64 = 1_000_000;
/// Most metadata a receiving device keeps for one share.
pub const MAX_METADATA_BYTES: usize = 512 << 20;
/// How long previous versions are kept.
pub const VERSIONS_MS: u64 = 30 * 24 * 3600 * 1000;
/// Largest encoded signed head.
pub const MAX_HEAD_BYTES: usize = 256;

/// A share's id, chosen at random by its author when sharing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ShareId(pub [u8; 16]);

impl fmt::Display for ShareId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

/// A share's name as it travels: the folder's own name, never its path, safe
/// as a file name everywhere, not empty.
pub fn share_name_ok(name: &str) -> bool {
    !name.is_empty() && name.len() <= MAX_SHARE_NAME_BYTES && safe_name(name) == name
}

/// Why a request for a share's tree or bytes is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Refuse {
    /// The device asking is not an active member (or is the share's own device).
    NotMember,
    /// No such share in force: never shared, stopped, or its author is gone.
    NoShare,
    /// The share is not shared with the device asking.
    NotShared,
}

/// One folder a device shares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Share {
    pub on: DeviceId,
    pub id: ShareId,
    /// The latest name its author gave it.
    pub name: String,
    /// When it was first shared.
    pub since: Timestamp,
    /// The devices that may read it (all active members, never `on`).
    pub to: BTreeSet<DeviceId>,
}

/// Every share in force, resolved from one log. A function of the operations
/// held, so every device that holds the same operations has equal `Drives`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Drives {
    members: BTreeSet<DeviceId>,
    shares: BTreeMap<(DeviceId, ShareId), Share>,
    stopped: BTreeSet<(DeviceId, ShareId)>,
}

impl Drives {
    pub fn from_log(log: &OpLog) -> Drives {
        let trust = log.trust();
        let (started, stopped) = log.drive_shares();
        let mut by_author: BTreeMap<DeviceId, Vec<Share>> = BTreeMap::new();
        for ((on, id), (since, name)) in started {
            if stopped.contains(&(on, id)) || !trust.is_active(on) {
                continue;
            }
            by_author.entry(on).or_default().push(Share { on, id, name, since, to: BTreeSet::new() });
        }
        let mut shares = BTreeMap::new();
        for (_, mut list) in by_author {
            // A device that signs more than MAX_SHARES keeps its oldest.
            list.sort_by_key(|s| (s.since, s.id));
            for s in list.into_iter().take(MAX_SHARES) {
                shares.insert((s.on, s.id), s);
            }
        }
        for (on, to, cap) in log.grants() {
            let Capability::FilesRead(id) = cap else { continue };
            if let Some(share) = shares.get_mut(&(on, id)) {
                if to != on {
                    share.to.insert(to);
                }
            }
        }
        let members = trust.members.keys().copied().filter(|id| trust.is_active(*id)).collect();
        Drives { members, shares, stopped }
    }

    /// The decision `on` (or a device holding a copy) makes when `from` asks
    /// for any part of share `id`: its tree, a previous version, or its bytes.
    pub fn may_read(&self, on: DeviceId, id: ShareId, from: DeviceId) -> Result<(), Refuse> {
        if !self.members.contains(&from) || from == on {
            return Err(Refuse::NotMember);
        }
        match self.shares.get(&(on, id)) {
            None => Err(Refuse::NoShare),
            Some(share) if share.to.contains(&from) => Ok(()),
            Some(_) => Err(Refuse::NotShared),
        }
    }

    /// May device `me` hold share `id` of `on` at all: its own, or readable.
    pub fn may_hold(&self, on: DeviceId, id: ShareId, me: DeviceId) -> bool {
        (on == me && self.shares.contains_key(&(on, id))) || self.may_read(on, id, me).is_ok()
    }

    pub fn get(&self, on: DeviceId, id: ShareId) -> Option<&Share> {
        self.shares.get(&(on, id))
    }

    /// Stopped for good: its id is never in force again.
    pub fn is_stopped(&self, on: DeviceId, id: ShareId) -> bool {
        self.stopped.contains(&(on, id))
    }

    pub fn all(&self) -> impl Iterator<Item = &Share> {
        self.shares.values()
    }

    /// The folders `on` shares.
    pub fn shared_by(&self, on: DeviceId) -> Vec<&Share> {
        self.shares.values().filter(|s| s.on == on).collect()
    }

    /// The folders shared with `to`.
    pub fn shared_with(&self, to: DeviceId) -> Vec<&Share> {
        self.shares.values().filter(|s| s.to.contains(&to)).collect()
    }
}

/// The state of a share at one moment, as its author publishes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Head {
    pub share: ShareId,
    /// Goes up by at least one with every head its author signs.
    pub version: u64,
    /// The tree's top directory.
    pub root: Hash,
    pub files: u64,
    pub bytes: u64,
    /// When it was made (the author's wall clock), to show how old it is.
    pub at_ms: u64,
}

/// A head signed by its share's author. Any device may pass it on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedHead {
    pub on: DeviceId,
    pub head: Head,
    pub sig: Signature,
}

/// Domain separation: a head's signature can never pass for an operation's.
const HEAD_DOMAIN: &str = "tether/drive-head/v1";

impl SignedHead {
    pub fn sign(key: &DeviceKey, head: Head) -> Self {
        let on = key.id();
        SignedHead { on, head, sig: key.sign(&Self::signed_bytes(on, &head)) }
    }

    fn signed_bytes(on: DeviceId, head: &Head) -> Vec<u8> {
        postcard::to_stdvec(&(HEAD_DOMAIN, on, head)).expect("heads always serialise")
    }

    pub fn signature_is_valid(&self) -> bool {
        self.on.verify(&Self::signed_bytes(self.on, &self.head), &self.sig)
    }

    pub fn encode(&self) -> Vec<u8> {
        postcard::to_stdvec(self).expect("heads always serialise")
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_HEAD_BYTES {
            return None;
        }
        match postcard::take_from_bytes(bytes) {
            Ok((h, [])) => Some(h),
            _ => None,
        }
    }
}

/// What [`Heads::offer`] did with a head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Newer than anything seen: now the current head.
    Accepted,
    /// The head already held.
    Same,
    /// Older than one already seen: refused (no rollback).
    Old,
    BadSignature,
    /// Not a share in force that this device may hold.
    NotForMe,
    /// Its author signed two different heads with one version: the share is
    /// frozen here (no head accepted for it again) and should be reported.
    Equivocation,
    /// Frozen earlier.
    Frozen,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum Held {
    Current(SignedHead),
    Frozen,
}

/// The heads a device holds, and the highest version it has ever accepted
/// for each share. The floor is kept even after the head is dropped (access
/// lost), so a head from before cannot come back later; only a share that
/// stopped for good loses its floor (its id is never in force again). The
/// daemon keeps this sealed on disk, so a restart does not reset it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Heads {
    held: BTreeMap<(DeviceId, ShareId), Held>,
    /// The highest version accepted, with its tree.
    floors: BTreeMap<(DeviceId, ShareId), (u64, Hash)>,
}

impl Heads {
    /// Consider a head from anywhere (its author, another device passing it
    /// on, or a replay). `me` is this device; `drives` its view of the log.
    pub fn offer(&mut self, h: SignedHead, drives: &Drives, me: DeviceId) -> Verdict {
        let key = (h.on, h.head.share);
        if !drives.may_hold(h.on, h.head.share, me) {
            return Verdict::NotForMe;
        }
        match self.held.get(&key) {
            Some(Held::Frozen) => return Verdict::Frozen,
            Some(Held::Current(cur)) if *cur == h => return Verdict::Same,
            _ => {}
        }
        if !h.signature_is_valid() {
            return Verdict::BadSignature;
        }
        if let Some(Held::Current(cur)) = self.held.get(&key) {
            if cur.head.version == h.head.version {
                self.held.insert(key, Held::Frozen);
                return Verdict::Equivocation;
            }
        }
        if let Some(&(version, root)) = self.floors.get(&key) {
            if h.head.version < version {
                return Verdict::Old;
            }
            // The head at the floor itself, dropped when access was lost and
            // offered again once access is back: taken back if it is the same
            // tree, a sign of two heads with one version if it is not.
            if h.head.version == version && h.head.root != root {
                self.held.insert(key, Held::Frozen);
                return Verdict::Equivocation;
            }
        }
        self.floors.insert(key, (h.head.version, h.head.root));
        self.held.insert(key, Held::Current(h));
        Verdict::Accepted
    }

    /// The current head of a share, if held.
    pub fn get(&self, on: DeviceId, share: ShareId) -> Option<&SignedHead> {
        match self.held.get(&(on, share)) {
            Some(Held::Current(h)) => Some(h),
            _ => None,
        }
    }

    pub fn is_frozen(&self, on: DeviceId, share: ShareId) -> bool {
        matches!(self.held.get(&(on, share)), Some(Held::Frozen))
    }

    /// The highest version ever accepted for a share.
    pub fn floor(&self, on: DeviceId, share: ShareId) -> Option<u64> {
        self.floors.get(&(on, share)).map(|(version, _)| *version)
    }

    /// Every current head held, to pass on.
    pub fn all(&self) -> impl Iterator<Item = &SignedHead> {
        self.held.values().filter_map(|h| match h {
            Held::Current(h) => Some(h),
            Held::Frozen => None,
        })
    }

    /// Drop the heads of shares this device may no longer hold; returns them,
    /// so the caller drops their trees and cached bytes too. Floors and
    /// freezes stay (they hold no content), except for shares stopped for good.
    pub fn forget_unreadable(&mut self, drives: &Drives, me: DeviceId) -> Vec<(DeviceId, ShareId)> {
        let gone: Vec<(DeviceId, ShareId)> = self
            .held
            .iter()
            .filter(|(&(on, id), held)| matches!(held, Held::Current(_)) && !drives.may_hold(on, id, me))
            .map(|(key, _)| *key)
            .collect();
        for key in &gone {
            self.held.remove(key);
        }
        self.held.retain(|(on, id), _| !drives.is_stopped(*on, *id));
        self.floors.retain(|(on, id), _| !drives.is_stopped(*on, *id));
        gone
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{OpKind, Timestamp};

    fn group(n: u64) -> Vec<OpLog> {
        let mut logs: Vec<OpLog> = (1..=n).map(|i| OpLog::new(DeviceKey::for_test(i))).collect();
        let root = logs[0].me();
        let ids: Vec<DeviceId> = logs.iter().map(OpLog::me).collect();
        for (i, id) in ids.iter().enumerate().skip(1) {
            logs[0].append_local(OpKind::DeviceAdded { device: *id, name: format!("d{i}") }, 1_000).unwrap();
        }
        for l in logs.iter_mut().skip(1) {
            l.set_root(root);
        }
        sync_all(&mut logs);
        logs
    }

    fn sync_all(logs: &mut [OpLog]) {
        let all: Vec<crate::Op> = logs.iter().flat_map(|l| l.all_ops().cloned().collect::<Vec<_>>()).collect();
        for l in logs.iter_mut() {
            for _ in 0..3 {
                for op in &all {
                    let _ = l.apply_remote(op.clone(), 10_000);
                }
            }
        }
    }

    const S: ShareId = ShareId([7; 16]);

    fn share(log: &mut OpLog, id: ShareId, to: &[DeviceId]) {
        log.append_local(OpKind::DriveShare { share: id, name: "Projects".into() }, 2_000).unwrap();
        for t in to {
            log.append_local(OpKind::Grant { to: *t, cap: Capability::FilesRead(id), allowed: true }, 2_000).unwrap();
        }
    }

    #[test]
    fn only_the_devices_a_share_was_given_to_may_read_it() {
        let mut logs = group(3);
        let (a, b, c) = (logs[0].me(), logs[1].me(), logs[2].me());
        share(&mut logs[0], S, &[b]);
        sync_all(&mut logs);
        for l in &logs {
            let d = Drives::from_log(l);
            assert_eq!(d.may_read(a, S, b), Ok(()));
            assert_eq!(d.may_read(a, S, c), Err(Refuse::NotShared));
            assert_eq!(d.may_read(a, S, a), Err(Refuse::NotMember), "a device does not ask itself");
            assert_eq!(d.may_read(b, S, a), Err(Refuse::NoShare), "a share is named by its author and id");
            assert_eq!(d.get(a, S).unwrap().name, "Projects");
        }
        // Unticking b, then stopping: refused, and the stop is final.
        logs[0].append_local(OpKind::Grant { to: b, cap: Capability::FilesRead(S), allowed: false }, 3_000).unwrap();
        assert_eq!(Drives::from_log(&logs[0]).may_read(a, S, b), Err(Refuse::NotShared));
        logs[0].append_local(OpKind::DriveStop { share: S }, 3_000).unwrap();
        share(&mut logs[0], S, &[b]); // sharing the same id again does nothing
        let d = Drives::from_log(&logs[0]);
        assert_eq!(d.may_read(a, S, b), Err(Refuse::NoShare));
        assert!(d.is_stopped(a, S));
    }

    #[test]
    fn another_device_cannot_take_over_a_share_by_reusing_its_id() {
        let mut logs = group(3);
        let (a, b, c) = (logs[0].me(), logs[1].me(), logs[2].me());
        // c signs a share with a's id first, and stops it.
        logs[2].append_local(OpKind::DriveShare { share: S, name: "Mine".into() }, 1_500).unwrap();
        logs[2].append_local(OpKind::DriveStop { share: S }, 1_600).unwrap();
        share(&mut logs[0], S, &[b]);
        sync_all(&mut logs);
        let d = Drives::from_log(&logs[1]);
        assert_eq!(d.may_read(a, S, b), Ok(()), "a's share is untouched");
        assert!(d.is_stopped(c, S) && !d.is_stopped(a, S));
    }

    #[test]
    fn a_revoked_author_shares_nothing_and_a_revoked_reader_reads_nothing() {
        let mut logs = group(3);
        let (a, b, c) = (logs[0].me(), logs[1].me(), logs[2].me());
        share(&mut logs[0], S, &[b, c]);
        share(&mut logs[2], ShareId([9; 16]), &[a, b]);
        sync_all(&mut logs);
        let after = logs[0].ops_from(c).len() as u64;
        logs[0].append_local(OpKind::DeviceRevoked { device: c, after_seq: after }, 4_000).unwrap();
        let d = Drives::from_log(&logs[0]);
        assert_eq!(d.may_read(a, S, c), Err(Refuse::NotMember));
        assert_eq!(d.may_read(c, ShareId([9; 16]), a), Err(Refuse::NoShare));
        assert_eq!(d.may_read(a, S, b), Ok(()));
    }

    #[test]
    fn a_device_keeps_at_most_its_oldest_shares() {
        let mut logs = group(2);
        let a = logs[0].me();
        for i in 0..(MAX_SHARES as u8 + 3) {
            logs[0]
                .append_local(
                    OpKind::DriveShare { share: ShareId([i; 16]), name: format!("f{i}") },
                    2_000 + u64::from(i),
                )
                .unwrap();
        }
        let d = Drives::from_log(&logs[0]);
        assert_eq!(d.shared_by(a).len(), MAX_SHARES);
        assert!(d.get(a, ShareId([0; 16])).is_some() && d.get(a, ShareId([MAX_SHARES as u8; 16])).is_none());
    }

    fn head(version: u64, root: u8) -> Head {
        Head { share: S, version, root: [root; 32], files: 1, bytes: 1, at_ms: 0 }
    }

    #[test]
    fn heads_only_go_forward_and_must_be_signed_by_the_author() {
        let mut logs = group(3);
        let (b, c) = (logs[1].me(), logs[2].me());
        share(&mut logs[0], S, &[b]);
        sync_all(&mut logs);
        let key = DeviceKey::for_test(1);
        let d = Drives::from_log(&logs[1]);
        let mut heads = Heads::default();
        let v1 = SignedHead::sign(&key, head(1, 1));
        let v2 = SignedHead::sign(&key, head(2, 2));
        assert_eq!(heads.offer(v2.clone(), &d, b), Verdict::Accepted);
        assert_eq!(heads.offer(v2.clone(), &d, b), Verdict::Same);
        assert_eq!(heads.offer(v1.clone(), &d, b), Verdict::Old, "a replayed older head");
        // Forged by another key, or changed after signing.
        let forged = SignedHead { on: key.id(), ..SignedHead::sign(&DeviceKey::for_test(3), head(9, 9)) };
        assert_eq!(heads.offer(forged, &d, b), Verdict::BadSignature);
        let mut tampered = SignedHead::sign(&key, head(3, 3));
        tampered.head.root = [66; 32];
        assert_eq!(heads.offer(tampered, &d, b), Verdict::BadSignature);
        // Not for a device the share was not given to.
        assert_eq!(heads.offer(SignedHead::sign(&key, head(3, 3)), &Drives::from_log(&logs[2]), c), Verdict::NotForMe);
        // Two different heads with one version: frozen.
        let v3 = SignedHead::sign(&key, head(3, 3));
        let v3b = SignedHead::sign(&key, head(3, 4));
        assert_eq!(heads.offer(v3, &d, b), Verdict::Accepted);
        assert_eq!(heads.offer(v3b, &d, b), Verdict::Equivocation);
        assert_eq!(heads.offer(SignedHead::sign(&key, head(4, 4)), &d, b), Verdict::Frozen);
        assert!(heads.get(key.id(), S).is_none());
        let bytes = v1.encode();
        assert_eq!(SignedHead::decode(&bytes), Some(v1));
        assert_eq!(SignedHead::decode(&[bytes.clone(), vec![0]].concat()), None);
    }

    #[test]
    fn losing_access_keeps_the_floor_so_an_old_head_cannot_return() {
        let mut logs = group(2);
        let (a, b) = (logs[0].me(), logs[1].me());
        share(&mut logs[0], S, &[b]);
        sync_all(&mut logs);
        let key = DeviceKey::for_test(1);
        let mut heads = Heads::default();
        assert_eq!(heads.offer(SignedHead::sign(&key, head(5, 5)), &Drives::from_log(&logs[1]), b), Verdict::Accepted);
        logs[0].append_local(OpKind::Grant { to: b, cap: Capability::FilesRead(S), allowed: false }, 3_000).unwrap();
        sync_all(&mut logs);
        let d = Drives::from_log(&logs[1]);
        assert_eq!(heads.forget_unreadable(&d, b), vec![(a, S)]);
        assert!(heads.get(a, S).is_none());
        assert_eq!(heads.floor(a, S), Some(5));
        logs[0].append_local(OpKind::Grant { to: b, cap: Capability::FilesRead(S), allowed: true }, 4_000).unwrap();
        sync_all(&mut logs);
        let d = Drives::from_log(&logs[1]);
        assert_eq!(heads.offer(SignedHead::sign(&key, head(4, 4)), &d, b), Verdict::Old);
        // The head at the floor comes back (found by simulator seed 9924:
        // access returned before the author published again).
        let mut other = heads.clone();
        assert_eq!(heads.offer(SignedHead::sign(&key, head(5, 5)), &d, b), Verdict::Accepted);
        assert_eq!(heads.offer(SignedHead::sign(&key, head(6, 6)), &d, b), Verdict::Accepted);
        // A different tree under the floor's version is two heads with one version.
        assert_eq!(other.offer(SignedHead::sign(&key, head(5, 9)), &d, b), Verdict::Equivocation);
        assert_eq!(other.offer(SignedHead::sign(&key, head(6, 6)), &d, b), Verdict::Frozen);
        let _ = Timestamp { wall_ms: 0, counter: 0 };
    }
}
