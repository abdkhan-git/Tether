//! Deterministic simulation of many devices syncing through the replicated
//! log while the network drops, truncates and reorders messages, devices are
//! partitioned, clocks are skewed or jump backwards, and an adversary forges,
//! tampers with and injects operations, and a device is compromised and revoked.
//!
//! One seed drives every random choice, so a failing seed replays exactly.

use std::collections::{BTreeMap, BTreeSet};

use tether_core::compute::{Capability, FailCode, Outcome, TaskKind};
use tether_core::delta::{transform, Delta};
use tether_core::live::LiveNote;
use tether_core::notes::{Doc, Edit, Run, Side};
use tether_core::shelf::{text_root, ShelfKind, ShelfRef, DEFAULT_TTL_MS};
use tether_core::{DeviceId, DeviceKey, ItemId, NoteRef, Op, OpKind, OpLog, Timestamp};

mod bridge;
mod compute;
mod drive;
mod flow;
pub mod transfer;

/// Chunk transfers simulated per seed (see `transfer`).
const TRANSFERS: usize = 3;

/// SplitMix64: tiny, fast, and fully reproducible across platforms.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform in `0..n` (n > 0).
    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }

    pub fn chance(&mut self, p: f64) -> bool {
        ((self.next_u64() >> 11) as f64 / (1u64 << 53) as f64) < p
    }
}

#[derive(Clone, Debug)]
pub struct Config {
    pub devices: usize,
    pub steps: usize,
    /// Probability that a sync message is lost, cut short or reordered.
    pub fault_rate: f64,
    /// Probability per step that a device's network partition state flips.
    pub partition_rate: f64,
    /// Probability per step that the adversary injects a forged operation.
    pub attack_rate: f64,
    /// Probability per run that one device is compromised and revoked.
    pub revocation_rate: f64,
}

impl Default for Config {
    fn default() -> Self {
        Self { devices: 4, steps: 500, fault_rate: 0.2, partition_rate: 0.03, attack_rate: 0.03, revocation_rate: 0.4 }
    }
}

#[derive(Debug, Default)]
pub struct Report {
    pub seed: u64,
    pub ops: usize,
    pub syncs: usize,
    pub faults: usize,
    pub blocked: usize,
    pub attacks: usize,
    /// Pins, unpins and deletes made by devices.
    pub marks: usize,
    /// Of those, deletes.
    pub deletes: usize,
    /// Items sent to one device.
    pub sends: usize,
    /// Edits typed into notes.
    pub note_edits: usize,
    /// Of those, typed in an editor that had not seen the latest text.
    pub stale_edits: usize,
    /// Shelf items added, removed and pinned or unpinned.
    pub shelf_adds: usize,
    pub shelf_removes: usize,
    pub shelf_pins: usize,
    /// Drop chunk transfers: chunks accepted, forged answers refused, restarts.
    pub chunks_fetched: usize,
    pub forged_chunks: usize,
    pub transfer_restarts: usize,
    /// Changes to a note's title, notebook, pin or trash.
    pub note_metas: usize,
    /// Device renames.
    pub renames: usize,
    /// Compute: jobs asked for, started, refused; cancels; grants given or
    /// withdrawn; meddling by members that are not part of a job; worker crashes.
    pub jobs_submitted: usize,
    pub jobs_started: usize,
    pub jobs_refused: usize,
    pub job_cancels: usize,
    pub grants: usize,
    pub meddles: usize,
    pub worker_crashes: usize,
    /// Bridge: port grants given or withdrawn, labels; connections tried,
    /// accepted, refused, and closed because a grant or membership changed.
    pub port_grants: usize,
    pub port_labels: usize,
    pub bridge_opens: usize,
    pub bridge_accepted: usize,
    pub bridge_refused: usize,
    pub bridge_withdrawn: usize,
    /// Drive: shares made, grants changed, shares stopped, new heads
    /// published; heads accepted, refused as old or forged; blobs served,
    /// requests refused, poisoned answers refused.
    pub drive_shares: usize,
    pub drive_grants: usize,
    pub drive_stops: usize,
    pub drive_published: usize,
    pub drive_heads: usize,
    pub drive_old_heads: usize,
    pub drive_forged_heads: usize,
    pub drive_served: usize,
    pub drive_refused: usize,
    pub drive_poisoned: usize,
    /// Flow: desks signed, grants changed; sessions asked for, accepted,
    /// refused, ended; inputs injected; local takeovers; sessions lost to
    /// silence; controller crashes; attacks.
    pub flow_desks: usize,
    pub flow_grants: usize,
    pub flow_enters: usize,
    pub flow_accepted: usize,
    pub flow_refused: usize,
    pub flow_ends: usize,
    pub flow_injected: usize,
    pub flow_takeovers: usize,
    pub flow_silent: usize,
    pub flow_crashes: usize,
    pub flow_attacks: usize,
    pub flow_races: usize,
    pub flow_contests: usize,
    pub flow_withdrawn: usize,
    pub revoked: bool,
    /// `None` when every invariant held.
    pub failure: Option<String>,
}

/// Text the adversary writes. No honest device may ever hold it.
const FORGED: &str = "FORGED";

struct Device {
    log: OpLog,
    skew_ms: i64,
    partitioned: bool,
    /// Operations this device has authored.
    created: u64,
    /// Set when the device is compromised and revoked: (cutoff seq).
    revoked_after: Option<u64>,
    /// Notes kept in memory and updated edit by edit as they arrive, by the
    /// same code the daemon runs (rebuilt from the log when membership changes).
    notes: BTreeMap<NoteRef, LiveNote>,
    /// Note versions given out so far.
    version: u64,
    /// An editor window per note, following the note's patches with a lag.
    editors: BTreeMap<NoteRef, Editor>,
    /// Compute: what it offers, started and is running.
    worker: compute::Worker,
}

/// What an editor shows: the text at some version, and the patches it has
/// been sent since but not shown yet.
#[derive(Default)]
struct Editor {
    version: u64,
    text: String,
    unseen: Vec<(u64, Delta)>,
}

pub fn run(seed: u64, cfg: &Config) -> Report {
    let mut rng = Rng::new(seed);
    let mut report = Report { seed, ..Report::default() };
    let n = cfg.devices;
    let mut now: u64 = 1_700_000_000_000;

    // Device 0 creates the group and pairs with every other device.
    let mut devices: Vec<Device> = (0..n)
        .map(|i| Device {
            log: OpLog::new(DeviceKey::for_test(i as u64 + 1)),
            skew_ms: rng.below(120_001) as i64 - 60_000,
            partitioned: false,
            created: 0,
            revoked_after: None,
            notes: BTreeMap::new(),
            version: 0,
            editors: BTreeMap::new(),
            worker: compute::Worker::new(&mut rng),
        })
        .collect();
    let root = devices[0].log.me();
    for i in 1..n {
        let id = devices[i].log.me();
        let t = physical(now, devices[0].skew_ms);
        devices[0]
            .log
            .append_local(OpKind::DeviceAdded { device: id, name: format!("device {i}") }, t)
            .expect("within limits");
        devices[0].created += 1;
        devices[i].log.set_root(root);
    }
    let attacker = DeviceKey::for_test(10_000 + seed);
    let revoke_at = rng.chance(cfg.revocation_rate).then(|| rng.below(cfg.steps as u64) as usize);
    // Every pin and delete a device made, kept for the oracle in `check_marks`.
    let mut marks: Vec<Op> = Vec::new();
    let mut jobs = compute::Oracle::default();
    let mut ports = bridge::Bridge::default();
    let mut drive = drive::Drive::new(n, seed);
    let mut flow = flow::Flow::new(&devices, &mut rng);

    for step in 0..cfg.steps {
        now += 1 + rng.below(50);
        // Judge what the previous step left open (at the top, because some
        // steps end early with `continue`).
        if let Err(failure) = bridge::after_step(&devices, &mut ports, &mut report, &mut rng) {
            report.failure = Some(format!("step {step}: {failure}"));
            return report;
        }

        if rng.chance(cfg.partition_rate) {
            let d = rng.below(n as u64) as usize;
            devices[d].partitioned = !devices[d].partitioned;
        }
        if rng.chance(0.01) {
            let d = rng.below(n as u64) as usize;
            devices[d].skew_ms -= 5_000; // the clock jumps back five seconds
        }
        if Some(step) == revoke_at && n >= 3 {
            revoke_one(&mut devices, now, &mut rng);
            report.revoked = true;
        }
        if rng.chance(cfg.attack_rate) {
            attack(&mut devices, &attacker, now, &mut rng);
            report.attacks += 1;
        }

        let roll = rng.below(100);
        if roll < 34 {
            let d = rng.below(n as u64) as usize;
            let t = physical(now, devices[d].skew_ms);
            devices[d].log.append_local(OpKind::ClipboardText(format!("d{d}-step{step}")), t).expect("within limits");
            devices[d].created += 1;
            report.ops += 1;
        } else if roll < 40 {
            // Pin, unpin or delete something this device can see.
            let d = rng.below(n as u64) as usize;
            let history: Vec<ItemId> = devices[d].log.clipboard_history().iter().map(|op| op.id()).collect();
            if !history.is_empty() {
                let id = history[rng.below(history.len() as u64) as usize];
                let item = devices[d].log.item_ref(id).expect("an item in history can be referenced");
                let kind = match rng.below(3) {
                    0 => OpKind::Delete { item },
                    1 => OpKind::Pin { item, pinned: true },
                    _ => OpKind::Pin { item, pinned: false },
                };
                report.deletes += usize::from(matches!(kind, OpKind::Delete { .. }));
                let t = physical(now, devices[d].skew_ms);
                marks.push(devices[d].log.append_local(kind, t).expect("within limits"));
                devices[d].created += 1;
                report.marks += 1;
            }
        } else if roll < 42 {
            // Rename a member (perhaps itself).
            let d = rng.below(n as u64) as usize;
            let target = devices[rng.below(n as u64) as usize].log.me();
            let t = physical(now, devices[d].skew_ms);
            let op = devices[d]
                .log
                .append_local(OpKind::Rename { device: target, name: format!("d{d}-step{step}") }, t)
                .expect("within limits");
            marks.push(op);
            devices[d].created += 1;
            report.renames += 1;
        } else if roll < 43 {
            // Send an item to another device. Sends change no shared state:
            // the convergence and marks checks prove they leave it alone.
            let d = rng.below(n as u64) as usize;
            let to = devices[(d + 1 + rng.below(n as u64 - 1) as usize) % n].log.me();
            let first = devices[d].log.clipboard_history().first().map(|op| op.id());
            if let Some(item) = first.and_then(|id| devices[d].log.item_ref(id)) {
                let t = physical(now, devices[d].skew_ms);
                devices[d].log.append_local(OpKind::Send { item, to }, t).expect("within limits");
                devices[d].created += 1;
                report.sends += 1;
            }
        } else if (52..56).contains(&roll) {
            // The shelf: add an item (some expire within the run), take one
            // off, or pin or unpin one this device can see.
            let d = rng.below(n as u64) as usize;
            let t = physical(now, devices[d].skew_ms);
            let shelf = devices[d].log.shelf(t);
            let kind = match (rng.below(3), shelf.is_empty()) {
                (0, _) | (_, true) => {
                    let ttl_ms = [0, 2_000, 6_000, DEFAULT_TTL_MS][rng.below(4) as usize];
                    let (kind, text, size, root) = if rng.chance(0.5) {
                        let text = format!("d{d}-step{step}");
                        (ShelfKind::Text, Some(text.clone()), text.len() as u64, text_root(&text))
                    } else {
                        let mut root = [0u8; 32];
                        root[..8].copy_from_slice(&rng.next_u64().to_le_bytes());
                        (ShelfKind::File, None, rng.below(1 << 30), root)
                    };
                    report.shelf_adds += 1;
                    OpKind::ShelfAdd { kind, name: format!("d{d}-{step}.bin"), size, root, text, ttl_ms }
                }
                (1, false) => {
                    report.shelf_removes += 1;
                    OpKind::ShelfRemove { item: shelf[rng.below(shelf.len() as u64) as usize].item }
                }
                (_, false) => {
                    report.shelf_pins += 1;
                    OpKind::ShelfPin {
                        item: shelf[rng.below(shelf.len() as u64) as usize].item,
                        pinned: rng.chance(0.6),
                    }
                }
            };
            marks.push(devices[d].log.append_local(kind, t).expect("within limits"));
            devices[d].created += 1;
        } else if roll < 52 {
            // Notes: create one now and then, change one's title or notebook,
            // pin it or throw it away; otherwise type in one.
            let d = rng.below(n as u64) as usize;
            let t = physical(now, devices[d].skew_ms);
            let notes: Vec<NoteRef> = devices[d].log.notes().into_keys().collect();
            let note = notes[rng.below(notes.len() as u64) as usize];
            if notes.len() < 4 && rng.chance(0.05) {
                let op = devices[d]
                    .log
                    .append_local(OpKind::NoteCreate { title: format!("d{d}-note") }, t)
                    .expect("within limits");
                feed(&mut devices[d], &[op], false);
            } else if rng.chance(0.15) {
                let kind = OpKind::NoteMeta {
                    note,
                    title: rng.chance(0.5).then(|| format!("d{d}-step{step}")),
                    notebook: rng.chance(0.5).then(|| format!("book{}", rng.below(3))),
                    pinned: rng.chance(0.5).then(|| rng.chance(0.5)),
                    trashed: rng.chance(0.5).then(|| rng.chance(0.5)),
                };
                marks.push(devices[d].log.append_local(kind, t).expect("within limits"));
                report.note_metas += 1;
            } else {
                match type_in_editor(&mut devices[d], note, t, &mut rng) {
                    Ok(None) => continue,
                    Ok(Some(stale)) => {
                        report.note_edits += 1;
                        report.stale_edits += usize::from(stale);
                    }
                    Err(failure) => {
                        report.failure = Some(format!("step {step}: {failure}"));
                        return report;
                    }
                }
            }
            devices[d].created = devices[d].log.ops_from(devices[d].log.me()).len() as u64;
        } else if (56..62).contains(&roll) {
            if let Err(failure) = compute::step(&mut devices, &mut marks, &mut jobs, &mut report, now, &mut rng) {
                report.failure = Some(format!("step {step}: {failure}"));
                return report;
            }
        } else if (62..68).contains(&roll) {
            if let Err(failure) = bridge::step(&mut devices, &mut ports, &mut marks, &mut report, now, &mut rng) {
                report.failure = Some(format!("step {step}: {failure}"));
                return report;
            }
        } else if (68..76).contains(&roll) {
            if let Err(failure) = drive::step(&mut devices, &mut drive, &mut marks, &mut report, now, &mut rng) {
                report.failure = Some(format!("step {step}: {failure}"));
                return report;
            }
        } else if (76..82).contains(&roll) {
            if let Err(failure) = flow::step(&mut devices, &mut flow, &mut marks, &mut report, now, &mut rng) {
                report.failure = Some(format!("step {step}: {failure}"));
                return report;
            }
        } else {
            let from = rng.below(n as u64) as usize;
            let to = (from + 1 + rng.below(n as u64 - 1) as usize) % n;
            if devices[from].partitioned || devices[to].partitioned {
                report.blocked += 1;
                continue;
            }
            report.syncs += 1;
            if !sync(&mut devices, from, to, now, cfg.fault_rate, &mut rng).0 {
                report.faults += 1;
            }
        }

        if let Some(failure) = check_local_invariants(&devices) {
            report.failure = Some(format!("step {step}: {failure}"));
            return report;
        }
    }

    // Heal the network and let every pair sync until nothing moves.
    for d in &mut devices {
        d.partitioned = false;
    }
    heal(&mut devices, now, &mut rng);
    // Workers deal with what reached them, a few rounds, syncing in between.
    for _ in 0..4 {
        now += 500;
        for d in devices.iter_mut() {
            if let Err(failure) = compute::drain(d, &mut marks, &mut jobs, &mut report, now, &mut rng) {
                report.failure = Some(format!("draining jobs: {failure}"));
                return report;
            }
        }
        heal(&mut devices, now, &mut rng);
    }
    if let Err(failure) = bridge::after_step(&devices, &mut ports, &mut report, &mut rng) {
        report.failure = Some(format!("after healing: {failure}"));
        return report;
    }
    if let Err(failure) = drive::converge(&devices, &mut drive, &mut report, &mut rng) {
        report.failure = Some(format!("after healing: {failure}"));
        return report;
    }
    if let Err(failure) = flow::converge(&devices, &mut flow, &mut report, &mut rng) {
        report.failure = Some(format!("after healing: {failure}"));
        return report;
    }

    report.failure = check_local_invariants(&devices)
        .or_else(|| check_convergence(&devices))
        .or_else(|| check_marks(&devices, &marks))
        .or_else(|| check_notes(&devices, &marks))
        .or_else(|| check_shelf(&devices, &marks, now))
        .or_else(|| compute::check(&devices, &marks))
        .or_else(|| bridge::check(&devices, &marks))
        .or_else(|| drive::check(&devices, &drive))
        .or_else(|| flow::check(&devices, &flow));
    for i in 0..TRANSFERS {
        if report.failure.is_some() {
            break;
        }
        match transfer::run(&mut rng) {
            Ok(t) => {
                report.chunks_fetched += t.accepted;
                report.forged_chunks += t.forged;
                report.transfer_restarts += t.restarts;
            }
            Err(why) => report.failure = Some(format!("chunk transfer {i}: {why}")),
        }
    }
    report
}

/// Let every pair sync until nothing moves.
fn heal(devices: &mut [Device], now: u64, rng: &mut Rng) {
    let n = devices.len();
    for _ in 0..(2 * n + 4) {
        for from in 0..n {
            for to in 0..n {
                if from != to {
                    // Page until caught up, but stop when a page makes no
                    // progress: the receiver may rightly refuse what is left.
                    loop {
                        let applied = sync(devices, from, to, now, 0.0, rng).1;
                        if applied == 0 || !more(devices, from, to) {
                            break;
                        }
                    }
                }
            }
        }
    }
}

fn physical(now: u64, skew_ms: i64) -> u64 {
    (now as i64 + skew_ms).max(0) as u64
}

fn more(devices: &[Device], from: usize, to: usize) -> bool {
    devices[from].log.missing_for(&devices[to].log.version_vector()).1
}

/// One-way sync `from -> to` of one page. Returns (no fault hit it, operations applied).
fn sync(devices: &mut [Device], from: usize, to: usize, now: u64, fault_rate: f64, rng: &mut Rng) -> (bool, usize) {
    let vv = devices[to].log.version_vector();
    let (mut batch, _) = devices[from].log.missing_for(&vv);
    let mut clean = true;
    if fault_rate > 0.0 && rng.chance(fault_rate) {
        clean = false;
        match rng.below(4) {
            0 => batch.clear(),                                              // lost
            1 => batch.truncate(rng.below(batch.len() as u64 + 1) as usize), // cut short
            2 if !batch.is_empty() => {
                let i = rng.below(batch.len() as u64) as usize;
                let op = batch[i].clone();
                batch.push(op); // duplicated
            }
            _ if batch.len() > 1 => {
                let i = rng.below(batch.len() as u64) as usize;
                let j = rng.below(batch.len() as u64) as usize;
                batch.swap(i, j); // reordered
            }
            _ => {}
        }
    }
    let t = physical(now, devices[to].skew_ms);
    let applied = apply_to(&mut devices[to], batch, t);
    (clean, applied)
}

/// Apply a batch from the network to `d`, and feed the operations that were
/// new to its in-memory notes, in the order they arrived (faults reorder and
/// duplicate them). Returns how many were applied.
fn apply_to(d: &mut Device, batch: Vec<Op>, t: u64) -> usize {
    let before = d.log.version_vector();
    let out = d.log.apply_batch(batch.clone(), t);
    let after = d.log.version_vector();
    let mut seen = BTreeSet::new();
    let fresh: Vec<Op> = batch
        .into_iter()
        .filter(|op| {
            let had = before.get(&op.device).copied().unwrap_or(0);
            let has = after.get(&op.device).copied().unwrap_or(0);
            op.seq > had && op.seq <= has && seen.insert(op.id())
        })
        .collect();
    feed(d, &fresh, out.membership_changed);
    out.applied
}

/// Keep `d`'s in-memory notes current, as the daemon does: apply each new
/// edit as it comes, or rebuild everything from the log after a membership
/// change (which can prune operations). Each change to a note's text goes to
/// its editor, which has not shown it yet.
fn feed(d: &mut Device, fresh: &[Op], rebuild: bool) {
    if rebuild {
        let held: BTreeSet<NoteRef> = d.notes.keys().copied().chain(d.log.note_refs()).collect();
        for note in held {
            let doc = d.log.build_note(note);
            d.version += 1;
            let live = d.notes.entry(note).or_insert_with(|| LiveNote::new(Doc::new(), 0));
            if let Some(patch) = live.replace(doc, d.version) {
                d.editors.entry(note).or_default().unseen.push((patch.to, patch.change.delta));
            }
        }
        return;
    }
    let mut edits: BTreeMap<NoteRef, Vec<_>> = BTreeMap::new();
    for op in fresh {
        if let OpKind::NoteEdit { note, edit } = &op.kind {
            edits.entry(*note).or_default().push((op.device, edit));
        }
    }
    for (note, edits) in edits {
        d.version += 1;
        let live = d.notes.entry(note).or_insert_with(|| LiveNote::new(Doc::new(), 0));
        if let Some(patch) = live.apply(edits, d.version) {
            d.editors.entry(note).or_default().unseen.push((patch.to, patch.change.delta));
        }
    }
}

/// Type, delete and replace at random places in `note`, in an editor that may
/// not have shown the latest changes, exactly as the app and the daemon do
/// between them. Returns whether the editor was behind, or `None` if there was
/// nothing left to do. Fails if the editor ends up showing anything other than
/// the note.
fn type_in_editor(d: &mut Device, note: NoteRef, t: u64, rng: &mut Rng) -> Result<Option<bool>, String> {
    let editor = d.editors.entry(note).or_default();
    // It has shown some of what it was sent, perhaps all.
    let shown = rng.below(editor.unseen.len() as u64 + 1) as usize;
    for (to, delta) in editor.unseen.drain(..shown) {
        editor.text = delta.apply(&editor.text).ok_or("a patch did not fit the editor's text")?;
        editor.version = to;
    }
    let mut typed = Delta::new();
    let mut left = editor.text.chars().count();
    for _ in 0..=rng.below(2) {
        let keep = rng.below(left as u64 + 1) as usize;
        let delete = (rng.below(4) as usize).min(left - keep);
        typed.keep(keep);
        let text: String = (0..rng.below(7)).map(|_| char::from(b'a' + rng.below(26) as u8)).collect();
        typed.insert(&text);
        typed.delete(delete);
        left -= keep + delete;
    }
    let typed = typed.finish();

    // The daemon's side: carry the change over what the editor has not seen,
    // and sign it as one or more operations.
    let stale = !editor.unseen.is_empty();
    let live = d.notes.entry(note).or_insert_with(|| LiveNote::new(Doc::new(), 0));
    let delta = live.rebase(editor.version, &typed).ok_or("the note forgot a version its editor had just seen")?;
    let mut text = typed.apply(&editor.text).ok_or("the typed change did not fit")?;
    if delta.is_empty() {
        return Ok(None);
    }
    d.version += 1;
    let me = d.log.me();
    let log = &mut d.log;
    live.type_in(me, delta, d.version, |doc, delta| {
        let (edit, rest) = doc.edit_for(log.next_note_counter(), delta).map_err(|e| format!("did not fit: {e:?}"))?;
        let kind = OpKind::NoteEdit { note, edit: edit.clone() };
        log.append_local(kind, t).map_err(|e| format!("{e:?}"))?;
        Ok::<_, String>((edit, rest))
    })?;

    // The editor's side: what it had not seen, carried over what was typed.
    let mut pending = typed;
    for (_, delta) in editor.unseen.drain(..) {
        let (pending2, delta2) = transform(&pending, &delta);
        text = delta2.apply(&text).ok_or("a patch did not fit over what was typed")?;
        pending = pending2;
    }
    if text != live.doc().text() {
        return Err(format!("the editor shows {text:?}, the note is {:?}", live.doc().text()));
    }
    (editor.version, editor.text) = (live.version(), text);
    Ok(Some(stale))
}

/// An honest device revokes another (not the root), which is then treated as
/// compromised: it keeps writing, and none of those writes may stick.
fn revoke_one(devices: &mut [Device], now: u64, rng: &mut Rng) {
    let n = devices.len();
    let target = 1 + rng.below(n as u64 - 1) as usize;
    let revoker = (0..n)
        .filter(|&i| i != target && devices[i].revoked_after.is_none())
        .nth(rng.below(n as u64 - 1) as usize % (n - 1));
    let Some(revoker) = revoker else { return };
    let target_id = devices[target].log.me();
    let cutoff = devices[revoker].log.ops_from(target_id).len() as u64;
    let t = physical(now, devices[revoker].skew_ms);
    devices[revoker]
        .log
        .append_local(OpKind::DeviceRevoked { device: target_id, after_seq: cutoff }, t)
        .expect("within limits");
    devices[revoker].created += 1;
    devices[target].revoked_after = Some(cutoff);
    feed(&mut devices[revoker], &[], true);
}

/// The adversary injects a forged, tampered or foreign operation into a device.
fn attack(devices: &mut [Device], attacker: &DeviceKey, now: u64, rng: &mut Rng) {
    let n = devices.len();
    let victim = rng.below(n as u64) as usize;
    let author = rng.below(n as u64) as usize;
    let author_id = devices[author].log.me();
    let next = devices[victim].log.ops_from(author_id).len() as u64 + 1;
    let ts = devices[victim].log.clock();
    let forged = match rng.below(10) {
        // Ends a job as a member that is its worker, signed by the attacker.
        // Honest devices never fail a job with `BadOutput`, so holding it is a forgery.
        9 => {
            let Some(job) = devices[victim].log.jobs().into_keys().next() else { return };
            let outcome = Outcome::Failed(FailCode::BadOutput);
            let mut op = Op::sign(attacker, next, ts, OpKind::JobEnd { job, outcome });
            op.device = author_id;
            op
        }
        // Grants a member power over itself... to itself, or labels one of
        // its ports, signed by the attacker. Honest devices never grant to
        // themselves, and never write FORGED.
        8 => {
            // Stopping one of the member's real shares: if it stuck,
            // `drive::check` would find the share gone.
            let real = devices[victim].log.drive_shares().0.into_keys().find(|(on, _)| *on == author_id);
            let share = tether_core::drive::ShareId([0xF0; 16]);
            let kind = match rng.below(8) {
                6 => OpKind::Grant { to: author_id, cap: Capability::InputControl, allowed: true },
                7 => OpKind::Desk(forged_desk()),
                5 => match real {
                    Some((_, share)) => OpKind::DriveStop { share },
                    None => return,
                },
                0 => OpKind::Grant { to: author_id, cap: Capability::TasksRun(TaskKind::Video), allowed: true },
                1 => OpKind::Grant { to: author_id, cap: Capability::PortsConnect(3000), allowed: true },
                2 => OpKind::Grant { to: author_id, cap: Capability::FilesRead(share), allowed: true },
                3 => OpKind::DriveShare { share, name: FORGED.into() },
                _ => OpKind::PortLabel { port: 3000, label: FORGED.into() },
            };
            let mut op = Op::sign(attacker, next, ts, kind);
            op.device = author_id;
            op
        }
        // Takes a real item off the shelf, signed by the attacker, claiming
        // to be a member. If it stuck, `check_shelf` would find it missing.
        7 => {
            let Some(target) = devices[victim].log.shelf(now).first().map(|i| i.item) else { return };
            let mut op = Op::sign(attacker, next, ts, OpKind::ShelfRemove { item: target });
            op.device = author_id;
            op
        }
        // Types into the scratchpad, signed by the attacker, claiming to be a member.
        6 => {
            let first = tether_core::notes::first_counter(next).expect("small");
            let run = Run { first, parent: None, side: Side::Right, text: FORGED.into() };
            let edit = Edit { inserts: vec![run], deletes: vec![] };
            let mut op = Op::sign(attacker, next, ts, OpKind::NoteEdit { note: NoteRef::SCRATCHPAD, edit });
            op.device = author_id;
            op
        }
        // Renames a member, signed by the attacker, claiming to be a member.
        5 => {
            let mut op = Op::sign(attacker, next, ts, OpKind::Rename { device: author_id, name: FORGED.into() });
            op.device = author_id;
            op
        }
        // Deletes a real item, signed by the attacker, claiming to be a member.
        // If it stuck, `check_marks` would find the item missing.
        4 => {
            let target = devices[victim].log.clipboard_history().first().map(|op| op.id());
            let Some(item) = target.and_then(|id| devices[victim].log.item_ref(id)) else { return };
            let mut op = Op::sign(attacker, next, ts, OpKind::Delete { item });
            op.device = author_id;
            op
        }
        // Signed by the attacker, claiming to be a member.
        0 => {
            let mut op = Op::sign(attacker, next, ts, OpKind::ClipboardText(FORGED.into()));
            op.device = author_id;
            op
        }
        // The attacker's own key, which no member ever added.
        1 => Op::sign(attacker, 1, ts, OpKind::ClipboardText(FORGED.into())),
        // A real operation with its contents changed.
        2 => match devices[author].log.ops_from(author_id).last() {
            Some(real) => {
                let mut op = real.clone();
                op.kind = OpKind::ClipboardText(FORGED.into());
                op
            }
            None => return,
        },
        // The attacker tries to add itself to the group.
        _ => {
            let mut op =
                Op::sign(attacker, next, ts, OpKind::DeviceAdded { device: attacker.id(), name: FORGED.into() });
            op.device = author_id;
            op
        }
    };
    let t = physical(now, devices[victim].skew_ms);
    apply_to(&mut devices[victim], vec![forged], t);
}

/// A desk the adversary signs in a member's name. No honest device ever
/// signs a screen with this id.
fn forged_desk() -> tether_core::flow::Desk {
    let px = (1920, 1080);
    tether_core::flow::Desk {
        screens: vec![tether_core::flow::Screen { id: 0xF0_F0F0, px, mm: (0, 0), scale: 100, primary: true }],
        links: vec![],
    }
}

fn holds_forgery(log: &OpLog) -> bool {
    log.all_ops().any(|op| match &op.kind {
        OpKind::ClipboardText(t) => t == FORGED,
        OpKind::DeviceAdded { name, .. } => name == FORGED,
        // Forged deletes carry real item references; `check_marks` catches them.
        OpKind::Rename { name, .. } => name == FORGED,
        OpKind::NoteCreate { title } => title == FORGED,
        OpKind::NoteEdit { edit, .. } => edit.inserts.iter().any(|r| r.text == FORGED),
        OpKind::NoteMeta { title, notebook, .. } => [title, notebook].iter().any(|f| f.as_deref() == Some(FORGED)),
        OpKind::ShelfAdd { name, .. } => name == FORGED,
        OpKind::JobEnd { outcome, .. } => *outcome == Outcome::Failed(FailCode::BadOutput),
        OpKind::Grant { to, .. } => *to == op.device,
        OpKind::PortLabel { label, .. } => label == FORGED,
        OpKind::DriveShare { name, .. } => name == FORGED,
        // A forged stop would end a share early; `drive::check` would catch it.
        OpKind::DriveStop { .. } => false,
        OpKind::Desk(desk) => *desk == forged_desk(),
        OpKind::JobSubmit { .. } | OpKind::JobCancel { .. } => false,
        OpKind::DeviceRevoked { .. }
        | OpKind::Pin { .. }
        | OpKind::Delete { .. }
        | OpKind::Send { .. }
        | OpKind::ShelfRemove { .. }
        | OpKind::ShelfPin { .. } => false,
    })
}

/// Pins and deletes, checked against an oracle built from what the devices
/// actually did (not from the log's own resolution):
/// - an item is deleted exactly when some effective delete names it (delete
///   wins; nothing else can hide an item, forged deletes included);
/// - an undeleted item is pinned exactly when its latest effective pin, by
///   (HLC time, device, seq), says so.
///
/// "Effective" means the author was not revoked, or the operation is within
/// its cutoff; and the item itself must be effective too.
/// Notes, after the network heals:
/// - every honest device holds the same notes, with the same titles, notebooks,
///   pins and trash (which must also be what an oracle over the changes the
///   devices made says), the same text and the same author of every character,
///   and the same history, whose newest version is the text;
/// - each device's in-memory copy, updated in whatever order edits arrived,
///   equals the log, and so does the editor that followed its patches;
/// - with no revocation in the run, nothing is lost: the visible characters
///   are exactly those inserted minus those deleted, and no edit is left
///   waiting for a missing character. (A revocation prunes the revoked
///   device's later characters, and edits anchored to them rightly wait, so
///   there only convergence is checked.)
fn check_notes(devices: &[Device], marks: &[Op]) -> Option<String> {
    let honest: Vec<&Device> = devices.iter().filter(|d| d.revoked_after.is_none()).collect();
    let first = &honest[0].log;
    let notes = first.notes();
    for d in &honest[1..] {
        if d.log.notes() != notes {
            return Some(format!("{} and {} list different notes", d.log.me(), first.me()));
        }
    }
    if let Some(failure) = check_note_metas(devices, first, marks) {
        return Some(failure);
    }
    let revoked = devices.iter().any(|d| d.revoked_after.is_some());
    for &note in notes.keys() {
        let doc = first.note_doc(note).expect("listed notes exist");
        // The daemon's way (edits applied one by one as they arrived, in
        // whatever order the network delivered them) must give the same
        // note as rebuilding it from the log.
        for d in &honest {
            let canonical = d.log.note_doc(note).expect("listed notes exist");
            let empty = LiveNote::new(Doc::new(), 0);
            let live = d.notes.get(&note).unwrap_or(&empty).doc();
            if live.text() != canonical.text() || live.authors() != canonical.authors() {
                return Some(format!(
                    "{}'s live copy of note {note:?} differs from its log: {:?} vs {:?}",
                    d.log.me(),
                    live.text(),
                    canonical.text()
                ));
            }
            // An editor that shows everything it was sent shows the note.
            let shown = d.editors.get(&note).map_or(Some(String::new()), |e| {
                e.unseen.iter().try_fold(e.text.clone(), |text, (_, delta)| delta.apply(&text))
            });
            if shown.as_deref() != Some(&canonical.text()) {
                return Some(format!("{}'s editor shows {shown:?}, not {:?}", d.log.me(), canonical.text()));
            }
        }
        let history = first.note_history(note);
        let newest = history.first().map(|r| first.note_at(note, r.at, r.author));
        if newest.is_some_and(|doc_at| doc_at.map_or(true, |then| then.text() != doc.text())) {
            return Some(format!("the newest version in the history of {note:?} is not its text"));
        }
        if let Some(d) = honest[1..].iter().find(|d| d.log.note_history(note) != history) {
            return Some(format!("{} and {} disagree about the history of {note:?}", d.log.me(), first.me()));
        }
        for d in &honest[1..] {
            let other = d.log.note_doc(note).expect("listed notes exist");
            if other.text() != doc.text() || other.spans() != doc.spans() {
                return Some(format!("{} and {} disagree about note {note:?}", d.log.me(), first.me()));
            }
        }
        if revoked {
            continue;
        }
        // Every version in the history is complete: nothing in it hangs on an
        // edit that sorts later.
        for r in &history {
            if first.note_at(note, r.at, r.author).map_or(true, |doc| doc.waiting() != 0) {
                return Some(format!("a version in the history of {note:?} is incomplete"));
            }
        }
        let (mut inserted, mut deleted) = (BTreeSet::new(), BTreeSet::new());
        for op in first.all_ops() {
            if let OpKind::NoteEdit { note: n, edit } = &op.kind {
                if *n != note {
                    continue;
                }
                for run in &edit.inserts {
                    for k in 0..run.text.chars().count() as u64 {
                        inserted.insert(tether_core::notes::CharId { counter: run.first + k, device: op.device });
                    }
                }
                for r in &edit.deletes {
                    for counter in r.from..=r.to {
                        deleted.insert(tether_core::notes::CharId { counter, device: r.device });
                    }
                }
            }
        }
        let expected: BTreeSet<_> = inserted.difference(&deleted).copied().collect();
        let visible: BTreeSet<_> = doc.chars().into_iter().map(|(id, _)| id).collect();
        if visible != expected || doc.waiting() != 0 {
            return Some(format!(
                "note {note:?} lost or kept characters: {} visible, {} expected, {} edits waiting",
                visible.len(),
                expected.len(),
                doc.waiting()
            ));
        }
    }
    None
}

/// The shelf at the end of the run, against an oracle built from what the
/// devices did: an item is there exactly when an effective add made it, no
/// effective removal names it (with its root), and it is pinned by its latest
/// effective pin or has not reached its time to live. Every honest device must
/// show exactly that, at the same moment.
fn check_shelf(devices: &[Device], marks: &[Op], now: u64) -> Option<String> {
    let cutoffs: BTreeMap<DeviceId, u64> =
        devices.iter().filter_map(|d| Some((d.log.me(), d.revoked_after?))).collect();
    let effective = |op: &Op| cutoffs.get(&op.device).map_or(true, |c| op.seq <= *c);
    let mut removed = BTreeSet::new();
    let mut pins: BTreeMap<ShelfRef, (MarkKey, bool)> = BTreeMap::new();
    for op in marks.iter().filter(|op| effective(op)) {
        match &op.kind {
            OpKind::ShelfRemove { item } => {
                removed.insert(*item);
            }
            OpKind::ShelfPin { item, pinned } => {
                let key = (op.ts, op.device, op.seq);
                if pins.get(item).map_or(true, |(held, _)| *held < key) {
                    pins.insert(*item, (key, *pinned));
                }
            }
            _ => {}
        }
    }
    let mut expected: Vec<(ShelfRef, bool)> = marks
        .iter()
        .filter(|op| effective(op))
        .filter_map(|op| {
            let OpKind::ShelfAdd { root, ttl_ms, .. } = &op.kind else { return None };
            let item = ShelfRef { device: op.device, seq: op.seq, root: *root };
            let pinned = pins.get(&item).is_some_and(|(_, p)| *p);
            let alive = pinned || *ttl_ms == 0 || op.ts.wall_ms + ttl_ms > now;
            (!removed.contains(&item) && alive).then_some((item, pinned))
        })
        .collect();
    expected.sort();
    for d in devices.iter().filter(|d| d.revoked_after.is_none()) {
        let mut got: Vec<(ShelfRef, bool)> = d.log.shelf(now).iter().map(|i| (i.item, i.pinned)).collect();
        got.sort();
        if got != expected {
            let pinned = |v: &[(ShelfRef, bool)]| v.iter().filter(|(_, p)| *p).count();
            return Some(format!(
                "{} shows {} shelf items ({} pinned), expected {} ({} pinned)",
                d.log.me(),
                got.len(),
                pinned(&got),
                expected.len(),
                pinned(&expected)
            ));
        }
    }
    None
}

/// What decides which of two changes to the same thing is the later one.
type MarkKey = (Timestamp, DeviceId, u64);

/// Each note's title, notebook, pin and trash, against an oracle: for each
/// field, the latest effective change by (HLC time, device, seq). The
/// scratchpad ignores all of them.
fn check_note_metas(devices: &[Device], log: &OpLog, marks: &[Op]) -> Option<String> {
    let cutoffs: BTreeMap<DeviceId, u64> =
        devices.iter().filter_map(|d| Some((d.log.me(), d.revoked_after?))).collect();
    for (note, info) in log.notes() {
        let mut fields: [Option<(MarkKey, String)>; 4] = Default::default();
        for op in marks.iter().filter(|op| cutoffs.get(&op.device).map_or(true, |c| op.seq <= *c)) {
            let OpKind::NoteMeta { note: n, title, notebook, pinned, trashed } = &op.kind else { continue };
            let key = (op.ts, op.device, op.seq);
            let values =
                [title.clone(), notebook.clone(), pinned.map(|p| p.to_string()), trashed.map(|t| t.to_string())];
            for (field, value) in fields.iter_mut().zip(values) {
                if let (true, Some(v)) = (*n == note, value) {
                    if field.as_ref().map_or(true, |(held, _)| *held < key) {
                        *field = Some((key, v));
                    }
                }
            }
        }
        if note == NoteRef::SCRATCHPAD {
            fields = Default::default();
        }
        let created = log.ops_from(note.device).get((note.seq as usize).wrapping_sub(1));
        let title = match created.map(|op| &op.kind) {
            Some(OpKind::NoteCreate { title }) => title.clone(),
            _ => String::new(),
        };
        let got = [info.title, info.notebook, info.pinned.to_string(), info.trashed.to_string()];
        let defaults = [title, String::new(), "false".into(), "false".into()];
        let expected: Vec<String> = fields.into_iter().zip(defaults).map(|(f, d)| f.map_or(d, |(_, v)| v)).collect();
        if got[..] != expected[..] {
            return Some(format!("note {note:?} shows {got:?}, expected {expected:?}"));
        }
    }
    None
}

fn check_marks(devices: &[Device], marks: &[Op]) -> Option<String> {
    let effective = |author: DeviceId, seq: u64| {
        devices
            .iter()
            .find(|d| d.log.me() == author)
            .is_some_and(|d| !matches!(d.revoked_after, Some(cutoff) if seq > cutoff))
    };
    let mut deleted: BTreeSet<ItemId> = BTreeSet::new();
    let mut latest: BTreeMap<ItemId, ((Timestamp, DeviceId, u64), bool)> = BTreeMap::new();
    let mut names: BTreeMap<DeviceId, ((Timestamp, DeviceId, u64), String)> = BTreeMap::new();
    for op in marks.iter().filter(|op| effective(op.device, op.seq)) {
        match &op.kind {
            OpKind::Rename { device, name } => {
                let key = (op.ts, op.device, op.seq);
                let slot = names.entry(*device).or_insert((key, name.clone()));
                if key > slot.0 {
                    *slot = (key, name.clone());
                }
            }
            OpKind::Delete { item } if effective(item.device, item.seq) => {
                deleted.insert((item.device, item.seq));
            }
            OpKind::Pin { item, pinned } if effective(item.device, item.seq) => {
                let key = (op.ts, op.device, op.seq);
                let slot = latest.entry((item.device, item.seq)).or_insert((key, *pinned));
                if key > slot.0 {
                    *slot = (key, *pinned);
                }
            }
            _ => {}
        }
    }
    let pinned: BTreeSet<ItemId> =
        latest.into_iter().filter(|(id, (_, p))| *p && !deleted.contains(id)).map(|(id, _)| id).collect();

    for d in devices.iter().filter(|d| d.revoked_after.is_none()) {
        let got = d.log.marks();
        if got.deleted != deleted {
            let (extra, missing): (Vec<_>, Vec<_>) =
                (got.deleted.difference(&deleted).collect(), deleted.difference(&got.deleted).collect());
            return Some(format!("{} deleted the wrong items: extra {extra:?}, missing {missing:?}", d.log.me()));
        }
        if got.pinned != pinned {
            return Some(format!("{} pins {:?}, expected {:?}", d.log.me(), got.pinned, pinned));
        }
        if let Some(op) = d.log.clipboard_history().iter().find(|op| deleted.contains(&op.id())) {
            return Some(format!("{} still shows deleted item {:?}", d.log.me(), op.id()));
        }
        let expected: BTreeMap<DeviceId, String> = names.iter().map(|(d, (_, n))| (*d, n.clone())).collect();
        if d.log.renames() != expected {
            return Some(format!("{} names devices {:?}, expected {expected:?}", d.log.me(), d.log.renames()));
        }
    }
    None
}

/// Invariants that must hold at every step, not only at the end.
fn check_local_invariants(devices: &[Device]) -> Option<String> {
    for d in devices {
        if holds_forgery(&d.log) {
            return Some(format!("{} accepted a forged operation", d.log.me()));
        }
        for author in devices.iter().map(|x| x.log.me()) {
            let ops = d.log.ops_from(author);
            for (i, op) in ops.iter().enumerate() {
                if op.seq != i as u64 + 1 {
                    return Some(format!("{} holds {}'s ops out of sequence", d.log.me(), author));
                }
            }
            if ops.windows(2).any(|w| w[0].ts >= w[1].ts) {
                return Some(format!("{}'s timestamps went backwards on {}", author, d.log.me()));
            }
        }
    }
    None
}

fn check_convergence(devices: &[Device]) -> Option<String> {
    let honest: Vec<&Device> = devices.iter().filter(|d| d.revoked_after.is_none()).collect();
    // Defence in depth: `apply_remote` verifies every signature on arrival, so
    // re-verify once at the end, on one honest device (every honest device
    // holds the same operations, checked below). Every step would be too slow.
    if honest[0].log.all_ops().any(|op| !op.signature_is_valid()) {
        return Some(format!("{} holds an operation with a bad signature", honest[0].log.me()));
    }
    let first = &honest[0].log;
    let history = |log: &OpLog| log.clipboard_history().iter().map(|op| op.id()).collect::<Vec<_>>();

    for d in devices {
        let id: DeviceId = d.log.me();
        let held = first.ops_from(id).len() as u64;
        let expected = match d.revoked_after {
            None => d.created,
            Some(cutoff) => cutoff.min(d.created),
        };
        if held != expected {
            return Some(format!(
                "{id}: {} created (cutoff {:?}), {} held by {}",
                d.created,
                d.revoked_after,
                held,
                first.me()
            ));
        }
        if let Some(cutoff) = d.revoked_after {
            if !first.trust().cutoffs.contains_key(&id) || first.trust().cutoff(id) != cutoff {
                return Some(format!("{id} should be revoked after {cutoff}"));
            }
            if !d.log.is_revoked() {
                return Some(format!("{id} never learned it was revoked"));
            }
        }
    }
    for d in &honest[1..] {
        if d.log.version_vector() != first.version_vector() {
            return Some(format!("{} and {} hold different operations", d.log.me(), first.me()));
        }
        if d.log.trust() != first.trust() {
            return Some(format!("{} and {} disagree about membership", d.log.me(), first.me()));
        }
        if history(&d.log) != history(first) {
            return Some(format!("{} orders clipboard history differently from {}", d.log.me(), first.me()));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn many_seeds_converge_under_attack() {
        // The 10,000-seed run is the CLI's job (in CI, in release mode).
        let cfg = Config::default();
        let (mut attacks, mut revocations, mut deletes, mut marks, mut renames) = (0, 0, 0, 0, 0);
        let (mut edits, mut stale, mut metas) = (0, 0, 0);
        let (mut adds, mut removes, mut pins) = (0, 0, 0);
        let (mut fetched, mut forged, mut restarts) = (0, 0, 0);
        let (mut port_grants, mut labels, mut accepted, mut refused_conns, mut withdrawn) = (0, 0, 0, 0, 0);
        let (mut submitted, mut started, mut refused, mut cancels, mut grants, mut meddles, mut crashes) =
            (0, 0, 0, 0, 0, 0, 0);
        let mut drive = [0usize; 9];
        let mut flow = [0usize; 10];
        for seed in 0..300 {
            let report = run(seed, &cfg);
            assert!(report.failure.is_none(), "seed {seed} failed: {:?}", report.failure);
            for (sum, n) in drive.iter_mut().zip([
                report.drive_shares,
                report.drive_grants,
                report.drive_stops,
                report.drive_published,
                report.drive_heads,
                report.drive_old_heads,
                report.drive_forged_heads,
                report.drive_refused,
                report.drive_poisoned,
            ]) {
                *sum += n;
            }
            for (sum, n) in flow.iter_mut().zip([
                report.flow_desks,
                report.flow_grants,
                report.flow_enters,
                report.flow_accepted,
                report.flow_refused,
                report.flow_injected,
                report.flow_takeovers,
                report.flow_withdrawn,
                report.flow_races,
                report.flow_contests,
            ]) {
                *sum += n;
            }
            port_grants += report.port_grants;
            labels += report.port_labels;
            accepted += report.bridge_accepted;
            refused_conns += report.bridge_refused;
            withdrawn += report.bridge_withdrawn;
            submitted += report.jobs_submitted;
            started += report.jobs_started;
            refused += report.jobs_refused;
            cancels += report.job_cancels;
            grants += report.grants;
            meddles += report.meddles;
            crashes += report.worker_crashes;
            attacks += report.attacks;
            revocations += report.revoked as usize;
            deletes += report.deletes;
            marks += report.marks;
            renames += report.renames;
            edits += report.note_edits;
            stale += report.stale_edits;
            metas += report.note_metas;
            adds += report.shelf_adds;
            removes += report.shelf_removes;
            pins += report.shelf_pins;
            fetched += report.chunks_fetched;
            forged += report.forged_chunks;
            restarts += report.transfer_restarts;
        }
        assert!(
            submitted > 1_000
                && started > 200
                && refused > 200
                && cancels > 100
                && grants > 300
                && meddles > 100
                && crashes > 300,
            "compute must be exercised: {submitted} submitted, {started} started, {refused} refused, {cancels} cancels, {grants} grants, {meddles} meddles, {crashes} crashes"
        );
        println!("bridge: {port_grants} grants, {labels} labels, {accepted} accepted, {refused_conns} refused, {withdrawn} withdrawn");
        assert!(
            // 6,184 grants, 860 labels, 515 accepted, 1,309 refused, 63 withdrawn when written.
            port_grants > 3_000 && labels > 400 && accepted > 300 && refused_conns > 700 && withdrawn > 35,
            "the bridge must be exercised: {port_grants} grants, {labels} labels, {accepted} accepted, {refused_conns} refused, {withdrawn} closed on withdrawal"
        );
        // Shares, grants, stops, new heads, heads accepted, old, forged,
        // requests refused, poisoned answers: 618, 347, 36, 526, 959, 45, 148,
        // 20, 951 when written.
        let [shares, dgrants, stops, published, heads, old, forged_heads, drefused, poisoned] = drive;
        assert!(
            shares > 300
                && dgrants > 170
                && stops > 15
                && published > 250
                && heads > 450
                && old > 20
                && forged_heads > 70
                && drefused > 8
                && poisoned > 450,
            "drive must be exercised: {drive:?}"
        );
        // Desks, grants, sessions asked, accepted, refused, inputs injected,
        // local takeovers, grants withdrawn mid-session, races, takeover
        // attempts: 1206, 1288, 1331, 410, 923, 1109, 114, 67, 1171, 135 when written.
        let [desks, fgrants, enters, faccepted, frefused, injected, takeovers, fwithdrawn, races, contests] = flow;
        assert!(
            desks > 600
                && fgrants > 600
                && enters > 650
                && faccepted > 200
                && frefused > 450
                && injected > 550
                && takeovers > 50
                && fwithdrawn > 30
                && races > 550
                && contests > 65,
            "flow must be exercised: {flow:?}"
        );
        // Restarts depend on the random stream, which every new feature shifts
        // (94 in 300 seeds after Compute was added; over 100 before).
        assert!(
            fetched > 10_000 && forged > 1_000 && restarts > 80,
            "chunk transfers must be exercised: {fetched} {forged} {restarts}"
        );
        assert!(adds > 1_000 && removes > 300 && pins > 300, "the shelf must be exercised: {adds} {removes} {pins}");
        assert!(attacks > 300 && revocations > 80, "the adversary must actually be exercised");
        assert!(deletes > 1_000 && marks > 3 * deletes / 2, "pins and deletes must actually be exercised");
        assert!(renames > 1_000, "renames must actually be exercised");
        assert!(edits > 5_000 && stale > edits / 10 && metas > 500, "notes must be exercised: {edits} {stale} {metas}");
    }

    #[test]
    fn the_same_seed_gives_the_same_run() {
        let cfg = Config::default();
        let (a, b) = (run(42, &cfg), run(42, &cfg));
        assert_eq!((a.ops, a.syncs, a.faults, a.blocked, a.attacks), (b.ops, b.syncs, b.faults, b.blocked, b.attacks));
    }
}
