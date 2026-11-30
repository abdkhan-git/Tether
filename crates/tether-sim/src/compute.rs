//! Compute (F8) in the simulator: devices offer job types, grant and withdraw
//! permission, ask each other for jobs, cancel them, and meddle in jobs that
//! are not theirs; workers start, finish, refuse and cancel jobs as the daemon
//! will, and crash, losing what they were running but not their record of
//! what they started.
//!
//! Every start is judged when it happens, against what the worker itself
//! signed (not against the log's own resolution of grants): it must have been
//! asked by itself, allowed once by its user just now, or allowed by its own
//! latest grant for that requester and job type; the requester must be an
//! active member; nobody may have cancelled it; and no job starts twice. At
//! the end, every honest device's grants and job states must equal an oracle
//! built from what the devices did.

use std::collections::{BTreeMap, BTreeSet};

use tether_core::compute::{
    Capability, Edge, FailCode, ImageFormat, JobRef, JobState, Outcome, Permission, Preset, RefuseCode, TaskKind,
    MAX_JOB_TTL_MS,
};
use tether_core::shelf::{text_root, ShelfKind, ShelfRef};
use tether_core::{DeviceId, Op, OpKind, StartCheck, Timestamp};

use super::{physical, Device, Report, Rng};

/// A device's worker: what it offers, what it started (kept in its store, so
/// it survives a crash), and what it is running now (lost in a crash).
#[derive(Default)]
pub(crate) struct Worker {
    pub offers: BTreeSet<TaskKind>,
    started: BTreeSet<JobRef>,
    running: BTreeMap<JobRef, u64>,
}

impl Worker {
    pub fn new(rng: &mut Rng) -> Self {
        let offers = TaskKind::ALL.into_iter().filter(|_| rng.chance(0.75)).collect();
        Self { offers, ..Self::default() }
    }
}

/// Starts seen so far, per job, across every device.
#[derive(Default)]
pub(crate) struct Oracle {
    starts: BTreeMap<JobRef, u32>,
}

const PRESETS: [Preset; 6] = [
    Preset::ArchiveZip,
    Preset::Image { format: ImageFormat::WebP, edge: Edge::Px1920 },
    Preset::VideoH264_1080p,
    Preset::VideoAudioM4a,
    Preset::TranscribeSrt,
    Preset::ArchiveTarZst,
];

/// One compute action by a random device.
pub(crate) fn step(
    devices: &mut [Device],
    marks: &mut Vec<Op>,
    oracle: &mut Oracle,
    report: &mut Report,
    now: u64,
    rng: &mut Rng,
) -> Result<(), String> {
    let n = devices.len();
    let d = rng.below(n as u64) as usize;
    let t = physical(now, devices[d].skew_ms);
    let me = devices[d].log.me();
    match rng.below(16) {
        // Ask a device (perhaps itself) to run a job on something on the shelf.
        0..=2 => {
            // Mostly something that stays on the shelf; sometimes something
            // that will expire before the worker gets to it.
            let all = devices[d].log.shelf(t);
            let lasting: Vec<_> = all.iter().filter(|i| i.expires_ms.map_or(true, |at| at > t + 60_000)).collect();
            let shelf: Vec<_> = if lasting.is_empty() || rng.chance(0.2) { all.iter().collect() } else { lasting };
            if !shelf.is_empty() {
                let input = shelf[rng.below(shelf.len() as u64) as usize].item;
                let worker = devices[rng.below(n as u64) as usize].log.me();
                let preset = PRESETS[rng.below(PRESETS.len() as u64) as usize];
                let ttl_ms = [3_000, 20_000, MAX_JOB_TTL_MS, MAX_JOB_TTL_MS, MAX_JOB_TTL_MS][rng.below(5) as usize];
                sign(&mut devices[d], OpKind::JobSubmit { preset, input, worker, ttl_ms }, t, marks);
                report.jobs_submitted += 1;
            }
        }
        // Allow another device to run a job type here without asking, or stop.
        3 => {
            let to = devices[(d + 1 + rng.below(n as u64 - 1) as usize) % n].log.me();
            let task = TaskKind::ALL[rng.below(4) as usize];
            let kind = OpKind::Grant { to, cap: Capability::TasksRun(task), allowed: rng.chance(0.7) };
            sign(&mut devices[d], kind, t, marks);
            report.grants += 1;
        }
        // Cancel one of its own jobs that has not ended.
        4 => {
            let open: Vec<JobRef> = devices[d]
                .log
                .jobs()
                .into_values()
                .filter(|j| j.job.device == me && matches!(j.state, JobState::Open { .. }))
                .map(|j| j.job)
                .collect();
            if !open.is_empty() {
                let job = open[rng.below(open.len() as u64) as usize];
                sign(&mut devices[d], OpKind::JobCancel { job }, t, marks);
                report.job_cancels += 1;
            }
        }
        // Meddle: a member, validly signed, cancels or ends a job that is
        // neither its request nor its work. None of it may take effect.
        5 => {
            let others: Vec<(JobRef, DeviceId)> = devices[d]
                .log
                .jobs()
                .into_values()
                .filter(|j| j.job.device != me && j.worker != me)
                .map(|j| (j.job, j.worker))
                .collect();
            if !others.is_empty() {
                let (job, _) = others[rng.below(others.len() as u64) as usize];
                let own_item = devices[d].log.shelf(t).iter().map(|i| i.item).find(|i| i.device == me);
                let kind = match (rng.below(3), own_item) {
                    (0, _) => OpKind::JobCancel { job },
                    (1, Some(output)) => OpKind::JobEnd { job, outcome: Outcome::Done { output } },
                    _ => OpKind::JobEnd { job, outcome: Outcome::Failed(FailCode::ToolFailed) },
                };
                sign(&mut devices[d], kind, t, marks);
                report.meddles += 1;
            }
            // Or, as the worker of a job, claim a result that is another
            // device's item. The log must ignore it; the job stays open.
            let mine: Vec<JobRef> = devices[d]
                .log
                .jobs()
                .into_values()
                .filter(|j| j.worker == me && matches!(j.state, JobState::Open { .. }))
                .map(|j| j.job)
                .collect();
            let foreign = devices[d].log.shelf(t).iter().map(|i| i.item).find(|i| i.device != me);
            if let (false, Some(output)) = (mine.is_empty(), foreign) {
                let job = mine[rng.below(mine.len() as u64) as usize];
                sign(&mut devices[d], OpKind::JobEnd { job, outcome: Outcome::Done { output } }, t, marks);
                report.meddles += 1;
            }
        }
        // The worker crashes and restarts.
        6 => {
            if devices[d].revoked_after.is_none() {
                devices[d].worker.running.clear();
                recover(&mut devices[d], t, marks);
                report.worker_crashes += 1;
            }
        }
        _ => tick(&mut devices[d], t, marks, oracle, report, rng)?,
    }
    devices[d].created = devices[d].log.ops_from(me).len() as u64;
    Ok(())
}

/// After the network heals: one turn of `d`'s worker.
pub(crate) fn drain(
    d: &mut Device,
    marks: &mut Vec<Op>,
    oracle: &mut Oracle,
    report: &mut Report,
    now: u64,
    rng: &mut Rng,
) -> Result<(), String> {
    let t = physical(now, d.skew_ms);
    tick(d, t, marks, oracle, report, rng)?;
    d.created = d.log.ops_from(d.log.me()).len() as u64;
    Ok(())
}

fn sign(d: &mut Device, kind: OpKind, t: u64, marks: &mut Vec<Op>) -> Op {
    let op = d.log.append_local(kind, t).expect("within limits");
    marks.push(op.clone());
    op
}

fn end(d: &mut Device, job: JobRef, outcome: Outcome, t: u64, marks: &mut Vec<Op>) {
    sign(d, OpKind::JobEnd { job, outcome }, t, marks);
}

/// End a job as cancelled, which a worker may do only when the device that
/// asked for it has asked to cancel (judged from the worker's own log, by the
/// requester's signed `JobCancel`, not by the log's resolution of it).
fn cancel(d: &mut Device, job: JobRef, t: u64, marks: &mut Vec<Op>) -> Result<(), String> {
    let asked = d.log.all_ops().any(|op| op.device == job.device && op.kind == OpKind::JobCancel { job });
    if !asked {
        return Err(format!("{} cancelled {job:?}, which its requester never cancelled", d.log.me()));
    }
    end(d, job, Outcome::Cancelled, t, marks);
    Ok(())
}

/// After a restart: a job it started that has neither ended nor is running
/// was interrupted. It is ended as such, never run again.
fn recover(d: &mut Device, t: u64, marks: &mut Vec<Op>) {
    let jobs = d.log.jobs();
    let interrupted: Vec<JobRef> = d
        .worker
        .started
        .iter()
        .filter(|job| !d.worker.running.contains_key(job))
        .filter(|job| jobs.get(job).is_some_and(|j| matches!(j.state, JobState::Open { .. })))
        .copied()
        .collect();
    for job in interrupted {
        end(d, job, Outcome::Failed(FailCode::Interrupted), t, marks);
    }
}

/// The worker's loop: running jobs advance (or stop when cancelled), then
/// each job waiting for it is checked and started, refused or asked about.
fn tick(
    d: &mut Device,
    t: u64,
    marks: &mut Vec<Op>,
    oracle: &mut Oracle,
    report: &mut Report,
    rng: &mut Rng,
) -> Result<(), String> {
    if d.revoked_after.is_some() {
        return Ok(()); // a compromised device's work proves nothing
    }
    let me = d.log.me();
    let running: Vec<(JobRef, u64)> = d.worker.running.iter().map(|(j, l)| (*j, *l)).collect();
    for (job, left) in running {
        let cancelled = d.log.jobs().get(&job).is_some_and(|j| j.state == JobState::Open { cancel_requested: true });
        if cancelled {
            cancel(d, job, t, marks)?;
        } else if left <= 1 {
            if rng.chance(0.8) {
                let text = format!("result of {}-{}", job.seq, t);
                let kind = OpKind::ShelfAdd {
                    kind: ShelfKind::Text,
                    name: format!("result-{}.txt", job.seq),
                    size: text.len() as u64,
                    root: text_root(&text),
                    text: Some(text.clone()),
                    ttl_ms: 0,
                };
                let op = sign(d, kind, t, marks);
                let output = ShelfRef { device: me, seq: op.seq, root: text_root(&text) };
                end(d, job, Outcome::Done { output }, t, marks);
            } else {
                end(d, job, Outcome::Failed(FailCode::ToolFailed), t, marks);
            }
        } else {
            d.worker.running.insert(job, left - 1);
            continue;
        }
        d.worker.running.remove(&job);
    }

    let waiting: Vec<(JobRef, TaskKind)> = d
        .log
        .jobs()
        .into_values()
        .filter(|j| j.worker == me && !d.worker.started.contains(&j.job))
        .map(|j| (j.job, j.task()))
        .collect();
    for (job, task) in waiting {
        let once = match d.log.job_check(job, t) {
            StartCheck::NotMine | StartCheck::Ended => continue,
            StartCheck::Cancel => {
                cancel(d, job, t, marks)?;
                continue;
            }
            StartCheck::Refuse(code) => {
                end(d, job, Outcome::Refused(code), t, marks);
                report.jobs_refused += 1;
                continue;
            }
            StartCheck::Run(_) if !d.worker.offers.contains(&task) => {
                end(d, job, Outcome::Refused(RefuseCode::NotOffered), t, marks);
                report.jobs_refused += 1;
                continue;
            }
            StartCheck::Run(Permission::Own | Permission::Granted) => false,
            // The user answers the prompt, or not yet.
            StartCheck::Run(Permission::Ask) => match rng.below(4) {
                0 => continue,
                1 => {
                    end(d, job, Outcome::Refused(RefuseCode::Denied), t, marks);
                    report.jobs_refused += 1;
                    continue;
                }
                2 => {
                    let to = job.device;
                    sign(d, OpKind::Grant { to, cap: Capability::TasksRun(task), allowed: true }, t, marks);
                    false
                }
                _ => true,
            },
        };
        start(d, job, task, once, t, oracle)?;
        report.jobs_started += 1;
        d.worker.running.insert(job, 1 + rng.below(4));
    }
    Ok(())
}

/// Judge a start against what the worker itself signed and holds, then record it.
fn start(d: &mut Device, job: JobRef, task: TaskKind, once: bool, t: u64, oracle: &mut Oracle) -> Result<(), String> {
    let me = d.log.me();
    let granted = d
        .log
        .ops_from(me)
        .iter()
        .rev()
        .find_map(|op| match op.kind {
            OpKind::Grant { to, cap: Capability::TasksRun(k), allowed } if to == job.device && k == task => {
                Some(allowed)
            }
            _ => None,
        })
        .unwrap_or(false);
    if !(job.device == me || once || granted) {
        return Err(format!("{me} started {job:?} from {} without permission", job.device));
    }
    if !d.log.trust().is_active(job.device) {
        return Err(format!("{me} started {job:?} for a revoked device"));
    }
    let cancelled = d.log.all_ops().any(|op| op.device == job.device && op.kind == OpKind::JobCancel { job });
    if cancelled {
        return Err(format!("{me} started {job:?} after it was cancelled"));
    }
    let submit = usize::try_from(job.seq - 1).ok().and_then(|i| d.log.ops_from(job.device).get(i));
    match submit.map(|op| (&op.kind, op.ts.wall_ms)) {
        Some((OpKind::JobSubmit { ttl_ms, .. }, at)) if t.saturating_sub(at) < *ttl_ms => {}
        _ => return Err(format!("{me} started {job:?}, which is stale or not a request")),
    }
    let count = oracle.starts.entry(job).or_default();
    *count += 1;
    if *count > 1 {
        return Err(format!("{job:?} started twice"));
    }
    d.worker.started.insert(job);
    Ok(())
}

/// At the end: grants and job states on every honest device equal an oracle
/// over what the devices did, and no honest worker ended a job twice.
pub(crate) fn check(devices: &[Device], marks: &[Op]) -> Option<String> {
    let cutoffs: BTreeMap<DeviceId, u64> =
        devices.iter().filter_map(|d| Some((d.log.me(), d.revoked_after?))).collect();
    let effective = |op: &&Op| cutoffs.get(&op.device).map_or(true, |c| op.seq <= *c);
    let active = |id: &DeviceId| !cutoffs.contains_key(id);
    type Key = (Timestamp, DeviceId, u64);

    let mut latest: BTreeMap<(DeviceId, DeviceId, Capability), (Key, bool)> = BTreeMap::new();
    let mut submits = BTreeMap::new();
    let mut ends: BTreeMap<JobRef, Vec<(Key, DeviceId, Outcome)>> = BTreeMap::new();
    let mut cancelled: BTreeSet<JobRef> = BTreeSet::new();
    for op in marks.iter().filter(effective) {
        let key = (op.ts, op.device, op.seq);
        match op.kind {
            OpKind::Grant { to, cap, allowed } => {
                let slot = latest.entry((op.device, to, cap)).or_insert((key, allowed));
                if key > slot.0 {
                    *slot = (key, allowed);
                }
            }
            OpKind::JobSubmit { worker, .. } => {
                submits.insert(JobRef { device: op.device, seq: op.seq }, worker);
            }
            OpKind::JobEnd { job, outcome } => ends.entry(job).or_default().push((key, op.device, outcome)),
            OpKind::JobCancel { job } if job.device == op.device => {
                cancelled.insert(job);
            }
            _ => {}
        }
    }
    let grants: BTreeSet<(DeviceId, DeviceId, Capability)> = latest
        .into_iter()
        .filter(|((on, to, _), (_, allowed))| *allowed && active(on) && active(to))
        .map(|(g, _)| g)
        .collect();
    let expected: BTreeMap<JobRef, JobState> = submits
        .iter()
        .map(|(job, worker)| {
            let first = ends
                .get(job)
                .into_iter()
                .flatten()
                .filter(|(_, by, outcome)| {
                    by == worker && !matches!(outcome, Outcome::Done { output } if output.device != *worker)
                })
                .min_by_key(|(key, _, _)| *key);
            let state = match first {
                Some((_, _, outcome)) => JobState::Ended(*outcome),
                None if !active(worker) => JobState::Lost,
                None => JobState::Open { cancel_requested: cancelled.contains(job) },
            };
            (*job, state)
        })
        .collect();

    for (job, worker) in &submits {
        let honest = devices.iter().any(|d| d.log.me() == *worker && d.revoked_after.is_none());
        let by_worker = ends.get(job).map_or(0, |e| {
            e.iter()
                .filter(|(_, by, o)| by == worker && !matches!(o, Outcome::Done { output } if output.device != *worker))
                .count()
        });
        if honest && by_worker > 1 {
            return Some(format!("{worker} ended {job:?} {by_worker} times"));
        }
    }
    for d in devices.iter().filter(|d| d.revoked_after.is_none()) {
        if d.log.grants() != grants {
            return Some(format!("{} holds grants {:?}, expected {grants:?}", d.log.me(), d.log.grants()));
        }
        let got: BTreeMap<JobRef, JobState> = d.log.jobs().into_iter().map(|(j, info)| (j, info.state)).collect();
        if got != expected {
            let wrong = expected.iter().find(|(j, s)| got.get(j) != Some(s));
            return Some(format!(
                "{} sees {} jobs, expected {}; first difference {wrong:?} vs {:?}",
                d.log.me(),
                got.len(),
                expected.len(),
                wrong.and_then(|(j, _)| got.get(j))
            ));
        }
    }
    None
}
