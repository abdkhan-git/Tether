//! Compute (F8): run a predefined job on another of your devices. Design:
//! docs/compute-design.md.
//!
//! What every device must agree on lives here and in the log: the job types
//! and their presets (the only choices a requester has), capability grants,
//! a job's state as a function of the operations held
//! ([`crate::OpLog::jobs`]), and the check a worker makes before it starts a
//! job ([`crate::OpLog::job_check`]). The device picker ([`choose`]) is a pure
//! function of what Pulse reports. Nothing here runs anything: the daemon
//! does that, in a sandbox.
//!
//! # Grants
//!
//! A [`crate::OpKind::Grant`] is always about the device that signed it: it
//! has no field naming the device it applies to. So no device, compromised or
//! not, can give anyone permission on another device; it would have to forge
//! that device's signature.

use serde::{Deserialize, Serialize};

use crate::shelf::ShelfRef;
use crate::DeviceId;

/// Longest a request may wait to be started: 24 hours.
pub const MAX_JOB_TTL_MS: u64 = 24 * 3600 * 1000;
/// How long a request waits by default before the worker refuses it.
pub const DEFAULT_JOB_TTL_MS: u64 = MAX_JOB_TTL_MS;
/// How far in the future a request may claim to be. Generous, because a
/// request waits hours, not seconds: a worker whose clock is a minute behind
/// must still take it (found in the simulator, which skews clocks by up to a
/// minute each way). Bounded, so a timestamp far in the future cannot keep a
/// request alive past its time to live.
pub const JOB_FUTURE_MS: u64 = 5 * 60 * 1000;
/// A device whose battery is below this, and not charging, is not chosen.
pub const MIN_BATTERY_PERCENT: u8 = 50;
/// Free disk a job must leave on its worker (the same line as Drop's).
pub const MIN_FREE_BYTES: u64 = 2 << 30;

/// The kinds of job a device can offer. Each is off until the worker's user
/// turns it on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TaskKind {
    /// Pack a shelf folder or file into an archive (Tether's own code).
    Archive,
    /// Convert or resize images (Tether's own code).
    Images,
    /// Convert a video (ffmpeg).
    Video,
    /// Speech to text (whisper.cpp; ffmpeg prepares the audio).
    Transcribe,
}

impl TaskKind {
    pub const ALL: [TaskKind; 4] = [TaskKind::Archive, TaskKind::Images, TaskKind::Video, TaskKind::Transcribe];

    /// How the CLI and the app write it.
    pub fn name(self) -> &'static str {
        match self {
            TaskKind::Archive => "archive",
            TaskKind::Images => "images",
            TaskKind::Video => "video",
            TaskKind::Transcribe => "transcribe",
        }
    }

    pub fn from_name(name: &str) -> Option<TaskKind> {
        let name = name.trim().to_ascii_lowercase();
        TaskKind::ALL.into_iter().find(|t| t.name() == name)
    }

    /// Rough cost, in milliseconds of one core's work per MiB of input, used
    /// only to rank devices (never as a limit).
    fn ms_per_mib(self) -> u64 {
        match self {
            TaskKind::Archive => 8,
            TaskKind::Images => 40,
            TaskKind::Video => 2_000,
            TaskKind::Transcribe => 3_000,
        }
    }
}

/// An external program a job type needs, which the worker's user chooses.
/// Tether never bundles these.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Tool {
    Ffmpeg,
    /// whisper.cpp's `whisper-cli`, with a speech model.
    Whisper,
}

impl Tool {
    pub const ALL: [Tool; 2] = [Tool::Ffmpeg, Tool::Whisper];

    pub fn name(self) -> &'static str {
        match self {
            Tool::Ffmpeg => "ffmpeg",
            Tool::Whisper => "whisper",
        }
    }

    pub fn from_name(name: &str) -> Option<Tool> {
        let name = name.trim().to_ascii_lowercase();
        Tool::ALL.into_iter().find(|t| t.name() == name)
    }
}

impl TaskKind {
    /// The external programs this job type needs (none for Tether's own).
    pub fn tools(self) -> &'static [Tool] {
        match self {
            TaskKind::Archive | TaskKind::Images => &[],
            TaskKind::Video => &[Tool::Ffmpeg],
            TaskKind::Transcribe => &[Tool::Ffmpeg, Tool::Whisper],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ImageFormat {
    Jpeg,
    Png,
    WebP,
}

/// The longest edge an image is scaled down to (never up).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Edge {
    Px1920,
    Px3840,
    Unchanged,
}

/// Everything a requester may choose about a job. The worker builds the
/// command from this alone; nothing a peer types reaches a command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Preset {
    ArchiveZip,
    ArchiveTarZst,
    Image { format: ImageFormat, edge: Edge },
    VideoH264_1080p,
    VideoH264_720p,
    VideoH265,
    VideoAudioM4a,
    TranscribeText,
    TranscribeSrt,
    TranscribeVtt,
}

impl Preset {
    /// The job type a preset belongs to. A request names only a preset, so
    /// its type and preset can never disagree.
    pub fn task(self) -> TaskKind {
        match self {
            Preset::ArchiveZip | Preset::ArchiveTarZst => TaskKind::Archive,
            Preset::Image { .. } => TaskKind::Images,
            Preset::VideoH264_1080p | Preset::VideoH264_720p | Preset::VideoH265 | Preset::VideoAudioM4a => {
                TaskKind::Video
            }
            Preset::TranscribeText | Preset::TranscribeSrt | Preset::TranscribeVtt => TaskKind::Transcribe,
        }
    }
}

impl Preset {
    /// Every preset there is.
    pub fn all() -> Vec<Preset> {
        let mut all = vec![Preset::ArchiveZip, Preset::ArchiveTarZst];
        for format in [ImageFormat::Jpeg, ImageFormat::Png, ImageFormat::WebP] {
            for edge in [Edge::Px1920, Edge::Px3840, Edge::Unchanged] {
                all.push(Preset::Image { format, edge });
            }
        }
        all.extend([
            Preset::VideoH264_1080p,
            Preset::VideoH264_720p,
            Preset::VideoH265,
            Preset::VideoAudioM4a,
            Preset::TranscribeText,
            Preset::TranscribeSrt,
            Preset::TranscribeVtt,
        ]);
        all
    }

    /// The arguments Tether's own job program (`tether-job`) takes for this
    /// preset, or `None` for one an external tool runs. The daemon builds the
    /// command from this, and `tether-job` accepts only an argument list that
    /// is exactly one of these, so the two cannot drift apart.
    pub fn job_args(self) -> Option<Vec<&'static str>> {
        let edge = |e: Edge| match e {
            Edge::Px1920 => "1920",
            Edge::Px3840 => "3840",
            Edge::Unchanged => "0",
        };
        match self {
            Preset::ArchiveZip => Some(vec!["archive", "zip"]),
            Preset::ArchiveTarZst => Some(vec!["archive", "tar.zst"]),
            Preset::Image { format, edge: e } => {
                let f = match format {
                    ImageFormat::Jpeg => "jpeg",
                    ImageFormat::Png => "png",
                    ImageFormat::WebP => "webp",
                };
                Some(vec!["images", f, edge(e)])
            }
            _ => None,
        }
    }

    /// How the CLI and the app write the preset: `zip`, `tar.zst`, `jpeg`,
    /// `jpeg:1920`, `mp4:1080p`, `srt` ... One name per preset; Tether's own
    /// jobs' names come from their arguments, so the two cannot drift.
    pub fn name(self) -> String {
        match self.job_args().as_deref() {
            Some(["archive", kind]) => (*kind).to_string(),
            Some(["images", format, "0"]) => (*format).to_string(),
            Some(["images", format, edge]) => format!("{format}:{edge}"),
            _ => match self {
                Preset::VideoH264_1080p => "mp4:1080p",
                Preset::VideoH264_720p => "mp4:720p",
                Preset::VideoH265 => "h265",
                Preset::VideoAudioM4a => "m4a",
                Preset::TranscribeText => "text",
                Preset::TranscribeSrt => "srt",
                _ => "vtt",
            }
            .to_string(),
        }
    }

    /// The preset called `name` (any case), if there is one.
    pub fn from_name(name: &str) -> Option<Preset> {
        let name = name.trim().to_ascii_lowercase();
        Preset::all().into_iter().find(|p| p.name() == name)
    }

    /// The preset whose [`Preset::job_args`] are exactly `args`.
    pub fn from_job_args(args: &[&str]) -> Option<Preset> {
        Preset::all().into_iter().find(|p| p.job_args().as_deref() == Some(args))
    }
}

/// A power one device gives another over itself (SECURITY.md, "Capabilities").
/// `input.control` joins this with F2. New variants go at the end: the
/// encoding numbers them in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Capability {
    /// Run jobs of this type here without asking each time.
    TasksRun(TaskKind),
    /// Reach this TCP port on this device's loopback through the localhost
    /// bridge (F3, [`crate::bridge`]). Only ports from
    /// [`crate::bridge::MIN_PORT`] up; any other is out of limits.
    PortsConnect(u16),
    /// Read this device's shared folder with this id (F12 Drive,
    /// [`crate::drive`]): its tree, previous versions and bytes.
    FilesRead(crate::drive::ShareId),
    /// Use this device's keyboard and mouse (F2 Flow, [`crate::flow`]):
    /// the most powerful capability, given by "Always allow" on this device.
    InputControl,
}

impl Capability {
    /// Within limits: a port grant must name a shareable port.
    pub fn within_limits(self) -> bool {
        match self {
            Capability::TasksRun(_) | Capability::FilesRead(_) | Capability::InputControl => true,
            Capability::PortsConnect(port) => crate::bridge::shareable(port),
        }
    }
}

/// A job, named by the `(device, seq)` of the `JobSubmit` that asked for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct JobRef {
    pub device: DeviceId,
    pub seq: u64,
}

/// How a job ended, signed by its worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Outcome {
    /// The result is this shelf item, which the worker added.
    Done {
        output: ShelfRef,
    },
    Failed(FailCode),
    Refused(RefuseCode),
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FailCode {
    /// The worker stopped (crash, power loss) while the job ran. Worth a retry.
    Interrupted,
    /// The tool failed or refused the input. Not retried: it would fail again.
    ToolFailed,
    /// The input is not of a type this job accepts (judged by its first bytes).
    BadInput,
    TimeLimit,
    MemoryLimit,
    DiskLimit,
    /// The output was missing, too large or not of the expected type.
    BadOutput,
    /// The input could not be fetched.
    InputUnavailable,
}

impl FailCode {
    /// Would running the same request again, elsewhere, likely succeed?
    pub fn retryable(self) -> bool {
        matches!(self, FailCode::Interrupted | FailCode::InputUnavailable)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RefuseCode {
    /// The worker does not offer this job type.
    NotOffered,
    /// The worker's user said no.
    Denied,
    /// Nobody answered the worker's prompt in time.
    NoAnswer,
    /// The request waited longer than its time to live.
    Stale,
    /// The input is no longer on the shelf.
    InputGone,
    /// The input is over this job type's limit on the worker.
    TooLarge,
    /// The worker's queue is full.
    Busy,
    /// Not enough disk on the worker.
    NoRoom,
    /// The requester is not an active member.
    NotMember,
}

/// Why a worker may start a job without asking, or that it must ask.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Permission {
    /// The worker asked for it itself.
    Own,
    /// The worker has an "always allow" grant for this requester and job type.
    Granted,
    /// The worker's user must be asked (allow once, always allow, deny).
    Ask,
}

/// A job as every device holding the same operations sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JobInfo {
    pub job: JobRef,
    pub worker: DeviceId,
    pub preset: Preset,
    pub input: ShelfRef,
    /// When it was asked for (HLC), and how long it may wait to start.
    pub submitted: crate::Timestamp,
    pub ttl_ms: u64,
    pub state: JobState,
}

impl JobInfo {
    pub fn task(&self) -> TaskKind {
        self.preset.task()
    }

    /// May a worker still start it at local time `now_ms`? Too old, or
    /// claiming to be from too far in the future, means no.
    pub fn is_fresh(&self, now_ms: u64) -> bool {
        let at = self.submitted.wall_ms;
        at <= now_ms.saturating_add(JOB_FUTURE_MS) && now_ms.saturating_sub(at) < self.ttl_ms
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum JobState {
    /// Not ended yet. `cancel_requested` once its requester asked to cancel.
    Open { cancel_requested: bool },
    /// Its worker signed how it ended.
    Ended(Outcome),
    /// No outcome, and its worker has been revoked: it never will have one.
    Lost,
}

/// Most jobs one progress datagram describes.
pub const MAX_JOB_STATUSES: usize = 8;

/// Where a job stands on its worker, as the worker reports it (a datagram,
/// never in the log): display only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobStatus {
    pub job: JobRef,
    pub phase: Phase,
    /// Of the current phase, in tenths of a percent.
    pub permille: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Phase {
    /// Waiting its turn.
    Queued,
    /// Waiting for the worker's user to allow it.
    Asking,
    /// Fetching its input.
    Fetching,
    Running,
    /// Putting its result on the shelf.
    Finishing,
}

/// One device the picker may send a job to, as Pulse and the log describe it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate {
    pub device: DeviceId,
    /// Pulse's failure detector says Live (this device always is).
    pub live: bool,
    /// It offers this job type.
    pub offers: bool,
    /// Whether it would run the job without asking.
    pub permission: Permission,
    pub cpus: u16,
    /// CPU in use, in tenths of a percent (Pulse's `cpu_permille`).
    pub cpu_permille: u16,
    /// Battery percent and whether it is charging; `None` without a battery.
    pub battery: Option<(u8, bool)>,
    pub disk_free: u64,
    /// Input bytes it does not hold yet and would have to fetch.
    pub lacks_bytes: u64,
    /// Jobs already running or waiting there.
    pub queue: u32,
}

/// What the picker knows about the job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Need {
    pub task: TaskKind,
    pub input_bytes: u64,
    /// A generous guess at the output's size.
    pub output_bytes: u64,
}

/// A device the job could go to, with its estimated time to finish.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Choice {
    pub device: DeviceId,
    pub permission: Permission,
    pub estimate_ms: u64,
    /// On battery below [`MIN_BATTERY_PERCENT`] and not charging: ranked last, and the
    /// app says so. Not left out: the user may still want it there.
    pub low_battery: bool,
}

/// LAN throughput assumed when estimating how long fetching the input takes.
const LAN_BYTES_PER_S: u64 = 50 << 20;

/// Rank the devices that could run a job, best first. A device is left out
/// if it is not live, does not offer the job type, or would be left with less
/// than [`MIN_FREE_BYTES`] free. Devices that would run it without asking come
/// before those that would ask; a device on a low battery that is not
/// charging comes after the rest (it was left out at first, and then a laptop
/// at 48 % was never offered at all); then the earliest estimated finish; ties go to the lowest device id, so
/// every device makes the same choice from the same data.
pub fn choose(need: &Need, candidates: &[Candidate]) -> Vec<Choice> {
    let mut out: Vec<Choice> = candidates
        .iter()
        .filter(|c| c.live && c.offers && c.cpus > 0)
        .filter(|c| {
            let needs = c.lacks_bytes.saturating_add(need.output_bytes).saturating_add(MIN_FREE_BYTES);
            c.disk_free >= needs
        })
        .map(|c| Choice {
            device: c.device,
            permission: c.permission,
            estimate_ms: estimate_ms(need, c),
            low_battery: c.battery.is_some_and(|(percent, charging)| !charging && percent < MIN_BATTERY_PERCENT),
        })
        .collect();
    out.sort_by_key(|c| (c.permission == Permission::Ask, c.low_battery, c.estimate_ms, c.device));
    out
}

/// Fetch time, plus the work spread over the idle share of the device's
/// cores, plus as many more of the same for each job queued ahead.
fn estimate_ms(need: &Need, c: &Candidate) -> u64 {
    let fetch = u128::from(c.lacks_bytes) * 1000 / u128::from(LAN_BYTES_PER_S);
    let work = u128::from(need.input_bytes >> 20).max(1) * u128::from(need.task.ms_per_mib());
    // Idle capacity in thousandths of a core, never below a tenth of one.
    let idle = (u128::from(c.cpus) * u128::from(1000 - c.cpu_permille.min(1000))).max(100);
    let compute = work * 1000 / idle;
    let total = fetch + compute * (1 + u128::from(c.queue));
    u64::try_from(total).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DeviceKey;

    fn device(n: u64) -> DeviceId {
        DeviceKey::for_test(n).id()
    }

    fn candidate(n: u64) -> Candidate {
        Candidate {
            device: device(n),
            live: true,
            offers: true,
            permission: Permission::Granted,
            cpus: 8,
            cpu_permille: 100,
            battery: None,
            disk_free: 100 << 30,
            lacks_bytes: 0,
            queue: 0,
        }
    }

    const VIDEO: Need = Need { task: TaskKind::Video, input_bytes: 1 << 30, output_bytes: 1 << 30 };

    #[test]
    fn every_preset_belongs_to_one_job_type() {
        let presets = [
            Preset::ArchiveZip,
            Preset::ArchiveTarZst,
            Preset::Image { format: ImageFormat::WebP, edge: Edge::Px1920 },
            Preset::VideoH264_1080p,
            Preset::VideoH264_720p,
            Preset::VideoH265,
            Preset::VideoAudioM4a,
            Preset::TranscribeText,
            Preset::TranscribeSrt,
            Preset::TranscribeVtt,
        ];
        for task in TaskKind::ALL {
            assert!(presets.iter().any(|p| p.task() == task), "{task:?} has no preset");
        }
        assert!(presets.iter().all(|p| Preset::all().contains(p)));
    }

    #[test]
    fn tethers_own_jobs_have_arguments_that_name_exactly_one_preset() {
        let mut seen = std::collections::BTreeSet::new();
        for preset in Preset::all() {
            let own = matches!(preset.task(), TaskKind::Archive | TaskKind::Images);
            assert_eq!(preset.job_args().is_some(), own, "{preset:?}");
            if let Some(args) = preset.job_args() {
                assert!(seen.insert(args.clone()), "two presets share {args:?}");
                assert_eq!(Preset::from_job_args(&args), Some(preset));
            }
        }
        // Every preset and job type has one name, which reads back as itself.
        let mut names = std::collections::BTreeSet::new();
        for preset in Preset::all() {
            assert!(names.insert(preset.name()), "two presets are called {}", preset.name());
            assert_eq!(Preset::from_name(&preset.name()), Some(preset));
        }
        assert_eq!(Preset::from_name(" ZIP "), Some(Preset::ArchiveZip));
        assert_eq!(Preset::from_name("rm -rf"), None);
        for task in TaskKind::ALL {
            assert_eq!(TaskKind::from_name(task.name()), Some(task));
        }
        assert_eq!(TaskKind::from_name("shell"), None);
        assert_eq!(Preset::from_job_args(&["archive", "zip", "extra"]), None);
        assert_eq!(Preset::from_job_args(&["archive", "../zip"]), None);
        assert_eq!(Preset::from_job_args(&[]), None);
    }

    #[test]
    fn a_device_that_cannot_run_the_job_is_never_chosen_and_a_low_battery_comes_last() {
        let ok = Candidate { cpus: 1, ..candidate(1) }; // slower than the low-battery one
        let down = Candidate { live: false, ..candidate(2) };
        let not_offered = Candidate { offers: false, ..candidate(3) };
        let low_battery = Candidate { battery: Some((30, false)), ..candidate(4) };
        let full = Candidate { disk_free: (2 << 30) + (1 << 30) - 1, ..candidate(5) };
        let chosen = choose(&VIDEO, &[down, not_offered, low_battery, full, ok]);
        assert_eq!(chosen.iter().map(|c| c.device).collect::<Vec<_>>(), vec![ok.device, low_battery.device]);
        assert_eq!(chosen.iter().map(|c| c.low_battery).collect::<Vec<_>>(), vec![false, true]);

        // A low battery that is charging, or a full one, is not low.
        let charging = Candidate { battery: Some((30, true)), ..candidate(4) };
        let full_battery = Candidate { battery: Some((90, false)), ..candidate(6) };
        assert!(choose(&VIDEO, &[charging, full_battery]).iter().all(|c| !c.low_battery));
    }

    #[test]
    fn the_idle_device_with_more_cores_and_the_input_wins() {
        let laptop = Candidate { cpus: 4, cpu_permille: 400, ..candidate(1) };
        let desktop = Candidate { cpus: 16, cpu_permille: 50, lacks_bytes: 1 << 30, ..candidate(2) };
        let chosen = choose(&VIDEO, &[laptop, desktop]);
        assert_eq!(chosen[0].device, desktop.device, "{chosen:?}");

        // A queue ahead of it counts.
        let busy_desktop = Candidate { queue: 8, ..desktop };
        assert_eq!(choose(&VIDEO, &[laptop, busy_desktop])[0].device, laptop.device);

        // For a cheap job, fetching a big input outweighs the faster CPU.
        let archive = Need { task: TaskKind::Archive, input_bytes: 20 << 30, output_bytes: 20 << 30 };
        let desktop_far = Candidate { lacks_bytes: 20 << 30, disk_free: 1 << 40, ..desktop };
        let laptop_big = Candidate { disk_free: 1 << 40, ..laptop };
        assert_eq!(choose(&archive, &[laptop_big, desktop_far])[0].device, laptop.device);
    }

    #[test]
    fn devices_that_would_ask_come_after_those_that_would_not() {
        let fast_but_asks = Candidate { cpus: 64, permission: Permission::Ask, ..candidate(1) };
        let slow_granted = Candidate { cpus: 2, ..candidate(2) };
        let chosen = choose(&VIDEO, &[fast_but_asks, slow_granted]);
        assert_eq!(chosen[0].device, slow_granted.device);
        assert_eq!(chosen[1].permission, Permission::Ask);
    }

    #[test]
    fn the_choice_does_not_depend_on_the_order_devices_are_listed_in() {
        let all: Vec<Candidate> = (1..=6).map(candidate).collect(); // identical but for the id
        let mut reversed = all.clone();
        reversed.reverse();
        assert_eq!(choose(&VIDEO, &all), choose(&VIDEO, &reversed));
        let lowest = all.iter().map(|c| c.device).min().unwrap();
        assert_eq!(choose(&VIDEO, &all)[0].device, lowest);
    }

    #[test]
    fn extreme_numbers_do_not_overflow() {
        let huge = Candidate {
            cpus: u16::MAX,
            cpu_permille: u16::MAX,
            lacks_bytes: u64::MAX,
            disk_free: u64::MAX,
            queue: u32::MAX,
            ..candidate(1)
        };
        let need = Need { task: TaskKind::Transcribe, input_bytes: u64::MAX, output_bytes: 0 };
        assert_eq!(choose(&need, &[huge]).len(), 1);
        let none = Candidate { cpus: 0, ..candidate(2) };
        assert!(choose(&need, &[none]).is_empty());
    }

    #[test]
    fn freshness_bounds_both_ways() {
        let info = JobInfo {
            job: JobRef { device: device(1), seq: 1 },
            worker: device(2),
            preset: Preset::ArchiveZip,
            input: ShelfRef { device: device(1), seq: 1, root: [0; 32] },
            submitted: crate::Timestamp { wall_ms: 1_000_000, counter: 0 },
            ttl_ms: 10_000,
            state: JobState::Open { cancel_requested: false },
        };
        assert!(info.is_fresh(1_000_000));
        assert!(info.is_fresh(1_009_999));
        assert!(!info.is_fresh(1_010_000));
        assert!(info.is_fresh(1_000_000 - JOB_FUTURE_MS));
        assert!(!info.is_fresh(1_000_000 - JOB_FUTURE_MS - 1));
    }
}
