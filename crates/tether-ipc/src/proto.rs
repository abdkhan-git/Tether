//! Requests, replies and events on the control channel.
//!
//! One connection carries either requests (each answered in order) or, after
//! `Subscribe`, a stream of events. A client wanting both opens two.

use std::net::SocketAddr;

use serde::{Deserialize, Serialize};
use tether_core::compute::{Choice, JobRef, JobState, JobStatus, Outcome, Preset, TaskKind, Tool};
use tether_core::content::HoldReason;
use tether_core::notes::{Span, TextChange};
use tether_core::pulse::{Health, Liveness};
use tether_core::shelf::ShelfKind;
use tether_core::{Delta, DeviceId, NoteRef, NoteRevision, Timestamp};

/// Bumped on any change to the messages below; both ends must match.
pub const PROTOCOL_VERSION: u16 = 14;
/// Largest request a client may send (a paste that fills a note: 256 KiB of text).
pub const MAX_REQUEST_BYTES: usize = 320 << 10;
/// Largest reply or event the daemon sends (one clipboard item can be 1 MiB).
pub const MAX_REPLY_BYTES: usize = 4 << 20;
/// Most items in one history page.
pub const MAX_HISTORY_PAGE: u16 = 100;
/// Byte budget of one history page; a page always holds at least one item.
pub const HISTORY_PAGE_BYTES: usize = 2 << 20;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Request {
    Status,
    Devices,
    /// Clipboard history, newest first, starting after `before`.
    History {
        before: Option<Cursor>,
        limit: u16,
    },
    /// Open a pairing window and return its code.
    Pair,
    /// Join the device showing `code`, found nearby or at `addr`.
    Join {
        code: String,
        addr: Option<SocketAddr>,
    },
    Revoke {
        device: DeviceId,
    },
    /// Pause or resume sync on this device. While paused, nothing copied here
    /// is recorded or sent, and nothing from other devices is written to the
    /// system clipboard (it still arrives in history). Kept across restarts.
    SetPaused {
        paused: bool,
    },
    /// Pin or unpin a history item on every device. The latest pin wins.
    SetPinned {
        author: DeviceId,
        seq: u64,
        pinned: bool,
    },
    /// Remove a history item on every device. Final: nothing brings it back.
    Delete {
        author: DeviceId,
        seq: u64,
    },
    /// Put a history item on this device's clipboard (without recording it
    /// again as a new copy).
    CopyHere {
        author: DeviceId,
        seq: u64,
    },
    /// Put a history item on one other device's clipboard (if it arrives
    /// within two minutes; held items stay held there).
    Send {
        author: DeviceId,
        seq: u64,
        to: DeviceId,
    },
    /// Give a member a display name on every device. The latest rename wins.
    Rename {
        device: DeviceId,
        name: String,
    },
    /// Every note, newest change first, with a preview of each.
    Notes,
    NoteCreate {
        title: String,
        notebook: String,
    },
    /// A note's text, its version, and who wrote what. The note stays open in
    /// the daemon: changes follow as [`Event::NotePatch`].
    /// `editor`, if given, learns which of its edits the text includes.
    NoteOpen {
        note: NoteRef,
        editor: Option<EditorId>,
    },
    NoteEdit(NoteEdit),
    /// Change a note's title or notebook, pin or trash it, on every device.
    /// The latest change to each wins.
    NoteMeta {
        note: NoteRef,
        title: Option<String>,
        notebook: Option<String>,
        pinned: Option<bool>,
        trashed: Option<bool>,
    },
    /// The note's revisions, newest first.
    NoteHistory {
        note: NoteRef,
    },
    /// The note as it was at a revision (named by its `at` and author).
    NoteAt {
        note: NoteRef,
        at: Timestamp,
        author: DeviceId,
    },
    /// Make the note's text what it was at a revision, as a new edit.
    NoteRestore {
        note: NoteRef,
        at: Timestamp,
        author: DeviceId,
    },
    /// Someone is looking at this device's devices: for the next few seconds,
    /// every device samples its health often. Repeat while still looking.
    Watch,
    /// Send a Wake-on-LAN packet to a device that is asleep or switched off.
    Wake {
        device: DeviceId,
    },
    /// The shared shelf, newest first (at most [`MAX_SHELF_ITEMS`]).
    Shelf,
    /// Put a file or folder on the shelf. `path` is on this computer; the
    /// daemon reads it as this user and keeps a sealed copy.
    ShelfAddPath {
        path: String,
    },
    /// Put text or a link on the shelf (a link if it is one http(s) URL).
    /// Refused if it looks like a secret.
    ShelfAddText {
        text: String,
    },
    /// Take an item off the shelf on every device. Final.
    ShelfRemove {
        item: ShelfId,
    },
    /// Pin or unpin an item on every device: a pinned item does not expire.
    ShelfPin {
        item: ShelfId,
        pinned: bool,
    },
    /// Fetch an item's bytes to this device now (small items come by
    /// themselves). Progress follows as [`Event::ShelfProgress`].
    ShelfFetch {
        item: ShelfId,
    },
    /// Write a fetched file or folder out, under `to` (an existing folder) or
    /// by default in Downloads\Tether. Never overwrites: a name in use gets a
    /// number. On Windows the files are marked as downloaded.
    ShelfSave {
        item: ShelfId,
        to: Option<String>,
    },
    /// Put a text or link item on this device's clipboard.
    ShelfCopy {
        item: ShelfId,
    },
    /// The files of a file or folder item (a single file is one entry with an
    /// empty path), for a preview. Needs only the item's manifest.
    ShelfEntries {
        item: ShelfId,
    },
    /// Bytes of one file of an item, for a preview: at most
    /// [`MAX_SHELF_READ`] from `offset`. Only the chunks covering the range
    /// are fetched, nothing is written outside the shelf store.
    ShelfRead {
        item: ShelfId,
        file: String,
        offset: u64,
        len: u32,
    },
    /// Jobs (Compute) this device asked for or works on, newest first.
    Jobs,
    /// The devices that could run `preset` on `item`, best first.
    JobChoices {
        item: ShelfId,
        preset: Preset,
    },
    /// Ask a device to run a job on a shelf item; without `worker`, the best
    /// device is chosen. The worker may ask its user first.
    JobSubmit {
        item: ShelfId,
        preset: Preset,
        worker: Option<DeviceId>,
    },
    /// Stop a job: one this device asked for (every device learns of it), or
    /// one running here (this device's own say).
    JobCancel {
        job: JobRef,
    },
    /// This device's user answers a job's request to run here.
    JobAnswer {
        job: JobRef,
        answer: JobAnswer,
    },
    /// The job types this device offers, and whether it can offer any.
    Tasks,
    /// Offer a job type to this device's devices, or stop offering it.
    TaskOffer {
        task: TaskKind,
        offered: bool,
    },
    /// Turn on an external tool: copy the program at `path` (or, without one,
    /// the one found on this computer) and, for whisper, the `model` file into
    /// Tether's tools folder, and check it runs in the job sandbox. Paths are
    /// on this computer; only this device's user sends this.
    ToolSet {
        tool: Tool,
        path: Option<String>,
        model: Option<String>,
    },
    /// Every "always allow" in force: (device it is over, device given it, job type).
    Grants,
    /// Let `to` run `task` here without asking, or take that back.
    GrantSet {
        to: DeviceId,
        task: TaskKind,
        allowed: bool,
    },
    /// The localhost bridge (F3): ports this device shares, and ports others
    /// share with it.
    Ports,
    /// Share this device's TCP `port` with exactly the devices in `to` (others
    /// that had it lose it), with an optional label. A port that gives control
    /// of the machine needs `confirm` (the second "Yes, share it").
    PortShare {
        port: u16,
        label: Option<String>,
        to: Vec<DeviceId>,
        confirm: bool,
    },
    /// Stop sharing `port` with every device.
    PortStop {
        port: u16,
    },
    /// Listen here for the port `on` shares with this device, or stop.
    PortListen {
        on: DeviceId,
        port: u16,
        enabled: bool,
    },
    /// "Share again": a share paused because another program took the port
    /// takes whichever program listens there next.
    PortReshare {
        port: u16,
    },
    /// Turn this connection into a stream of [`Event`]s.
    Subscribe,
}

/// A port this device shares (see [`Request::PortShare`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MyPort {
    pub port: u16,
    pub label: Option<String>,
    /// The devices that may reach it.
    pub to: Vec<DeviceId>,
    /// The program it is bound to (its full path), once one has been seen.
    pub program: Option<String>,
    /// Paused: another program took the port; "Share again" to allow it.
    pub paused: bool,
    /// Bridged connections open to it now.
    pub open: u32,
}

/// A port another device shares with this one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TheirPort {
    pub on: DeviceId,
    pub port: u16,
    pub label: Option<String>,
    /// The switch on this device (on unless this device's user turned it off).
    pub enabled: bool,
    /// The local port it listens on here, while it does.
    pub local_port: Option<u16>,
    /// Bridged connections open through it now.
    pub open: u32,
    /// Why it is not listening, or why on another number, for the card.
    pub note: Option<String>,
}

/// The bridge, as the Devices page shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ports {
    /// The bridge works on this system (its self-test passed); otherwise why not.
    pub unavailable: Option<String>,
    pub mine: Vec<MyPort>,
    pub theirs: Vec<TheirPort>,
}

/// How this device's user answered a job's request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum JobAnswer {
    /// Run this one job.
    Once,
    /// Run it, and let that device run this job type here without asking.
    Always,
    Deny,
}

/// Most jobs in one [`Reply::Jobs`].
pub const MAX_JOBS: usize = 200;

/// A job, as the app shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobEntry {
    pub job: JobRef,
    pub worker: DeviceId,
    pub preset: Preset,
    pub input: ShelfId,
    /// The input's name, if it is still on the shelf.
    pub input_name: Option<String>,
    pub submitted: Timestamp,
    pub state: JobState,
    /// The worker's latest report, while it is running or waiting there.
    pub status: Option<JobStatus>,
    /// This device's user is being asked whether it may run here.
    pub asking_here: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tasks {
    /// This system has the job sandbox; without it, nothing can be offered.
    pub supported: bool,
    pub offered: Vec<TaskKind>,
    /// External tools turned on here (video and transcription need them).
    pub tools: Vec<ToolEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolEntry {
    pub tool: Tool,
    /// What it says it is (its first line of output), shown to the user.
    pub version: String,
    /// Its copy, libraries and model included.
    pub bytes: u64,
}

/// An editor window, for as long as it has a note open: random, so that the
/// daemon can tell its edits from another window's, and a repeat of one it
/// has already made (the reply was lost) from a new one.
pub type EditorId = [u8; 16];

/// Typing in a note, made against the version of its text the editor has seen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteEdit {
    pub note: NoteRef,
    pub base: u64,
    pub delta: Delta,
    pub editor: EditorId,
    /// Counts this editor's edits, from 1. Repeating the last one is harmless.
    pub n: u64,
    /// The user was told the text looks like a secret, and wants it in the note.
    pub allow_secret: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteSummary {
    pub note: NoteRef,
    pub title: String,
    pub notebook: String,
    pub pinned: bool,
    pub trashed: bool,
    pub created: Timestamp,
    pub updated: Timestamp,
    pub updated_by: DeviceId,
    /// The start of the text.
    pub preview: String,
    /// Size of the text.
    pub chars: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteText {
    pub version: u64,
    pub text: String,
    /// Who wrote it, in order.
    pub authors: Vec<Span>,
    /// The last of the asking editor's edits that the daemon has made (0 if it
    /// remembers none).
    pub answered: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Response {
    Ok(Reply),
    Err(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reply {
    Status(Status),
    Devices(Vec<Device>),
    History(HistoryPage),
    PairCode(PairCode),
    Joined {
        device: DeviceId,
    },
    Revoked,
    Paused(bool),
    /// A pin or delete was recorded (and sent to the other devices).
    Marked,
    Renamed,
    Sent,
    Copied,
    Watching,
    /// Wake packets went to this many adapter addresses.
    Woken {
        adapters: u32,
    },
    Notes(Vec<NoteSummary>),
    NoteCreated {
        note: NoteRef,
    },
    NoteText(NoteText),
    /// The edit was recorded. The patch it became arrives as an event.
    NoteEdited,
    /// The edit's base is not a version the daemon remembers: open the note
    /// again and carry the edit over.
    NoteStale,
    /// Nothing was recorded: the text looks like this kind of secret. Ask the
    /// user, and send it again with `allow_secret` if they want it.
    NoteSecret {
        kind: String,
    },
    /// Nothing was recorded, and sending it again would not help (the note is
    /// full, or gone).
    NoteRefused {
        reason: String,
    },
    NoteHistory(Vec<NoteRevision>),
    NoteChanged,
    Shelf(Vec<ShelfEntry>),
    ShelfAdded {
        item: ShelfId,
    },
    /// The transfer started (or was already running, or is complete).
    Fetching,
    /// Where the item was written.
    Saved {
        path: String,
    },
    /// An item's files: relative path (empty for a single file) and size.
    ShelfEntries(Vec<(String, u64)>),
    ShelfBytes(Vec<u8>),
    Jobs(Vec<JobEntry>),
    JobChoices(Vec<Choice>),
    JobSubmitted {
        job: JobRef,
        worker: DeviceId,
    },
    JobCancelled,
    Answered,
    Tasks(Tasks),
    Grants(Vec<(DeviceId, DeviceId, TaskKind)>),
    Granted,
    Ports(Ports),
    Subscribed,
}

/// Most shelf items in one reply.
pub const MAX_SHELF_ITEMS: usize = 500;
/// Longest preview of a text item in a [`ShelfEntry`].
pub const SHELF_PREVIEW_CHARS: usize = 280;
/// Largest `ShelfRead`.
pub const MAX_SHELF_READ: u32 = 1 << 20;
/// Most entries a `ShelfEntries` reply lists.
pub const MAX_SHELF_ENTRIES: usize = 2000;

/// A shelf item: the device that added it and that operation's sequence number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ShelfId {
    pub author: DeviceId,
    pub seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShelfEntry {
    pub id: ShelfId,
    pub kind: ShelfKind,
    /// Safe as a file name on every OS (checked when it arrived).
    pub name: String,
    pub size: u64,
    /// Names the item's bytes; transfers report progress by it.
    pub root: [u8; 32],
    /// The start of a text or link item.
    pub preview: Option<String>,
    pub added: Timestamp,
    pub pinned: bool,
    /// When it leaves the shelf (wall-clock ms), unless pinned first.
    pub expires_ms: Option<u64>,
    /// Bytes of it on this device (`size` when it is all here).
    pub have: u64,
    /// A transfer to this device, if one is running or stopped.
    pub transfer: Option<TransferState>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferState {
    Fetching,
    /// No connected device has what is missing; it resumes when one does.
    Waiting,
    /// Stopped, and it will not resume by itself (the shelf store is full).
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub device: DeviceId,
    pub name: String,
    pub root: DeviceId,
    pub members: u32,
    pub connected: u32,
    /// This device was removed from its group and does not sync.
    pub revoked: bool,
    /// UDP port the daemon listens on for other devices.
    pub port: u16,
    pub pairing_open: bool,
    /// Sync is paused on this device (see [`Request::SetPaused`]).
    pub paused: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    pub id: DeviceId,
    /// Display only: chosen by the device itself, never trusted.
    pub name: String,
    pub state: DeviceState,
    /// Smoothed QUIC round-trip time in microseconds, while connected.
    pub rtt_us: Option<u32>,
    /// Operations this device holds from it (its entry in the version vector).
    pub ops: u64,
    /// How it is doing (Pulse), if it has said.
    pub pulse: Option<DevicePulse>,
}

/// A device's health, and what the failure detector makes of its silence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevicePulse {
    /// The latest it reported (this device: the latest sample). `None` for a
    /// device not heard from since this daemon started.
    pub health: Option<Health>,
    /// Milliseconds since it was last heard from; `None` if never.
    pub heard_ms_ago: Option<u64>,
    /// For a connected device, what its beats say; `None` for this device or
    /// one not connected.
    pub liveness: Option<Liveness>,
    /// A wake packet can be sent: it has reported an adapter address.
    pub wakeable: bool,
    /// Compute: the job types it offers, and the jobs it reports running or
    /// waiting there (display only).
    pub offers: Vec<TaskKind>,
    pub jobs: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceState {
    ThisDevice,
    Connected,
    Offline,
    Revoked,
    /// Seen on the network, not paired.
    Nearby,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairCode {
    pub code: String,
    pub valid_secs: u32,
    pub attempts: u32,
}

/// A position in history: items strictly older than this come next.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cursor {
    pub at: Timestamp,
    pub device: DeviceId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryItem {
    pub author: DeviceId,
    pub seq: u64,
    pub at: Timestamp,
    pub text: String,
    /// Set when the item came from another device and was kept out of the
    /// system clipboard (it looks like a command or hides characters).
    pub held: Option<HoldReason>,
    pub pinned: bool,
}

impl HistoryItem {
    pub fn cursor(&self) -> Cursor {
        Cursor { at: self.at, device: self.author }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryPage {
    pub items: Vec<HistoryItem>,
    /// Pass as `before` for the next page; `None` at the end.
    pub next: Option<Cursor>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Event {
    /// A new history item, copied here or received. Usually the newest, but
    /// one that arrives late belongs further down: place it by its cursor.
    Clipboard(HistoryItem),
    /// Many items arrived at once (catching up); fetch history again.
    HistoryChanged,
    /// Something copied here looked like a secret; it stays on this device.
    KeptLocal { kind: String },
    /// Membership, connections, nearby devices or the pairing window changed.
    DevicesChanged,
    /// Sync was paused (`true`) or resumed on this device.
    Paused(bool),
    /// Another device sent this device an item: it was put on the clipboard,
    /// or held in history if it looks like a command.
    Received { from: DeviceId, author: DeviceId, seq: u64, held: bool },
    /// An item was pinned, unpinned or deleted, here or on another device.
    /// A deleted item is gone from history: drop it.
    ItemChanged { author: DeviceId, seq: u64, pinned: bool, deleted: bool },
    /// A note was created, or its details changed, or the text of one nobody
    /// has open here changed: fetch the list again.
    NotesChanged,
    /// The text of an open note changed. Patches to one note arrive in order,
    /// each starting at the version the one before ended at.
    NotePatch {
        note: NoteRef,
        from: u64,
        to: u64,
        change: TextChange,
        /// The editor edit that made it, if one on this device did: its answer.
        by: Option<(EditorId, u64)>,
    },
    /// An editor's edit was recorded but changed nothing (another device had
    /// already deleted what it deletes).
    NoteNoop { note: NoteRef, by: (EditorId, u64) },
    /// A device is running out of disk space (told at most once a day per device).
    LowStorage { device: DeviceId, free: u64, total: u64 },
    /// Items were added to or left the shelf, or were pinned: fetch it again.
    ShelfChanged,
    /// A transfer to this device moved on (at most a few times a second per
    /// item), stopped, or finished (`state` is `None` once all of it is here).
    ShelfProgress { root: [u8; 32], have: u64, total: u64, state: Option<TransferState> },
    /// A job was asked for, answered, ended, or its permission changed: fetch
    /// the jobs again.
    JobsChanged,
    /// How the jobs on `worker` are going (a few times a second at most).
    JobProgress { worker: DeviceId, jobs: Vec<JobStatus> },
    /// A device asks to run a job here: ask this device's user.
    JobAsk { job: JobRef, from: DeviceId, preset: Preset, input_name: String, size: u64 },
    /// A job this device asked for has ended (its result, if any, is on the
    /// shelf and on its way here).
    JobEnded { job: JobRef, worker: DeviceId, outcome: Outcome },
    /// Something about shared ports changed (a share, a listener, a pause, the
    /// number of open connections): fetch `Ports` again.
    PortsChanged,
    /// This subscriber fell behind and missed events; refresh everything.
    Lagged { missed: u64 },
}
