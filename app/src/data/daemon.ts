// The desktop app's bridge to tetherd. Each function is one Tauri command,
// granted to this window in src-tauri/capabilities/main.json; the Rust side
// checks every argument and forwards it over the local control channel.
// Shapes mirror src-tauri/src/view.rs.

import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type { HoldReason, LinkState, PairCode } from "./types";
import type { Delta } from "@/lib/notes/delta";
import type { EditRequest, EditResult, OpenedNote, Span } from "@/lib/notes/session";

/** True inside the Tauri window; false in the browser preview (`npm run dev`). */
export const inDesktopApp = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

export interface DaemonStatus {
  device: string;
  name: string;
  root: string;
  members: number;
  connected: number;
  revoked: boolean;
  port: number;
  pairingOpen: boolean;
  paused: boolean;
}

export type DeviceState = "thisDevice" | "connected" | "offline" | "revoked" | "nearby";

export interface DaemonDevice {
  id: string;
  /** Chosen by the device itself: display only. */
  name: string;
  state: DeviceState;
  rttMs: number | null;
  ops: number;
  /** Pulse: absent from older daemons and for devices never heard from. */
  pulse?: DaemonPulse | null;
}

export interface DaemonHealth {
  /** Percent of all cores. */
  cpu: number;
  memUsed: number;
  memTotal: number;
  diskFree: number;
  diskTotal: number;
  battery: { percent: number; charging: boolean } | null;
  uptimeS: number;
  os: string;
  version: string;
}

export interface DaemonPulse {
  health: DaemonHealth | null;
  heardMsAgo: number | null;
  liveness: "live" | "suspect" | "down" | null;
  wakeable: boolean;
  /** Compute: job types it offers, and jobs it reports running or waiting. Absent from older daemons. */
  offers?: string[];
  jobs?: number;
}

export interface Cursor {
  at: number;
  counter: number;
  device: string;
}

export interface DaemonClip {
  author: string;
  seq: number;
  at: number;
  counter: number;
  text: string;
  held: HoldReason | null;
  pinned: boolean;
}

export interface HistoryPage {
  items: DaemonClip[];
  next: Cursor | null;
}

export interface NoteSummary {
  /** "author:seq", or "scratchpad". */
  id: string;
  title: string;
  notebook: string;
  pinned: boolean;
  trashed: boolean;
  created: number;
  updated: number;
  updatedBy: string;
  preview: string;
  chars: number;
}

export interface Revision {
  author: string;
  first: number;
  at: number;
  counter: number;
  edits: number;
  inserted: number;
  deleted: number;
}

export interface NoteMetaChange {
  title?: string;
  notebook?: string;
  pinned?: boolean;
  trashed?: boolean;
}

/** An item on the shared shelf (Drop), as `shelf::ShelfItemView` sends it. */
export interface ShelfItem {
  /** "author:seq" */
  id: string;
  author: string;
  kind: "file" | "folder" | "text" | "link";
  name: string;
  size: number;
  /** Names the item's bytes; progress events refer to it. */
  root: string;
  preview: string | null;
  addedMs: number;
  pinned: boolean;
  expiresMs: number | null;
  /** Bytes of it on this device. */
  have: number;
  transfer: "fetching" | "waiting" | "failed" | null;
  reason: string | null;
  /** Saved by this window in this run: it can be shown in File Explorer. */
  saved: boolean;
}

/** A look at a shelf item before saving it (`shelf::PreviewView`). */
export type PreviewView =
  | { kind: "folder"; entries: [string, number][] }
  | { kind: "text"; text: string; size: number; truncated: boolean }
  | { kind: "image"; dataUrl: string; size: number }
  | { kind: "none"; size: number; reason: string };

/** A job (Compute), as `jobs::JobView` sends it. */
export interface JobView {
  /** "requester:seq" */
  id: string;
  requester: string;
  worker: string;
  /** "zip", "jpeg:1920" ... */
  preset: string;
  task: string;
  /** The input, a shelf item. */
  inputId: string;
  inputName: string | null;
  submittedMs: number;
  state: "open" | "cancelling" | "done" | "failed" | "refused" | "cancelled" | "lost";
  reason: string | null;
  /** The result, a shelf item, once done. */
  outputId: string | null;
  phase: JobPhase | null;
  permille: number | null;
  /** This device's user is being asked whether it may run here. */
  askingHere: boolean;
}

export type JobPhase = "queued" | "asking" | "fetching" | "running" | "finishing";

export interface JobStatusView {
  id: string;
  phase: JobPhase;
  permille: number;
}

/** A device that could run a job, best first (`jobs::ChoiceView`). */
export interface JobChoice {
  device: string;
  /** It would ask its user first. */
  asks: boolean;
  own: boolean;
  estimateMs: number;
  /** On a low battery and not charging: ranked last. */
  lowBattery: boolean;
}

export interface TasksView {
  /** This system has the job sandbox. */
  supported: boolean;
  offered: string[];
  /** External tools turned on here (video and transcription need them). */
  tools: ToolView[];
}

export interface ToolView {
  /** "ffmpeg" or "whisper". */
  tool: string;
  version: string;
  bytes: number;
}

/** "always allow": `to` may run `task` on `on` without asking. */
export interface GrantView {
  on: string;
  to: string;
  task: string;
}

/** A port this device shares (`ports::MyPortView`). */
export interface MyPortView {
  port: number;
  label: string | null;
  /** The devices that may reach it. */
  to: string[];
  /** The program it is bound to (file name), and its full path. */
  program: string | null;
  programPath: string | null;
  /** Another program took the port: "Share again" lets it through. */
  paused: boolean;
  open: number;
  /** What the port usually is, when it gives control of the machine. */
  control: string | null;
}

/** A port another device shares with this one (`ports::TheirPortView`). */
export interface TheirPortView {
  on: string;
  port: number;
  label: string | null;
  /** This device listens for it (the switch on its card). */
  enabled: boolean;
  /** The number it listens on here, while it does. */
  localPort: number | null;
  open: number;
  note: string | null;
}

export interface PortsView {
  /** Why the bridge cannot run on this computer, if it cannot. */
  unavailable: string | null;
  mine: MyPortView[];
  theirs: TheirPortView[];
}

export interface PortCheck {
  shareable: boolean;
  control: string | null;
}

/** Files dropped on the window or picked: what became of each, by name. */
export type DropView =
  | { state: "over" }
  | { state: "leave" }
  | { state: "adding"; name: string }
  | { state: "added"; name: string; id: string }
  | { state: "failed"; name: string; reason: string };

export type DaemonEvent =
  | { type: "clipboard"; item: DaemonClip }
  | { type: "historyChanged" }
  | { type: "keptLocal"; kind: string }
  | { type: "devicesChanged" }
  | { type: "paused"; paused: boolean }
  | { type: "itemChanged"; author: string; seq: number; pinned: boolean; deleted: boolean }
  | { type: "received"; from: string; author: string; seq: number; held: boolean }
  | { type: "notesChanged" }
  | { type: "lowStorage"; device: string; free: number; total: number }
  | { type: "notePatch"; note: string; from: number; to: number; delta: Delta; authors: Span[]; editor: string | null; n: number }
  | { type: "noteNoop"; note: string; editor: string; n: number }
  | { type: "shelfChanged" }
  | { type: "shelfProgress"; root: string; have: number; total: number; state: "fetching" | "waiting" | "failed" | null; reason: string | null }
  | { type: "jobsChanged" }
  | { type: "jobProgress"; worker: string; jobs: JobStatusView[] }
  | { type: "portsChanged" }
  | { type: "lagged" };

export const daemon = {
  status: () => invoke<DaemonStatus>("status"),
  devices: () => invoke<DaemonDevice[]>("devices"),
  history: (before: Cursor | null, limit: number) => invoke<HistoryPage>("history", { before, limit }),
  pair: () => invoke<PairCode>("pair"),
  join: (code: string, addr: string | null) => invoke<string>("join", { code, addr }),
  revoke: (device: string) => invoke<void>("revoke", { device }),
  setPaused: (paused: boolean) => invoke<boolean>("set_paused", { paused }),
  setPinned: (author: string, seq: number, pinned: boolean) => invoke<void>("set_pinned", { author, seq, pinned }),
  deleteItem: (author: string, seq: number) => invoke<void>("delete_item", { author, seq }),
  renameDevice: (device: string, name: string) => invoke<void>("rename_device", { device, name }),
  sendItem: (author: string, seq: number, to: string) => invoke<void>("send_item", { author, seq, to }),
  copyHere: (author: string, seq: number) => invoke<void>("copy_here", { author, seq }),
  paletteShortcut: () => invoke<string | null>("palette_shortcut"),
  onPaletteOpen: (f: () => void): Promise<UnlistenFn> => listen("palette://open", () => f()),
  openLink: (url: string) => invoke<void>("open_link", { url }),
  notes: () => invoke<NoteSummary[]>("notes"),
  noteCreate: (title: string, notebook: string) => invoke<string>("note_create", { title, notebook }),
  noteOpen: (note: string, editor: string) => invoke<OpenedNote>("note_open", { note, editor }),
  noteEdit: (note: string, edit: EditRequest) => invoke<EditResult>("note_edit", { note, edit }),
  noteMeta: (note: string, change: NoteMetaChange) => invoke<void>("note_meta", { note, ...change }),
  noteHistory: (note: string) => invoke<Revision[]>("note_history", { note }),
  noteAt: (note: string, r: Revision) => invoke<OpenedNote>("note_at", { note, at: r.at, counter: r.counter, author: r.author }),
  noteRestore: (note: string, r: Revision) => invoke<void>("note_restore", { note, at: r.at, counter: r.counter, author: r.author }),
  scratchOpen: (editor: string) => invoke<OpenedNote>("scratch_open", { editor }),
  scratchEdit: (edit: EditRequest) => invoke<EditResult>("scratch_edit", { edit }),
  scratchpadShortcut: () => invoke<string | null>("scratchpad_shortcut"),
  showScratchpad: () => invoke<void>("show_scratchpad"),
  watchDevices: () => invoke<void>("watch_devices"),
  wakeDevice: (device: string) => invoke<number>("wake_device", { device }),
  onScratchpadOpen: (f: () => void): Promise<UnlistenFn> => listen("scratchpad://open", () => f()),
  autostart: () => invoke<boolean>("autostart"),
  setAutostart: (enabled: boolean) => invoke<boolean>("set_autostart", { enabled }),
  notifications: () => invoke<boolean>("notifications"),
  setNotifications: (enabled: boolean) => invoke<boolean>("set_notifications", { enabled }),
  shelf: () => invoke<ShelfItem[]>("shelf"),
  shelfAddText: (text: string) => invoke<string>("shelf_add_text", { text }),
  shelfRemove: (id: string) => invoke<void>("shelf_remove", { id }),
  shelfPin: (id: string, pinned: boolean) => invoke<void>("shelf_pin", { id, pinned }),
  shelfFetch: (id: string) => invoke<void>("shelf_fetch", { id }),
  shelfCopy: (id: string) => invoke<void>("shelf_copy", { id }),
  shelfSave: (id: string) => invoke<string>("shelf_save", { id }),
  shelfShow: (id: string) => invoke<void>("shelf_show", { id }),
  shelfPick: (folder: boolean) => invoke<void>("shelf_pick", { folder }),
  shelfPreview: (id: string, file: string | null) => invoke<PreviewView>("shelf_preview", { id, file }),
  shelfShortcut: () => invoke<string | null>("shelf_shortcut"),
  showShelf: () => invoke<void>("show_shelf"),
  onShelfOpen: (f: () => void): Promise<UnlistenFn> => listen("shelf://open", () => f()),
  shelfDrag: (id: string) => invoke<void>("shelf_drag", { id }),
  shelfDragPrepare: (id: string) => invoke<void>("shelf_drag_prepare", { id }),
  onDrop: (f: (d: DropView) => void): Promise<UnlistenFn> => listen<DropView>("tether://drop", (e) => f(e.payload)),
  jobs: () => invoke<JobView[]>("jobs"),
  jobChoices: (item: string, preset: string) => invoke<JobChoice[]>("job_choices", { item, preset }),
  jobSubmit: (item: string, preset: string, worker: string | null) => invoke<string>("job_submit", { item, preset, worker }),
  jobCancel: (job: string) => invoke<void>("job_cancel", { job }),
  jobAnswer: (job: string, answer: "once" | "always" | "deny") => invoke<void>("job_answer", { job, answer }),
  tasks: () => invoke<TasksView>("tasks"),
  taskOffer: (task: string, offered: boolean) => invoke<TasksView>("task_offer", { task, offered }),
  grants: () => invoke<GrantView[]>("grants"),
  grantSet: (to: string, task: string, allowed: boolean) => invoke<void>("grant_set", { to, task, allowed }),
  toolFind: (tool: string) => invoke<TasksView>("tool_find", { tool }),
  /** Opens the native file dialog (in Rust); null if cancelled. */
  toolPick: (tool: string) => invoke<TasksView | null>("tool_pick", { tool }),
  ports: () => invoke<PortsView>("ports"),
  portCheck: (port: number) => invoke<PortCheck>("port_check", { port }),
  portShare: (port: number, label: string | null, to: string[], confirm: boolean) => invoke<PortsView>("port_share", { port, label, to, confirm }),
  portStop: (port: number) => invoke<PortsView>("port_stop", { port }),
  portListen: (on: string, port: number, enabled: boolean) => invoke<PortsView>("port_listen", { on, port, enabled }),
  portReshare: (port: number) => invoke<PortsView>("port_reshare", { port }),
  /** Opens http://localhost:<the local port>/, built in Rust from the share. */
  portOpen: (on: string, port: number) => invoke<void>("port_open", { on, port }),
  onEvent: (f: (e: DaemonEvent) => void): Promise<UnlistenFn> => listen<DaemonEvent>("tether://event", (e) => f(e.payload)),
  onLink: (f: (s: LinkState) => void): Promise<UnlistenFn> => listen<LinkState>("tether://link", (e) => f(e.payload)),
};

/** Tauri rejects with the command's error string; anything else, with an Error. */
export function errorText(e: unknown): string {
  if (typeof e === "string") return e;
  if (e instanceof Error) return e.message;
  return "Something went wrong";
}
