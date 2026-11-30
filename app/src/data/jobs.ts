// Jobs (Compute, F8) for the page: jobs asked for here or running here, the
// job types this device offers, and "always allow" permissions. Inside the
// desktop app this is the daemon (live.ts routes job events here); in a plain
// browser it is a stand-in with sample jobs, so the pages can be designed
// without the app.

import { create } from "zustand";
import { daemon, errorText, inDesktopApp, type GrantView, type JobChoice, type JobPhase, type JobStatusView, type JobView, type TasksView } from "./daemon";
import * as mock from "./mock";

export type { GrantView, JobChoice, JobPhase, JobView, TasksView };
export type Answer = "once" | "always" | "deny";

/** Everything the pages ask of whoever runs jobs. */
export interface JobsBackend {
  live: boolean;
  list(): Promise<JobView[]>;
  choices(item: string, preset: string): Promise<JobChoice[]>;
  submit(item: string, preset: string, worker: string | null): Promise<string>;
  cancel(id: string): Promise<void>;
  answer(id: string, answer: Answer): Promise<void>;
  tasks(): Promise<TasksView>;
  offer(task: string, offered: boolean): Promise<TasksView>;
  grants(): Promise<GrantView[]>;
  grantSet(to: string, task: string, allowed: boolean): Promise<void>;
  /** Turn on a tool the daemon finds by itself. */
  toolFind(tool: string): Promise<TasksView>;
  /** Choose a tool in the native dialog; null if cancelled. */
  toolPick(tool: string): Promise<TasksView | null>;
}

/** The job types, as the pages offer them, and the tools each needs on the device that runs it. */
export const TASKS: { task: string; label: string; verb: string; tools: string[] }[] = [
  { task: "archive", label: "Archive", verb: "Archive", tools: [] },
  { task: "images", label: "Images", verb: "Images", tools: [] },
  { task: "video", label: "Video", verb: "Video", tools: ["ffmpeg"] },
  { task: "transcribe", label: "Transcription", verb: "Transcribe", tools: ["ffmpeg", "whisper"] },
];

export function taskLabel(task: string): string {
  return TASKS.find((t) => t.task === task)?.label ?? task;
}

/** The tools a job type needs that are not turned on here. */
export function missingTools(task: string, tools: { tool: string }[]): string[] {
  const have = new Set(tools.map((t) => t.tool));
  return (TASKS.find((t) => t.task === task)?.tools ?? []).filter((t) => !have.has(t));
}

/** A preset's name in words: "ZIP", "JPEG, long edge 1920", "MP4, 1080p". */
export function presetLabel(preset: string): string {
  const named: Record<string, string> = {
    zip: "ZIP",
    "tar.zst": "tar.zst",
    jpeg: "JPEG",
    png: "PNG",
    webp: "WebP",
    "mp4:1080p": "MP4, 1080p",
    "mp4:720p": "MP4, 720p",
    h265: "H.265",
    m4a: "audio only (M4A)",
    text: "text",
    srt: "subtitles (SRT)",
    vtt: "subtitles (WebVTT)",
  };
  if (named[preset]) return named[preset];
  const [format, edge] = preset.split(":");
  const base = named[format] ?? preset;
  return edge ? `${base}, long edge ${edge}` : base;
}

/** The image preset's name, as the daemon spells it. */
export function imagePreset(format: "jpeg" | "png" | "webp", edge: "1920" | "3840" | "0"): string {
  return edge === "0" ? format : `${format}:${edge}`;
}

/** "about 40 s", "about 3 min", "about 2 h". */
export function estimate(ms: number): string {
  const s = Math.max(1, Math.round(ms / 1000));
  if (s < 90) return `about ${s} s`;
  if (s < 5400) return `about ${Math.round(s / 60)} min`;
  return `about ${Math.round(s / 3600)} h`;
}

/** A job is still going (not ended or lost). */
export function isOpen(j: JobView): boolean {
  return j.state === "open" || j.state === "cancelling";
}

export function phaseLabel(phase: JobPhase | null): string {
  switch (phase) {
    case "queued":
      return "Waiting its turn";
    case "asking":
      return "Waiting for its owner to allow it";
    case "fetching":
      return "Getting the input";
    case "running":
      return "Running";
    case "finishing":
      return "Putting the result on the shelf";
    default:
      return "Asked";
  }
}

interface JobsState {
  backend: JobsBackend;
  jobs: JobView[];
  tasks: TasksView;
  grants: GrantView[];
  loaded: boolean;
  error: string | null;
  /** The latest progress from events, by job id (between list refreshes). */
  progress: Record<string, JobStatusView>;
  refresh: () => Promise<void>;
  /** Something changed: fetch again soon (once for a burst). */
  changed: () => void;
  onProgress: (worker: string, jobs: JobStatusView[]) => void;
}

// --- The daemon ---

const liveJobs: JobsBackend = {
  live: true,
  list: () => daemon.jobs(),
  choices: (item, preset) => daemon.jobChoices(item, preset),
  submit: (item, preset, worker) => daemon.jobSubmit(item, preset, worker),
  cancel: (id) => daemon.jobCancel(id),
  answer: (id, answer) => daemon.jobAnswer(id, answer),
  tasks: () => daemon.tasks(),
  offer: (task, offered) => daemon.taskOffer(task, offered),
  grants: () => daemon.grants(),
  grantSet: (to, task, allowed) => daemon.grantSet(to, task, allowed),
  toolFind: (tool) => daemon.toolFind(tool),
  toolPick: (tool) => daemon.toolPick(tool),
};

// --- The browser preview ---

const PEER = "d-mbp";
let previewJobs: JobView[] = [];
let previewTasks: TasksView = { supported: true, offered: ["archive"], tools: [] };
let previewGrants: GrantView[] = [{ on: PEER, to: mock.ME, task: "images" }];
let seq = 500;

function sampleJob(extra: Partial<JobView>): JobView {
  return {
    id: `${mock.ME}:${seq++}`,
    requester: mock.ME,
    worker: PEER,
    preset: "zip",
    task: "archive",
    inputId: `${PEER}:4`,
    inputName: "design-assets",
    submittedMs: Date.now() - 60_000,
    state: "open",
    reason: null,
    outputId: null,
    phase: "running",
    permille: 350,
    askingHere: false,
    ...extra,
  };
}

function previewTick() {
  previewJobs = previewJobs.map((j) => {
    if (j.state !== "open" || j.worker === mock.ME || j.permille === null) return j;
    const permille = Math.min(1000, j.permille + 60);
    if (permille >= 1000) return { ...j, state: "done", phase: null, permille: null, outputId: `${PEER}:${seq++}` };
    return { ...j, permille };
  });
  useJobs.getState().changed();
}

const previewBackend: JobsBackend = {
  live: false,
  async list() {
    return previewJobs;
  },
  async choices() {
    return [
      { device: PEER, asks: false, own: false, estimateMs: 42_000, lowBattery: false },
      { device: mock.ME, asks: false, own: true, estimateMs: 95_000, lowBattery: false },
      { device: "d-nuc", asks: true, own: false, estimateMs: 60_000, lowBattery: true },
    ];
  },
  async submit(item, preset, worker) {
    const task = preset.startsWith("zip") || preset.startsWith("tar") ? "archive" : "images";
    const job = sampleJob({ inputId: item, inputName: "item from the shelf", preset, task, worker: worker ?? PEER, submittedMs: Date.now(), phase: "fetching", permille: 0 });
    previewJobs = [job, ...previewJobs];
    useJobs.getState().changed();
    return job.id;
  },
  async cancel(id) {
    previewJobs = previewJobs.map((j) => (j.id === id ? { ...j, state: "cancelled", phase: null, permille: null } : j));
    useJobs.getState().changed();
  },
  async answer(id, answer) {
    const asked = previewJobs.find((j) => j.id === id);
    previewJobs = previewJobs.map((j) =>
      j.id !== id ? j : answer === "deny" ? { ...j, askingHere: false, state: "refused", reason: "its user said no", phase: null } : { ...j, askingHere: false, phase: "running", permille: 0 },
    );
    if (asked && answer === "always") previewGrants = [...previewGrants, { on: mock.ME, to: asked.requester, task: asked.task }];
    useJobs.getState().changed();
  },
  async tasks() {
    return previewTasks;
  },
  async offer(task, offered) {
    const missing = missingTools(task, previewTasks.tools);
    if (offered && missing.length) throw new Error(`${task} jobs need ${missing[0]}: turn it on first`);
    previewTasks = { ...previewTasks, offered: offered ? [...new Set([...previewTasks.offered, task])] : previewTasks.offered.filter((t) => t !== task) };
    return previewTasks;
  },
  async grants() {
    return previewGrants;
  },
  async grantSet(to, task, allowed) {
    previewGrants = previewGrants.filter((g) => !(g.on === mock.ME && g.to === to && g.task === task));
    if (allowed) previewGrants = [...previewGrants, { on: mock.ME, to, task }];
    useJobs.getState().changed();
  },
  async toolFind(tool) {
    const version = tool === "ffmpeg" ? "ffmpeg version 9.1-full_build-www.gyan.dev" : "usage: whisper-cli [options] file0 file1 ...";
    previewTasks = { ...previewTasks, tools: [...previewTasks.tools.filter((t) => t.tool !== tool), { tool, version, bytes: tool === "ffmpeg" ? 231_078_000 : 172_000_000 }] };
    return previewTasks;
  },
  toolPick(tool) {
    return previewBackend.toolFind(tool);
  },
};

// --- The store ---

let refreshTimer: ReturnType<typeof setTimeout> | null = null;

export const useJobs = create<JobsState>((set, get) => ({
  backend: inDesktopApp ? liveJobs : previewBackend,
  jobs: [],
  tasks: { supported: false, offered: [], tools: [] },
  grants: [],
  loaded: false,
  error: null,
  progress: {},
  async refresh() {
    try {
      const b = get().backend;
      const [jobs, tasks, grants] = await Promise.all([b.list(), b.tasks(), b.grants()]);
      // Progress for jobs that have ended is dropped.
      const open = new Set(jobs.filter(isOpen).map((j) => j.id));
      const progress = Object.fromEntries(Object.entries(get().progress).filter(([id]) => open.has(id)));
      set({ jobs, tasks, grants, loaded: true, error: null, progress });
    } catch (e) {
      set({ loaded: true, error: errorText(e) });
    }
  },
  changed() {
    if (refreshTimer) return;
    refreshTimer = setTimeout(() => {
      refreshTimer = null;
      void get().refresh();
    }, 120);
  },
  onProgress(_worker, list) {
    const progress = { ...get().progress };
    for (const s of list) progress[s.id] = s;
    set({ progress });
    // A job this page has not seen yet: fetch the list.
    if (list.some((s) => !get().jobs.some((j) => j.id === s.id))) get().changed();
  },
}));

/** A job's latest phase and progress, from events if fresher than the list. */
export function statusOf(j: JobView, progress: Record<string, JobStatusView>): { phase: JobPhase | null; permille: number | null } {
  const p = progress[j.id];
  if (p && isOpen(j)) return { phase: p.phase, permille: p.permille };
  return { phase: j.phase, permille: j.permille };
}

let started = false;

/** Load the jobs, and keep the preview moving. Called once, at start. */
export async function startJobs() {
  if (started) return;
  started = true;
  if (!inDesktopApp) {
    previewJobs = [
      sampleJob({}),
      sampleJob({ preset: "jpeg:1920", task: "images", inputName: "Q4 roadmap.pdf", state: "done", phase: null, permille: null, outputId: `${PEER}:77`, submittedMs: Date.now() - 3_600_000 }),
    ];
    setInterval(previewTick, 900);
    // Another device asks to run a job here, so the prompt can be seen.
    setTimeout(() => {
      previewJobs = [sampleJob({ id: `${PEER}:${seq++}`, requester: PEER, worker: mock.ME, preset: "tar.zst", inputName: "screen-recording.mp4", phase: "asking", permille: 0, askingHere: true, submittedMs: Date.now() }), ...previewJobs];
      useJobs.getState().changed();
    }, 12_000);
  }
  await useJobs.getState().refresh();
}
