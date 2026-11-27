// The shared shelf (Drop) for the page: its items, transfers to this device,
// and files dropped on the window. Inside the desktop app this is the daemon
// (live.ts routes shelf events here, and Rust reports drops); in a plain
// browser it is a stand-in with sample items, so the page can be designed
// without the app.

import { create } from "zustand";
import { daemon, errorText, inDesktopApp, type DropView, type ShelfItem } from "./daemon";
import * as mock from "./mock";

export type { ShelfItem };

/** Everything the Files page asks of whoever holds the shelf. */
export interface ShelfBackend {
  live: boolean;
  list(): Promise<ShelfItem[]>;
  addText(text: string): Promise<string>;
  remove(id: string): Promise<void>;
  pin(id: string, pinned: boolean): Promise<void>;
  fetch(id: string): Promise<void>;
  /** Text and links go to this device's clipboard. */
  copy(id: string): Promise<void>;
  /** Save to Downloads\Tether; resolves to the name it was saved under. */
  save(id: string): Promise<string>;
  /** Show a saved item in File Explorer. */
  show(id: string): Promise<void>;
  /** Choose files (or a folder) in the native dialog. */
  pick(folder: boolean): Promise<void>;
  /** Files dropped in the browser preview (the app takes drops in Rust). */
  dropPreview?(files: { name: string; size: number }[]): void;
}

/** A transfer's latest progress, from events (between list refreshes). */
export interface Progress {
  have: number;
  total: number;
  state: ShelfItem["transfer"];
  reason: string | null;
  /** Bytes per second, smoothed. */
  speed: number;
  at: number;
}

/** A file being put on the shelf, by name (the page never sees paths). */
export interface Adding {
  name: string;
  state: "adding" | "failed";
  reason?: string;
}

interface ShelfState {
  backend: ShelfBackend;
  items: ShelfItem[];
  loaded: boolean;
  error: string | null;
  /** Files are being dragged over the window. */
  dragging: boolean;
  adding: Adding[];
  progress: Record<string, Progress>;
  refresh: () => Promise<void>;
  /** Something changed: fetch the shelf again soon (once for a burst). */
  changed: () => void;
  onProgress: (root: string, have: number, total: number, state: ShelfItem["transfer"], reason: string | null) => void;
  onDrop: (d: DropView) => void;
  dismiss: (name: string) => void;
}

// --- The daemon ---

const liveShelf: ShelfBackend = {
  live: true,
  list: () => daemon.shelf(),
  addText: (text) => daemon.shelfAddText(text),
  remove: (id) => daemon.shelfRemove(id),
  pin: (id, pinned) => daemon.shelfPin(id, pinned),
  fetch: (id) => daemon.shelfFetch(id),
  copy: (id) => daemon.shelfCopy(id),
  save: (id) => daemon.shelfSave(id),
  show: (id) => daemon.shelfShow(id),
  pick: (folder) => daemon.shelfPick(folder),
};

// --- The browser preview ---

const DAY = 86_400_000;
const PEER = "d-mbp";
const ME = mock.ME;

function sample(): ShelfItem[] {
  const now = Date.now();
  const item = (n: number, kind: ShelfItem["kind"], name: string, size: number, ago: number, extra: Partial<ShelfItem> = {}): ShelfItem => ({
    id: `${n % 2 ? PEER : ME}:${n}`,
    author: n % 2 ? PEER : ME,
    kind,
    name,
    size,
    root: `root${n}`,
    preview: null,
    addedMs: now - ago,
    pinned: false,
    expiresMs: now - ago + 7 * DAY,
    have: size,
    transfer: null,
    reason: null,
    saved: false,
    ...extra,
  });
  return [
    item(1, "file", "Q4 roadmap.pdf", 2_412_000, 4 * 60_000),
    item(2, "link", "https___github.com_tether_pull_42", 33, 25 * 60_000, { preview: "https://github.com/tether/pull/42" }),
    item(3, "file", "screen-recording.mp4", 812_000_000, 50 * 60_000, { have: 301_000_000, transfer: "fetching" }),
    item(4, "folder", "design-assets", 48_300_000, 3 * 3_600_000, { pinned: true, expiresMs: null }),
    item(5, "text", "Wi-Fi for guests", 31, 26 * 3_600_000, { preview: "Wi-Fi for guests: Lighthouse-5G" }),
    item(7, "file", "backup-2026-11.zip", 4_100_000_000, 2 * DAY, { have: 0 }),
  ];
}

let previewItems: ShelfItem[] = [];
let nextSeq = 100;

function previewTick() {
  // The "fetching" sample moves on, so progress can be seen without the app.
  previewItems = previewItems.map((i) => {
    if (i.transfer !== "fetching") return i;
    const have = Math.min(i.size, i.have + 18_000_000);
    useShelf.getState().onProgress(i.root, have, i.size, have >= i.size ? null : "fetching", null);
    return { ...i, have, transfer: have >= i.size ? null : "fetching" };
  });
}

const previewShelf: ShelfBackend = {
  live: false,
  async list() {
    return previewItems;
  },
  async addText(text) {
    const link = /^https?:\/\/\S+$/.test(text.trim());
    const id = `${ME}:${nextSeq++}`;
    const first = text.trim().split("\n")[0].slice(0, 60);
    previewItems = [
      { id, author: ME, kind: link ? "link" : "text", name: first, size: text.length, root: id, preview: text.slice(0, 280), addedMs: Date.now(), pinned: false, expiresMs: Date.now() + 7 * DAY, have: text.length, transfer: null, reason: null, saved: false },
      ...previewItems,
    ];
    useShelf.getState().changed();
    return id;
  },
  async remove(id) {
    previewItems = previewItems.filter((i) => i.id !== id);
    useShelf.getState().changed();
  },
  async pin(id, pinned) {
    previewItems = previewItems.map((i) => (i.id === id ? { ...i, pinned, expiresMs: pinned ? null : i.addedMs + 7 * DAY } : i));
    useShelf.getState().changed();
  },
  async fetch(id) {
    previewItems = previewItems.map((i) => (i.id === id && i.have < i.size ? { ...i, transfer: "fetching" } : i));
    useShelf.getState().changed();
  },
  async copy() {},
  async save(id) {
    previewItems = previewItems.map((i) => (i.id === id ? { ...i, saved: true } : i));
    useShelf.getState().changed();
    return previewItems.find((i) => i.id === id)?.name ?? "item";
  },
  async show() {},
  async pick() {
    previewShelf.dropPreview?.([{ name: "picked-file.txt", size: 12_000 }]);
  },
  dropPreview(files) {
    for (const f of files) {
      const id = `${ME}:${nextSeq++}`;
      previewItems = [
        { id, author: ME, kind: "file", name: f.name, size: f.size, root: id, preview: null, addedMs: Date.now(), pinned: false, expiresMs: Date.now() + 7 * DAY, have: f.size, transfer: null, reason: null, saved: false },
        ...previewItems,
      ];
      useShelf.getState().onDrop({ state: "added", name: f.name, id });
    }
    useShelf.getState().changed();
  },
};

// --- The store ---

let refreshTimer: ReturnType<typeof setTimeout> | null = null;

export const useShelf = create<ShelfState>((set, get) => ({
  backend: inDesktopApp ? liveShelf : previewShelf,
  items: [],
  loaded: false,
  error: null,
  dragging: false,
  adding: [],
  progress: {},
  async refresh() {
    try {
      const items = await get().backend.list();
      // Progress the list now reflects is dropped; newer events stay.
      const progress = { ...get().progress };
      for (const i of items) {
        const p = progress[i.root];
        if (p && i.have >= p.have) delete progress[i.root];
      }
      set({ items, loaded: true, error: null, progress });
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
  onProgress(root, have, total, state, reason) {
    const now = Date.now();
    const old = get().progress[root] ?? get().items.find((i) => i.root === root);
    const before = old && "at" in old ? old : null;
    const instant = before && now > before.at ? ((have - before.have) * 1000) / (now - before.at) : 0;
    const speed = before ? before.speed * 0.6 + Math.max(0, instant) * 0.4 : 0;
    set({ progress: { ...get().progress, [root]: { have, total, state, reason, speed, at: now } } });
    // The end of a transfer, or a stop: the list itself changed.
    if (state !== "fetching") get().changed();
  },
  onDrop(d) {
    switch (d.state) {
      case "over":
        if (!get().dragging) {
          set({ dragging: true });
          // Files dragged over the window land on the shelf wherever they
          // are dropped: show the page where they will appear.
          void import("./store").then((m) => m.useTether.getState().setActiveModule("files"));
        }
        break;
      case "leave":
        set({ dragging: false });
        break;
      case "adding":
        set({ adding: [...get().adding.filter((a) => a.name !== d.name), { name: d.name, state: "adding" }] });
        break;
      case "added":
        set({ adding: get().adding.filter((a) => a.name !== d.name) });
        get().changed();
        break;
      case "failed":
        set({ adding: [...get().adding.filter((a) => a.name !== d.name), { name: d.name, state: "failed", reason: d.reason }] });
        break;
    }
  },
  dismiss(name) {
    set({ adding: get().adding.filter((a) => a.name !== name) });
  },
}));

/** Start following drops and keep the preview moving. Called once, at start. */
export async function startShelf() {
  if (inDesktopApp) {
    await daemon.onDrop((d) => useShelf.getState().onDrop(d));
  } else {
    previewItems = sample();
    setInterval(previewTick, 700);
  }
  await useShelf.getState().refresh();
}

/** How much of an item is here, using the freshest of the list and events. */
export function haveOf(item: ShelfItem, progress: Record<string, Progress>): { have: number; state: ShelfItem["transfer"]; reason: string | null; speed: number } {
  const p = progress[item.root];
  if (p && p.have >= item.have) return { have: p.have, state: p.state, reason: p.reason, speed: p.speed };
  return { have: item.have, state: item.transfer, reason: item.reason, speed: 0 };
}

