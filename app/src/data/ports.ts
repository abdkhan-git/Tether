// The localhost bridge (F3) for the page: ports this device shares and ports
// other devices share with it. Inside the desktop app this is the daemon
// (live.ts routes `portsChanged` here); in a plain browser it is a stand-in
// with sample shares, so the Devices cards can be designed without the app.
// Design and threat model: docs/bridge-design.md.

import { create } from "zustand";
import { daemon, errorText, inDesktopApp, type MyPortView, type PortCheck, type PortsView, type TheirPortView } from "./daemon";

export type { MyPortView, PortCheck, PortsView, TheirPortView };

/** Ports below this cannot be shared (the same rule as the core's). */
export const MIN_PORT = 1024;
/** Longest name for a shared port, in bytes. */
export const MAX_LABEL_BYTES = 64;

/** Everything the page asks of whoever runs the bridge. */
export interface PortsBackend {
  live: boolean;
  list(): Promise<PortsView>;
  check(port: number): Promise<PortCheck>;
  share(port: number, label: string | null, to: string[], confirm: boolean): Promise<PortsView>;
  stop(port: number): Promise<PortsView>;
  listen(on: string, port: number, enabled: boolean): Promise<PortsView>;
  reshare(port: number): Promise<PortsView>;
  /** Open the shared port in the browser (the address is built in Rust). */
  open(on: string, port: number): Promise<void>;
}

/** A port number as typed: whole, from 1024 to 65535. */
export function parsePort(text: string): { port: number } | { error: string } {
  const t = text.trim();
  if (!t) return { error: "Type the port your program listens on, for example 3000." };
  if (!/^\d{1,5}$/.test(t)) return { error: "A port is a whole number." };
  const port = Number(t);
  if (port > 65_535) return { error: "Ports go up to 65535." };
  if (port < MIN_PORT) return { error: `Ports below ${MIN_PORT} belong to the system and cannot be shared.` };
  return { port };
}

/**
 * Ports that give control of the machine. The app asks the daemon's own list
 * (`port_check`); this mirror is for the browser preview, and a test keeps
 * the two in step with the core's `control_port`.
 */
export function controlPort(port: number): string | null {
  if (port === 3389) return "Remote Desktop";
  if (port >= 5900 && port <= 5903) return "VNC remote control";
  if (port === 5985 || port === 5986) return "Windows Remote Management";
  if (port === 2375 || port === 2376) return "the Docker engine";
  if (port === 9222) return "a browser's debugger";
  if (port === 9229) return "Node's debugger";
  if (port === 5037) return "Android Debug Bridge";
  return null;
}

/** "localhost:52114", where a shared port opens here, once it listens. */
export function localAddress(t: TheirPortView): string | null {
  return t.localPort === null ? null : `localhost:${t.localPort}`;
}

/** A label cut to its byte limit (the daemon cleans it again). */
export function trimLabel(text: string): string {
  let out = "";
  for (const ch of text.trim()) {
    if (new TextEncoder().encode(out + ch).length > MAX_LABEL_BYTES) break;
    out += ch;
  }
  return out;
}

// --- The daemon ---

const livePorts: PortsBackend = {
  live: true,
  list: () => daemon.ports(),
  check: (port) => daemon.portCheck(port),
  share: (port, label, to, confirm) => daemon.portShare(port, label, to, confirm),
  stop: (port) => daemon.portStop(port),
  listen: (on, port, enabled) => daemon.portListen(on, port, enabled),
  reshare: (port) => daemon.portReshare(port),
  open: (on, port) => daemon.portOpen(on, port),
};

// --- The browser preview ---

const PEER = "d-mbp";
let preview: PortsView = { unavailable: null, mine: [], theirs: [] };

function previewView(): PortsView {
  return { ...preview, mine: [...preview.mine], theirs: [...preview.theirs] };
}

const previewBackend: PortsBackend = {
  live: false,
  async list() {
    return previewView();
  },
  async check(port) {
    return { shareable: port >= MIN_PORT && port <= 65_535, control: controlPort(port) };
  },
  async share(port, label, to, confirm) {
    if (port < MIN_PORT) throw new Error(`ports below ${MIN_PORT} cannot be shared`);
    const control = controlPort(port);
    if (control && !confirm) throw new Error(`port ${port} is usually ${control}: confirm to share it anyway`);
    const others = preview.mine.filter((m) => m.port !== port);
    const before = preview.mine.find((m) => m.port === port);
    preview = {
      ...preview,
      mine: to.length
        ? [...others, { port, label: label ?? before?.label ?? null, to, program: before?.program ?? null, programPath: before?.programPath ?? null, paused: false, open: before?.open ?? 0, control }].sort((a, b) => a.port - b.port)
        : others,
    };
    return previewView();
  },
  async stop(port) {
    preview = { ...preview, mine: preview.mine.filter((m) => m.port !== port) };
    return previewView();
  },
  async listen(on, port, enabled) {
    preview = { ...preview, theirs: preview.theirs.map((t) => (t.on === on && t.port === port ? { ...t, enabled, localPort: enabled ? (t.localPort ?? 5174) : null, open: enabled ? t.open : 0 } : t)) };
    return previewView();
  },
  async reshare(port) {
    preview = { ...preview, mine: preview.mine.map((m) => (m.port === port ? { ...m, paused: false, program: null, programPath: null } : m)) };
    return previewView();
  },
  async open() {
    // The preview has nothing listening: say so instead of opening a tab.
    throw new Error("In the app this opens the shared port in your browser.");
  },
};

// --- The store ---

interface PortsState {
  backend: PortsBackend;
  view: PortsView;
  loaded: boolean;
  error: string | null;
  refresh: () => Promise<void>;
  /** Something changed: fetch again soon (once for a burst). */
  changed: () => void;
  /** Take a view an action returned. */
  take: (view: PortsView) => void;
}

let refreshTimer: ReturnType<typeof setTimeout> | null = null;

export const usePorts = create<PortsState>((set, get) => ({
  backend: inDesktopApp ? livePorts : previewBackend,
  view: { unavailable: null, mine: [], theirs: [] },
  loaded: false,
  error: null,
  async refresh() {
    try {
      set({ view: await get().backend.list(), loaded: true, error: null });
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
  take(view) {
    set({ view, error: null });
  },
}));

let started = false;

/** Load the shares, with samples in the preview. Called once, at start. */
export async function startPorts() {
  if (started) return;
  started = true;
  if (!inDesktopApp) {
    preview = {
      unavailable: null,
      mine: [
        { port: 3000, label: "Next.js", to: [PEER], program: "node.exe", programPath: "C:\\Program Files\\nodejs\\node.exe", paused: false, open: 3, control: null },
        { port: 8000, label: "API", to: [PEER], program: "python.exe", programPath: "C:\\Python313\\python.exe", paused: true, open: 0, control: null },
      ],
      theirs: [
        { on: PEER, port: 5173, label: "Vite", enabled: true, localPort: 5173, open: 1, note: null },
        { on: PEER, port: 8080, label: null, enabled: true, localPort: 52114, open: 0, note: "port 8080 is in use on this computer; using 52114 instead" },
      ],
    };
  }
  await usePorts.getState().refresh();
}
