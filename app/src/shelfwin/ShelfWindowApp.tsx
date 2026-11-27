// The floating shelf: a small window over any app (Alt+Shift+D) to drop
// things on and take them out without opening Tether. It runs in its own
// window with its own capability (src-tauri/capabilities/shelf.json): list,
// look, fetch, save, copy, add; removing and pinning stay in the main window.
// Files dropped on it go to Rust, never to the page. In a plain browser
// (`?shelf`) it uses the sample shelf.
import { StrictMode, useEffect, useMemo, useState, type FormEvent } from "react";
import { createRoot } from "react-dom/client";
import { AnimatePresence, motion } from "motion/react";
import { daemon, inDesktopApp } from "@/data/daemon";
import { dragOut, followShelfEvents, haveOf, prepareDrag, startShelf, useShelf, type ShelfItem } from "@/data/shelf";
import type { Device } from "@/data/types";
import * as mock from "@/data/mock";
import { bytes, timeAgo } from "@/lib/format";
import { cn } from "@/lib/cn";
import { fileManager, os } from "@/lib/platform";
import { Icon, icons } from "@/components/Icon";
import { kindIcon, PreviewPane } from "@/modules/files";

async function hide() {
  if (!inDesktopApp) return;
  const { getCurrentWindow } = await import("@tauri-apps/api/window");
  await getCurrentWindow().hide();
}

function errorText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

/** Device names for "from", as the main window shows them. */
function useDevices(): Map<string, Device> {
  const [list, setList] = useState<Device[]>(inDesktopApp ? [] : mock.devices);
  useEffect(() => {
    if (!inDesktopApp) return;
    const load = () =>
      daemon.devices().then(
        (ds) => setList(ds.map((d) => ({ id: d.id, name: d.name, isMe: d.state === "thisDevice" }) as Device)),
        () => {},
      );
    void load();
    const off = daemon.onEvent((e) => e.type === "devicesChanged" && void load());
    return () => void off.then((f) => f());
  }, []);
  return useMemo(() => new Map(list.map((d) => [d.id, d])), [list]);
}

function Row({ item, devices, onOpen, say }: { item: ShelfItem; devices: Map<string, Device>; onOpen: () => void; say: (s: string) => void }) {
  const { backend, progress } = useShelf();
  const [busy, setBusy] = useState(false);
  const { have, state, reason } = haveOf(item, progress);
  const inline = item.kind === "text" || item.kind === "link";
  const here = have >= item.size;
  const author = devices.get(item.author);
  const from = author?.isMe ? "This device" : (author?.name ?? "Another device");
  const pct = item.size ? Math.min(100, Math.round((have / item.size) * 100)) : 100;

  const run = async (f: () => Promise<unknown>, done?: string) => {
    setBusy(true);
    try {
      const r = await f();
      if (done) say(typeof r === "string" ? `${done} ${r}` : done);
    } catch (e) {
      say(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  let action: { label: string; run: () => void } | null = null;
  if (inline) action = { label: "Copy", run: () => run(() => backend.copy(item.id), "Copied.") };
  else if (here && item.saved) action = { label: "Show", run: () => run(() => backend.show(item.id)) };
  else if (here) action = { label: "Save", run: () => run(() => backend.save(item.id), "Saved to Downloads\\Tether as") };
  else if (state !== "fetching") action = { label: state === "failed" || state === "waiting" ? "Retry" : "Get", run: () => run(() => backend.fetch(item.id)) };

  return (
    <motion.li layout="position" initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0 }} className="flex items-center gap-3 rounded-2xl px-2.5 py-2 hover:bg-muted/60">
      <button disabled={inline} onClick={onOpen} draggable={!inline && here} onPointerDown={() => !inline && here && prepareDrag(item)} onDragStart={(e) => dragOut(e, item, say)} className="flex min-w-0 flex-1 items-center gap-3 text-left disabled:cursor-default" title={inline ? undefined : here ? "Preview without saving, or drag it out" : "Preview without saving"}>
        <span className="flex size-8 shrink-0 items-center justify-center rounded-xl bg-muted text-muted-foreground">
          <Icon icon={kindIcon[item.kind]} size={16} />
        </span>
        <span className="min-w-0 flex-1">
          <span className="block truncate text-[13px] font-medium">{inline ? (item.preview ?? item.name) : item.name}</span>
          <span className="block truncate text-[11.5px] text-muted-foreground">
            {state === "fetching" ? `${pct}% of ${bytes(item.size)}` : state === "failed" ? `Stopped: ${reason}` : state === "waiting" ? "Waiting for a device" : `${from} · ${timeAgo(item.addedMs)}${inline ? "" : ` · ${bytes(item.size)}`}`}
          </span>
          {state === "fetching" && (
            <span className="mt-1 block h-1 overflow-hidden rounded-full bg-muted">
              <span className="block h-full rounded-full bg-foreground/70 transition-[width] duration-500" style={{ width: `${pct}%` }} />
            </span>
          )}
        </span>
      </button>
      {action && (
        <button disabled={busy} onClick={action.run} className="shrink-0 rounded-full border border-border px-3 py-1 text-[12px] font-medium hover:bg-muted disabled:opacity-40">
          {action.label}
        </button>
      )}
    </motion.li>
  );
}

function ShelfWindow() {
  const { items, dragging, adding, backend, dismiss } = useShelf();
  const devices = useDevices();
  const [open, setOpen] = useState<string | null>(null);
  const [text, setText] = useState("");
  const [notice, setNotice] = useState<string | null>(null);
  const opened = items.find((i) => i.id === open && i.kind !== "text" && i.kind !== "link") ?? null;

  useEffect(() => {
    void startShelf();
    void followShelfEvents();
    if (!inDesktopApp) return;
    const off = daemon.onShelfOpen(() => useShelf.getState().changed());
    return () => void off.then((f) => f());
  }, []);
  useEffect(() => {
    if (!notice) return;
    const t = setTimeout(() => setNotice(null), 4000);
    return () => clearTimeout(t);
  }, [notice]);

  const add = async (e: FormEvent) => {
    e.preventDefault();
    if (!text.trim()) return;
    try {
      await backend.addText(text);
      setText("");
    } catch (err) {
      setNotice(errorText(err));
    }
  };

  return (
    <div
      className="flex h-screen flex-col overflow-hidden rounded-[16px] border border-border bg-surface text-foreground"
      onKeyDown={(e) => {
        if (e.key === "Escape" && !opened) {
          e.preventDefault();
          void hide();
        }
      }}
      tabIndex={-1}
    >
      <header className="flex shrink-0 cursor-default items-center gap-2 border-b border-border px-4 py-2.5" data-tauri-drag-region>
        <Icon icon={icons.folder} size={15} className="pointer-events-none text-muted-foreground" />
        <span className="pointer-events-none text-[13px] font-medium">Shelf</span>
        <span className="flex-1" data-tauri-drag-region />
        <button onClick={() => backend.pick(false).catch((e) => setNotice(errorText(e)))} aria-label="Add files" title="Add files" className="rounded-full p-1 text-muted-foreground hover:bg-muted hover:text-foreground">
          <Icon icon={icons.add} size={15} />
        </button>
        <button onClick={() => void hide()} aria-label="Put away" className="rounded-full p-1 text-muted-foreground hover:bg-muted hover:text-foreground">
          <Icon icon={icons.close} size={15} />
        </button>
      </header>

      {opened ? (
        <div className="min-h-0 flex-1">
          <PreviewPane item={opened} devices={devices} onClose={() => setOpen(null)} compact />
        </div>
      ) : (
        <>
          <form onSubmit={add} className="shrink-0 border-b border-border px-3 py-2">
            <input value={text} onChange={(e) => setText(e.target.value)} placeholder="Text or a link, then Enter" aria-label="Text or link for the shelf" maxLength={65_536} className="w-full bg-transparent px-1 text-[13px] outline-none placeholder:text-subtle" />
          </form>
          <div className="min-h-0 flex-1 overflow-y-auto p-1.5">
            {adding.map((a) => (
              <div key={a.name} className="flex items-center gap-2 px-2.5 py-1.5 text-[12px]">
                <span className={cn("size-2 rounded-full", a.state === "adding" ? "animate-pulse bg-foreground/50" : "bg-destructive")} />
                <span className="min-w-0 flex-1 truncate">{a.name}</span>
                {a.state === "failed" && (
                  <button className="truncate text-destructive" onClick={() => dismiss(a.name)} title="Dismiss">
                    {a.reason}
                  </button>
                )}
              </div>
            ))}
            {items.length === 0 ? (
              <p className="px-4 py-10 text-center text-[13px] text-muted-foreground">Drop files here. Your other devices see them at once.</p>
            ) : (
              <ul>
                <AnimatePresence initial={false}>
                  {items.map((i) => (
                    <Row key={i.id} item={i} devices={devices} onOpen={() => setOpen(i.id)} say={setNotice} />
                  ))}
                </AnimatePresence>
              </ul>
            )}
          </div>
        </>
      )}

      <footer className="flex shrink-0 justify-between gap-3 border-t border-border px-4 py-1.5 text-[11px] text-subtle">
        <span className="truncate">{notice ?? `Saved files are in Downloads\\Tether · ${fileManager[os]}`}</span>
        <span className="shrink-0 font-mono">Esc puts it away</span>
      </footer>

      <AnimatePresence>
        {dragging && (
          <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.12 }} className="pointer-events-none fixed inset-2 flex items-center justify-center rounded-[14px] border-2 border-dashed border-foreground/30 bg-background/85">
            <p className="text-sm font-medium">Drop to put it on the shelf</p>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}

/** Render the floating shelf into #root (instead of the main app). */
export function mountShelfWindow() {
  try {
    const theme = JSON.parse(localStorage.getItem("tether.theme") ?? '"dark"');
    document.documentElement.setAttribute("data-theme", theme === "light" ? "light" : "dark");
  } catch {
    document.documentElement.setAttribute("data-theme", "dark");
  }
  createRoot(document.getElementById("root")!).render(
    <StrictMode>
      <ShelfWindow />
    </StrictMode>,
  );
}
