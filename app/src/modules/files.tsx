import { useEffect, useMemo, useState, type DragEvent, type FormEvent } from "react";
import { AnimatePresence, motion } from "motion/react";
import { useTether } from "@/data/store";
import { daemon } from "@/data/daemon";
import { dragOut, haveOf, prepareDrag, useShelf, type PreviewView, type ShelfItem } from "@/data/shelf";
import { contentOf } from "@/lib/content/detect";
import { Preview as ContentPreview } from "./clipboard/previews";
import type { Device } from "@/data/types";
import { bytes, eta, rate, timeAgo } from "@/lib/format";
import { cn } from "@/lib/cn";
import { fileManager, os } from "@/lib/platform";
import { Icon, icons, type IconData } from "@/components/Icon";
import { Button, Card, EmptyState, IconButton, PageHeader, PrimaryAction, SectionLabel } from "@/components/ui";
import { JobsSection, RunSheet } from "@/components/Compute";
import type { TetherModule } from "./types";

const spring = { type: "spring", duration: 0.5, bounce: 0.15 } as const;

export const kindIcon: Record<ShelfItem["kind"], IconData> = { file: icons.file, folder: icons.folder, text: icons.text, link: icons.link };

/** "leaves in 6 days", "leaves in 5 h". */
export function leaves(at: number, now = Date.now()): string {
  const s = Math.max(0, at - now) / 1000;
  if (s >= 2 * 86_400) return `leaves in ${Math.floor(s / 86_400)} days`;
  if (s >= 3_600) return `leaves in ${Math.floor(s / 3_600)} h`;
  return `leaves in ${Math.max(1, Math.floor(s / 60))} min`;
}

function errorText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function ItemRow({ item, devices, selected, onOpen, onRun }: { item: ShelfItem; devices: Map<string, Device>; selected: boolean; onOpen: () => void; onRun?: () => void }) {
  const { backend, progress } = useShelf();
  const { toast, backend: tether } = useTether();
  const [busy, setBusy] = useState(false);
  const author = devices.get(item.author);
  const from = author?.isMe ? "This device" : (author?.name ?? "Another device");
  const { have, state, reason, speed } = haveOf(item, progress);
  const here = have >= item.size;
  const inline = item.kind === "text" || item.kind === "link";
  const pct = item.size ? Math.min(100, Math.round((have / item.size) * 100)) : 100;

  const run = async (what: () => Promise<unknown>, done?: string) => {
    setBusy(true);
    try {
      await what();
      if (done) toast(done);
    } catch (e) {
      toast("That did not work", errorText(e));
    } finally {
      setBusy(false);
    }
  };

  const save = () =>
    run(async () => {
      const name = await backend.save(item.id);
      toast(`Saved ${name}`, "In Downloads\\Tether. It is marked as downloaded from another computer.");
    });

  return (
    <motion.li layout="position" initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, scale: 0.98 }} transition={spring} className={cn("rounded-[22px] border bg-surface p-4 transition-colors", selected ? "border-foreground/30" : "border-border")}>
      <div className="flex items-center gap-4">
        {/* Files and folders open a preview beside the list. */}
        <button disabled={inline} onClick={onOpen} draggable={!inline && here} onPointerDown={() => !inline && here && prepareDrag(item)} onDragStart={(e) => dragOut(e, item, (why) => toast("Could not drag it out", why))} title={inline ? undefined : here ? "Preview without saving, or drag it out" : "Preview without saving"} className="flex min-w-0 flex-1 items-center gap-4 rounded-2xl text-left disabled:cursor-default enabled:hover:opacity-80">
          <span className="flex size-11 shrink-0 items-center justify-center rounded-2xl bg-muted text-muted-foreground">
            <Icon icon={kindIcon[item.kind]} size={20} />
          </span>
          <span className="min-w-0 flex-1">
            <span className="flex items-baseline gap-2.5">
              <span className="truncate text-[15px] font-medium">{inline ? (item.preview ?? item.name) : item.name}</span>
              {!inline && <span className="shrink-0 text-xs text-subtle">{bytes(item.size)}</span>}
            </span>
            <span className="mt-0.5 block truncate text-[13px] text-muted-foreground">
              {item.kind === "folder" ? "Folder · " : ""}
              {from} · {timeAgo(item.addedMs)} · {item.pinned ? "pinned" : item.expiresMs ? leaves(item.expiresMs) : "stays"}
            </span>
          </span>
        </button>

        <div className="flex shrink-0 items-center gap-1.5">
          {item.kind === "link" && item.preview && (
            <Button size="sm" variant="outline" icon={icons.external} onClick={() => tether.openLink(item.preview!)}>
              Open
            </Button>
          )}
          {inline && (
            <Button size="sm" variant="outline" icon={icons.copy} disabled={busy} onClick={() => run(() => backend.copy(item.id), "Copied to this " + (os === "macos" ? "Mac" : "PC"))}>
              Copy
            </Button>
          )}
          {!inline && here && !item.saved && (
            <Button size="sm" variant="outline" icon={icons.download} disabled={busy} onClick={save}>
              Save
            </Button>
          )}
          {!inline && here && item.saved && (
            <Button size="sm" variant="outline" icon={icons.folder} disabled={busy} onClick={() => run(() => backend.show(item.id))}>
              Show in {fileManager[os]}
            </Button>
          )}
          {!inline && !here && state !== "fetching" && (
            <Button size="sm" variant="outline" icon={icons.download} disabled={busy} onClick={() => run(() => backend.fetch(item.id))}>
              {state === "failed" || state === "waiting" ? "Try again" : "Get"}
            </Button>
          )}
          {!inline && onRun && <IconButton icon={icons.cpu} label="Run a job on it (pack, convert) on one of your devices" disabled={busy} onClick={onRun} />}
          <IconButton icon={item.pinned ? icons.pinOff : icons.pin} label={item.pinned ? "Unpin: let it leave in time" : "Pin: keep it until removed"} disabled={busy} onClick={() => run(() => backend.pin(item.id, !item.pinned))} />
          <IconButton icon={icons.trash} label="Take off the shelf on every device" disabled={busy} onClick={() => run(() => backend.remove(item.id))} />
        </div>
      </div>

      {!inline && !here && (
        <div className="mt-3.5 flex flex-col gap-1.5 pl-[60px]">
          <div className="h-1.5 overflow-hidden rounded-full bg-muted" role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100}>
            <motion.div className={cn("h-full rounded-full", state === "failed" ? "bg-destructive" : "bg-foreground/70")} animate={{ width: `${pct}%` }} transition={spring} />
          </div>
          <div className="flex justify-between text-xs text-muted-foreground">
            <span>
              {state === "fetching" && `${pct}% · ${bytes(have)} of ${bytes(item.size)}`}
              {state === "waiting" && "Waiting for a device that has it to come online"}
              {state === "failed" && <span className="text-destructive">Stopped: {reason}</span>}
              {state === null && (have > 0 ? `${bytes(have)} of ${bytes(item.size)} here` : "Not on this device yet")}
            </span>
            {state === "fetching" && speed > 0 && <span className="font-mono">{`${rate(speed)} · ${eta(item.size - have, speed)} left`}</span>}
          </div>
        </div>
      )}
    </motion.li>
  );
}

/** Most text run through the content engine (highlighting, tables); more is shown plain. */
const DETECT_MAX = 64 << 10;

/**
 * A look at a file or folder without saving it. Only what is shown is fetched
 * (the start of a text file, a whole image up to 25 MB, a folder's list), into
 * Tether's sealed store; nothing lands in Downloads. Everything here came from
 * another device: text is shown as text, never run or rendered as HTML.
 */
export function PreviewPane({ item, devices, onClose, compact = false }: { item: ShelfItem; devices: Map<string, Device>; onClose: () => void; compact?: boolean }) {
  const { backend } = useShelf();
  const [file, setFile] = useState<string | null>(null);
  const [view, setView] = useState<PreviewView | null>(null);
  const [error, setError] = useState<string | null>(null);
  const author = devices.get(item.author);
  const from = author?.isMe ? "this device" : (author?.name ?? "another device");

  useEffect(() => setFile(null), [item.id]);
  useEffect(() => {
    let live = true;
    setView(null);
    setError(null);
    backend.preview(item.id, file).then(
      (v) => live && setView(v),
      (e) => live && setError(errorText(e)),
    );
    return () => {
      live = false;
    };
  }, [backend, item.id, file]);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const content = useMemo(() => (view?.kind === "text" && view.text.length <= DETECT_MAX ? contentOf(view.text) : null), [view]);

  return (
    <motion.aside initial={{ opacity: 0, x: 16 }} animate={{ opacity: 1, x: 0 }} exit={{ opacity: 0, x: 16 }} transition={spring} className={cn("flex flex-col overflow-hidden", compact ? "h-full" : "sticky top-24 max-h-[calc(100vh-8rem)] min-h-[320px] rounded-[22px] border border-border bg-surface")} aria-label="Preview">
      <header className="flex items-center gap-2 border-b border-border px-4 py-3">
        {file !== null && item.kind === "folder" && <IconButton icon={icons.chevronRight} className="rotate-180" label="Back to the folder" onClick={() => setFile(null)} />}
        <div className="min-w-0 flex-1">
          <p className="truncate text-sm font-medium">{file ? file.split("/").pop() : item.name}</p>
          <p className="truncate text-xs text-muted-foreground">{file ? `${item.name}/${file}` : `From ${from} · ${bytes(item.size)}`}</p>
        </div>
        <IconButton icon={icons.close} label="Close the preview (Esc)" onClick={onClose} />
      </header>
      <div className="min-h-0 flex-1 overflow-auto p-4">
        {error && <p className="text-sm text-destructive">{error}</p>}
        {!error && !view && <p className="text-sm text-muted-foreground">Getting a look from {from}… only what is shown is fetched.</p>}
        {view?.kind === "folder" && (
          <ul className="flex flex-col">
            {view.entries.map(([path, size]) => (
              <li key={path}>
                <button onClick={() => setFile(path)} className="flex w-full items-center gap-3 rounded-xl px-2 py-2 text-left text-sm hover:bg-muted">
                  <Icon icon={icons.file} size={16} className="shrink-0 text-muted-foreground" />
                  <span className="min-w-0 flex-1 truncate">{path}</span>
                  <span className="shrink-0 text-xs text-subtle">{bytes(size)}</span>
                </button>
              </li>
            ))}
          </ul>
        )}
        {view?.kind === "text" && (
          <>
            {content ? <ContentPreview content={content} text={view.text} /> : <pre className="font-mono text-xs leading-relaxed whitespace-pre-wrap break-words">{view.text}</pre>}
            {view.truncated && <p className="mt-3 text-xs text-subtle">Showing the first {bytes(view.text.length)} of {bytes(view.size)}. Save it to see all of it.</p>}
          </>
        )}
        {view?.kind === "image" && <img src={view.dataUrl} alt={file ?? item.name} className="mx-auto max-h-[70vh] max-w-full rounded-xl object-contain" />}
        {view?.kind === "none" && <p className="text-sm text-muted-foreground">{view.reason}</p>}
      </div>
    </motion.aside>
  );
}

function AddText() {
  const { backend } = useShelf();
  const { toast } = useTether();
  const [text, setText] = useState("");
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!text.trim()) return;
    try {
      await backend.addText(text);
      setText("");
    } catch (err) {
      toast("Not put on the shelf", errorText(err));
    }
  };
  return (
    <form onSubmit={submit} className="flex items-center gap-2 rounded-full border border-border bg-surface py-1.5 pr-1.5 pl-5 focus-within:border-border-hover">
      <input value={text} onChange={(e) => setText(e.target.value)} placeholder="Put text or a link on the shelf" className="min-w-0 flex-1 bg-transparent text-sm outline-none placeholder:text-subtle" aria-label="Text or link for the shelf" maxLength={65_536} />
      <Button size="sm" type="submit" icon={icons.add} disabled={!text.trim()}>
        Add
      </Button>
    </form>
  );
}

function FilesView() {
  const { items, loaded, error, dragging, adding, backend, dismiss, refresh } = useShelf();
  const { devices, toast } = useTether();
  const [browserDrag, setBrowserDrag] = useState(false);
  const [selected, setSelected] = useState<string | null>(null);
  const [running, setRunning] = useState<ShelfItem | null>(null);
  const byId = useMemo(() => new Map(devices.map((d) => [d.id, d])), [devices]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  // In the app, drops are handled in Rust and reported by name; the browser
  // preview takes them here.
  const previewDrop = backend.dropPreview
    ? {
        onDragOver: (e: DragEvent) => {
          e.preventDefault();
          setBrowserDrag(true);
        },
        onDragLeave: () => setBrowserDrag(false),
        onDrop: (e: DragEvent) => {
          e.preventDefault();
          setBrowserDrag(false);
          backend.dropPreview?.(Array.from(e.dataTransfer.files));
        },
      }
    : {};
  const over = dragging || browserDrag;

  const pick = (folder: boolean) => backend.pick(folder).catch((e) => toast("Could not open the file picker", errorText(e)));
  const files = items.filter((i) => i.kind === "file" || i.kind === "folder");
  const notes = items.filter((i) => i.kind === "text" || i.kind === "link");
  // The item in the preview pane, while it is still on the shelf.
  const previewed = files.find((i) => i.id === selected) ?? null;

  return (
    <div {...previewDrop} className="relative min-h-[60vh]">
      <PageHeader
        eyebrow="Files"
        title="Your shared shelf."
        subtitle="Put something here on one computer, take it out on another. Items leave after 7 days unless pinned."
        actions={
          <div className="flex items-center gap-2">
            {backend.live && (
              <IconButton icon={icons.external} label="Floating shelf (Alt+Shift+D): drop on it and take out over any app" onClick={() => void daemon.showShelf().catch((e) => toast("Could not open the floating shelf", errorText(e)))} />
            )}
            <Button variant="outline" icon={icons.folder} onClick={() => pick(true)}>
              Add a folder
            </Button>
            <PrimaryAction icon={icons.upload} onClick={() => pick(false)}>
              Add files
            </PrimaryAction>
          </div>
        }
      />

      <div className="mb-8">
        <AddText />
      </div>

      <AnimatePresence initial={false}>
        {adding.length > 0 && (
          <motion.section initial={{ opacity: 0, height: 0 }} animate={{ opacity: 1, height: "auto" }} exit={{ opacity: 0, height: 0 }} transition={spring} className="mb-8 overflow-hidden">
            <SectionLabel>Putting on the shelf</SectionLabel>
            <ul className="flex flex-col gap-2">
              {adding.map((a) => (
                <li key={a.name} className="flex items-center gap-3 rounded-2xl border border-border bg-surface px-4 py-3 text-sm">
                  {a.state === "adding" ? <span className="size-3 animate-pulse rounded-full bg-foreground/50" aria-hidden /> : <Icon icon={icons.alert} size={16} className="text-destructive" />}
                  <span className="min-w-0 flex-1 truncate">{a.name}</span>
                  {a.state === "adding" ? <span className="text-xs text-muted-foreground">Reading and sealing…</span> : <span className="truncate text-xs text-destructive">{a.reason}</span>}
                  {a.state === "failed" && <IconButton icon={icons.close} label="Dismiss" onClick={() => dismiss(a.name)} />}
                </li>
              ))}
            </ul>
          </motion.section>
        )}
      </AnimatePresence>

      {error && (
        <Card className="mb-6">
          <p className="text-sm text-destructive">Could not read the shelf: {error}</p>
        </Card>
      )}

      {loaded && items.length === 0 ? (
        <Card className="h-64">
          <EmptyState title="The shelf is empty" hint="Drop files anywhere on this window, or add text above. Your other devices see them at once." />
        </Card>
      ) : (
        <div className={cn("grid items-start gap-6", previewed ? "grid-cols-[minmax(0,1fr)_minmax(0,1.15fr)]" : "grid-cols-1")}>
          <div className="flex flex-col gap-10">
            {files.length > 0 && (
              <section>
                <SectionLabel>Files and folders</SectionLabel>
                <ul className="flex flex-col gap-3">
                  <AnimatePresence initial={false}>
                    {files.map((i) => (
                      <ItemRow key={i.id} item={i} devices={byId} selected={i.id === previewed?.id} onOpen={() => setSelected(i.id === selected ? null : i.id)} onRun={() => setRunning(i)} />
                    ))}
                  </AnimatePresence>
                </ul>
              </section>
            )}
            {notes.length > 0 && (
              <section>
                <SectionLabel>Text and links</SectionLabel>
                <ul className="flex flex-col gap-3">
                  <AnimatePresence initial={false}>
                    {notes.map((i) => (
                      <ItemRow key={i.id} item={i} devices={byId} selected={false} onOpen={() => {}} />
                    ))}
                  </AnimatePresence>
                </ul>
              </section>
            )}
          </div>
          <AnimatePresence>{previewed && <PreviewPane key={previewed.id} item={previewed} devices={byId} onClose={() => setSelected(null)} />}</AnimatePresence>
        </div>
      )}

      <JobsSection />
      <RunSheet item={running} onClose={() => setRunning(null)} />

      <AnimatePresence>
        {over && (
          <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.15 }} className="pointer-events-none fixed inset-4 z-50 flex items-center justify-center rounded-[28px] border-2 border-dashed border-foreground/30 bg-background/80 backdrop-blur-sm">
            <div className="text-center">
              <Icon icon={icons.upload} size={36} className="mx-auto text-muted-foreground" />
              <p className="mt-3 text-lg font-semibold tracking-tight">Drop to put it on the shelf</p>
              <p className="mt-1 text-sm text-muted-foreground">Your other devices see it at once. Small items are copied over right away.</p>
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}

export const filesModule: TetherModule = {
  id: "files",
  label: "Files",
  icon: icons.folder,
  group: "Sync",
  summary: "The shared shelf: put files, folders, text and links on one computer, take them out on another.",
  status: "preview",
  note: "Drop · P3",
  daemon: true,
  view: FilesView,
  commands: () => [
    { id: "files-add", label: "Put files on the shelf", keywords: "drop shelf upload send file", run: () => void useShelf.getState().backend.pick(false) },
  ],
};
