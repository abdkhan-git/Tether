import { useEffect, useMemo, useState, type DragEvent, type FormEvent } from "react";
import { AnimatePresence, motion } from "motion/react";
import { useTether } from "@/data/store";
import { haveOf, useShelf, type ShelfItem } from "@/data/shelf";
import type { Device } from "@/data/types";
import { bytes, eta, rate, timeAgo } from "@/lib/format";
import { cn } from "@/lib/cn";
import { fileManager, os } from "@/lib/platform";
import { Icon, icons, type IconData } from "@/components/Icon";
import { Button, Card, EmptyState, IconButton, PageHeader, PrimaryAction, SectionLabel } from "@/components/ui";
import type { TetherModule } from "./types";

const spring = { type: "spring", duration: 0.5, bounce: 0.15 } as const;

const kindIcon: Record<ShelfItem["kind"], IconData> = { file: icons.file, folder: icons.folder, text: icons.text, link: icons.link };

/** "leaves in 6 days", "leaves in 5 h". */
function leaves(at: number, now = Date.now()): string {
  const s = Math.max(0, at - now) / 1000;
  if (s >= 2 * 86_400) return `leaves in ${Math.floor(s / 86_400)} days`;
  if (s >= 3_600) return `leaves in ${Math.floor(s / 3_600)} h`;
  return `leaves in ${Math.max(1, Math.floor(s / 60))} min`;
}

function errorText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function ItemRow({ item, devices }: { item: ShelfItem; devices: Map<string, Device> }) {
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
    <motion.li layout="position" initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, scale: 0.98 }} transition={spring} className="rounded-[22px] border border-border bg-surface p-4">
      <div className="flex items-center gap-4">
        <span className="flex size-11 shrink-0 items-center justify-center rounded-2xl bg-muted text-muted-foreground">
          <Icon icon={kindIcon[item.kind]} size={20} />
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex items-baseline gap-2.5">
            <span className="truncate text-[15px] font-medium">{inline ? (item.preview ?? item.name) : item.name}</span>
            {!inline && <span className="shrink-0 text-xs text-subtle">{bytes(item.size)}</span>}
          </div>
          <p className="mt-0.5 truncate text-[13px] text-muted-foreground">
            {item.kind === "folder" ? "Folder · " : ""}
            {from} · {timeAgo(item.addedMs)} · {item.pinned ? "pinned" : item.expiresMs ? leaves(item.expiresMs) : "stays"}
          </p>
        </div>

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
          backend.dropPreview?.(Array.from(e.dataTransfer.files).map((f) => ({ name: f.name, size: f.size })));
        },
      }
    : {};
  const over = dragging || browserDrag;

  const pick = (folder: boolean) => backend.pick(folder).catch((e) => toast("Could not open the file picker", errorText(e)));
  const files = items.filter((i) => i.kind === "file" || i.kind === "folder");
  const notes = items.filter((i) => i.kind === "text" || i.kind === "link");

  return (
    <div {...previewDrop} className="relative min-h-[60vh]">
      <PageHeader
        eyebrow="Files"
        title="Your shared shelf."
        subtitle="Put something here on one computer, take it out on another. Items leave after 7 days unless pinned."
        actions={
          <div className="flex items-center gap-2">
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
        <div className="flex flex-col gap-10">
          {files.length > 0 && (
            <section>
              <SectionLabel>Files and folders</SectionLabel>
              <ul className="flex flex-col gap-3">
                <AnimatePresence initial={false}>
                  {files.map((i) => (
                    <ItemRow key={i.id} item={i} devices={byId} />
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
                    <ItemRow key={i.id} item={i} devices={byId} />
                  ))}
                </AnimatePresence>
              </ul>
            </section>
          )}
        </div>
      )}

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
