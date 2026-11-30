// Compute (F8) in the app: run a job on a shelf item, follow jobs, answer a
// request to run one here, and choose what this device offers. No page of its
// own (owner: no tab per feature): "Run on…" and the Jobs list live in Files,
// what each device offers and allows lives on its Devices card, and the
// permission prompt is mounted once in the main window (App.tsx). Design and
// threat model: docs/compute-design.md.

import { useEffect, useMemo, useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import { errorText } from "@/data/daemon";
import { estimate, imagePreset, isOpen, missingTools, phaseLabel, presetLabel, statusOf, taskLabel, TASKS, useJobs, type Answer, type JobChoice, type JobView } from "@/data/jobs";
import type { ShelfItem } from "@/data/shelf";
import { useTether } from "@/data/store";
import type { Device } from "@/data/types";
import { bytes, timeAgo } from "@/lib/format";
import { cn } from "@/lib/cn";
import { os } from "@/lib/platform";
import { Modal } from "./Modal";
import { Icon, icons } from "./Icon";
import { Button, Chip, IconButton, PrimaryAction, SectionLabel, Segmented, Switch } from "./ui";

const spring = { type: "spring", duration: 0.5, bounce: 0.15 } as const;
const thisComputer = os === "macos" ? "this Mac" : "this PC";

function useNames(): (id: string) => string {
  const devices = useTether((s) => s.devices);
  return useMemo(() => {
    const byId = new Map(devices.map((d) => [d.id, d]));
    return (id: string) => {
      const d = byId.get(id);
      return d?.isMe ? thisComputer : (d?.name ?? "another device");
    };
  }, [devices]);
}

// --- Run on… ---

type ImageFormat = "jpeg" | "png" | "webp";
type ImageEdge = "1920" | "3840" | "0";
type TaskName = "archive" | "images" | "video" | "transcribe";

/** Ask a device to run a job on a shelf item: job type, preset, then the device. */
export function RunSheet({ item, onClose }: { item: ShelfItem | null; onClose: () => void }) {
  const { backend } = useJobs();
  const { toast } = useTether();
  const name = useNames();
  const [task, setTask] = useState<TaskName>("archive");
  const [archive, setArchive] = useState<"zip" | "tar.zst">("zip");
  const [format, setFormat] = useState<ImageFormat>("jpeg");
  const [edge, setEdge] = useState<ImageEdge>("1920");
  const [video, setVideo] = useState<"mp4:1080p" | "mp4:720p" | "h265" | "m4a">("mp4:1080p");
  const [transcript, setTranscript] = useState<"text" | "srt" | "vtt">("text");
  const [choices, setChoices] = useState<JobChoice[] | null>(null);
  const [worker, setWorker] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const preset = { archive, images: imagePreset(format, edge), video, transcribe: transcript }[task];

  useEffect(() => {
    if (!item) return;
    let live = true;
    setChoices(null);
    backend.choices(item.id, preset).then(
      (c) => {
        if (!live) return;
        setChoices(c);
        setWorker((w) => (w && c.some((x) => x.device === w) ? w : (c[0]?.device ?? null)));
      },
      () => live && setChoices([]),
    );
    return () => {
      live = false;
    };
  }, [backend, item, preset]);

  const run = async () => {
    if (!item || !worker) return;
    setBusy(true);
    try {
      await backend.submit(item.id, preset, worker);
      const asks = choices?.find((c) => c.device === worker)?.asks;
      toast(`Asked ${name(worker)} to run it`, asks ? "Its owner is asked first. The result comes back to the shelf." : "The result comes back to the shelf, and to this computer.");
      useJobs.getState().changed();
      onClose();
    } catch (e) {
      toast("The job was not asked for", errorText(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal open={!!item} onClose={onClose} title="Run a job" width={520}>
      {item && (
        <div className="flex flex-col gap-5">
          <p className="-mt-3 truncate text-[13.5px] text-muted-foreground">
            On <span className="text-foreground">{item.name}</span> · {bytes(item.size)}
          </p>
          <div className="flex flex-col gap-3">
            <Segmented label="Job type" value={task} onChange={setTask} options={TASKS.map((t) => ({ value: t.task as TaskName, label: t.verb }))} />
            {task === "archive" && <Segmented label="Archive format" value={archive} onChange={setArchive} options={[{ value: "zip", label: "ZIP" }, { value: "tar.zst", label: "tar.zst" }]} />}
            {task === "images" && (
              <div className="flex flex-wrap gap-3">
                <Segmented label="Image format" value={format} onChange={setFormat} options={[{ value: "jpeg", label: "JPEG" }, { value: "png", label: "PNG" }, { value: "webp", label: "WebP" }]} />
                <Segmented label="Size" value={edge} onChange={setEdge} options={[{ value: "1920", label: "1920" }, { value: "3840", label: "3840" }, { value: "0", label: "Original" }]} />
              </div>
            )}
            {task === "video" && (
              <Segmented label="Video preset" value={video} onChange={setVideo} options={[{ value: "mp4:1080p", label: "MP4 1080p" }, { value: "mp4:720p", label: "MP4 720p" }, { value: "h265", label: "H.265" }, { value: "m4a", label: "Audio" }]} />
            )}
            {task === "transcribe" && <Segmented label="Transcript format" value={transcript} onChange={setTranscript} options={[{ value: "text", label: "Text" }, { value: "srt", label: "SRT" }, { value: "vtt", label: "WebVTT" }]} />}
            {(task === "video" || task === "transcribe") && <p className="text-xs text-subtle">Takes MP4, MOV, MKV or WebM{task === "transcribe" ? ", or WAV, MP3, FLAC and Ogg audio" : ""}.</p>}
          </div>

          <div>
            <SectionLabel>Run it on</SectionLabel>
            {choices === null && <p className="text-sm text-muted-foreground">Looking at your devices…</p>}
            {choices?.length === 0 && (
              <p className="rounded-xl bg-muted px-3.5 py-3 text-sm text-muted-foreground">
                No device offers {taskLabel(task).toLowerCase()} jobs right now. Turn it on in Devices, on the device that should run them; it must be online.
              </p>
            )}
            <ul className="flex flex-col gap-1.5" role="radiogroup" aria-label="Device">
              {choices?.map((c, i) => (
                <li key={c.device}>
                  <button role="radio" aria-checked={worker === c.device} onClick={() => setWorker(c.device)} className={cn("flex w-full items-center gap-3 rounded-2xl border px-4 py-3 text-left transition-colors", worker === c.device ? "border-foreground/40 bg-muted" : "border-border hover:bg-muted")}>
                    <Icon icon={icons.cpu} size={18} className="shrink-0 text-muted-foreground" />
                    <span className="min-w-0 flex-1">
                      <span className="block truncate text-sm font-medium">{c.own ? `This ${os === "macos" ? "Mac" : "PC"}` : name(c.device)}</span>
                      <span className="block text-xs text-muted-foreground">
                        {estimate(c.estimateMs)}
                        {i === 0 ? " · fastest" : ""}
                      </span>
                    </span>
                    {c.lowBattery && <Chip>On a low battery</Chip>}
                    {c.asks && <Chip>Asks its owner first</Chip>}
                  </button>
                </li>
              ))}
            </ul>
          </div>

          <div className="flex items-center justify-between gap-3 border-t border-border pt-4">
            <p className="text-xs text-subtle">It runs in a sandbox there: no network, nothing of theirs but this item.</p>
            <PrimaryAction icon={icons.play} onClick={run} disabled={busy || !worker}>
              Run
            </PrimaryAction>
          </div>
        </div>
      )}
    </Modal>
  );
}

// --- The Jobs list (Files) ---

function stateText(j: JobView, phase: ReturnType<typeof statusOf>["phase"]): string {
  switch (j.state) {
    case "open":
      return j.askingHere ? "Waiting for your answer" : phaseLabel(phase);
    case "cancelling":
      return "Stopping";
    case "done":
      return "Done: the result is on the shelf";
    case "failed":
      return `Did not finish: ${j.reason ?? "something went wrong"}`;
    case "refused":
      return `Refused: ${j.reason ?? "no reason given"}`;
    case "cancelled":
      return "Cancelled";
    case "lost":
      return j.reason ?? "Lost";
  }
}

function JobRow({ j }: { j: JobView }) {
  const { backend, progress } = useJobs();
  const { me, toast } = useTether();
  const name = useNames();
  const [busy, setBusy] = useState(false);
  const { phase, permille } = statusOf(j, progress);
  const open = isOpen(j);
  const mine = j.requester === me;
  const here = j.worker === me;
  const act = async (what: () => Promise<void>) => {
    setBusy(true);
    try {
      await what();
      useJobs.getState().changed();
    } catch (e) {
      toast("That did not work", errorText(e));
    } finally {
      setBusy(false);
    }
  };
  const answer = (a: Answer) => act(() => backend.answer(j.id, a));
  const pct = permille === null ? null : Math.round(permille / 10);
  const failed = j.state === "failed" || j.state === "refused" || j.state === "lost";

  return (
    <motion.li layout="position" initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, scale: 0.98 }} transition={spring} className="rounded-[22px] border border-border bg-surface p-4">
      <div className="flex items-center gap-4">
        <span className="flex size-11 shrink-0 items-center justify-center rounded-2xl bg-muted text-muted-foreground">
          <Icon icon={icons.cpu} size={20} />
        </span>
        <span className="min-w-0 flex-1">
          <span className="block truncate text-[15px] font-medium">
            {taskLabel(j.task)} · {presetLabel(j.preset)} · {j.inputName ?? "an item no longer on the shelf"}
          </span>
          <span className={cn("mt-0.5 block truncate text-[13px]", failed ? "text-destructive" : "text-muted-foreground")}>
            {mine ? `On ${name(j.worker)}` : `For ${name(j.requester)}, here`} · {timeAgo(j.submittedMs)} · {stateText(j, phase)}
          </span>
        </span>
        <div className="flex shrink-0 items-center gap-1.5">
          {j.askingHere && (
            <>
              <Button size="sm" variant="outline" disabled={busy} onClick={() => answer("deny")}>
                Deny
              </Button>
              <Button size="sm" variant="outline" disabled={busy} onClick={() => answer("once")}>
                Allow once
              </Button>
            </>
          )}
          {j.state === "done" && <Chip icon={<Icon icon={icons.tick} size={12} />}>On the shelf</Chip>}
          {open && (mine || here) && j.state !== "cancelling" && <IconButton icon={icons.close} label={here && !mine ? "Stop it on this device" : "Cancel the job"} disabled={busy} onClick={() => act(() => backend.cancel(j.id))} />}
        </div>
      </div>
      {open && !j.askingHere && pct !== null && (phase === "running" || phase === "fetching") && (
        <div className="mt-3.5 flex items-center gap-3 pl-[60px]">
          <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-muted" role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100} aria-label={phaseLabel(phase)}>
            <motion.div className="h-full rounded-full bg-foreground/70" animate={{ width: `${pct}%` }} transition={spring} />
          </div>
          <span className="w-10 text-right font-mono text-xs text-muted-foreground">{pct}%</span>
        </div>
      )}
    </motion.li>
  );
}

/** Jobs asked for here or running here, newest first: the Files page's Jobs section. */
export function JobsSection() {
  const { jobs, error } = useJobs();
  const shown = jobs.slice(0, 20);
  if (!shown.length && !error) return null;
  return (
    <section className="mt-10">
      <SectionLabel>Jobs</SectionLabel>
      {error && <p className="mb-3 text-sm text-destructive">Could not read the jobs: {error}</p>}
      <ul className="flex flex-col gap-3">
        <AnimatePresence initial={false}>
          {shown.map((j) => (
            <JobRow key={j.id} j={j} />
          ))}
        </AnimatePresence>
      </ul>
    </section>
  );
}

// --- The permission prompt (main window only) ---

/**
 * Another device asks to run a job here: this device's user decides. Only
 * the main window mounts this, and only its capability may answer
 * (`job_answer`). Closing it is not an answer: the job waits in Files (Jobs)
 * until answered, and is refused after 10 minutes.
 */
export function JobPrompt() {
  const { jobs, backend } = useJobs();
  const { toast } = useTether();
  const name = useNames();
  const [later, setLater] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const asking = jobs.find((j) => j.askingHere && !later.includes(j.id)) ?? null;

  const answer = async (a: Answer) => {
    if (!asking) return;
    setBusy(true);
    try {
      await backend.answer(asking.id, a);
      if (a === "always") toast(`${name(asking.requester)} may run ${taskLabel(asking.task).toLowerCase()} jobs here`, "Without asking, until you take it back on the Devices page.");
      useJobs.getState().changed();
    } catch (e) {
      toast("The answer did not go through", errorText(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal open={!!asking} onClose={() => asking && setLater((l) => [...l, asking.id])} title={`Run a job on ${thisComputer}?`} width={480}>
      {asking && (
        <div className="flex flex-col gap-5">
          <p className="-mt-3 text-[13.5px] text-muted-foreground">
            <span className="text-foreground">{name(asking.requester)}</span> asks to run <span className="text-foreground">{taskLabel(asking.task)}</span> ({presetLabel(asking.preset)}) on <span className="text-foreground">{asking.inputName ?? "a shelf item"}</span> here.
          </p>
          <p className="rounded-xl bg-muted px-3.5 py-3 text-xs text-muted-foreground">It runs in a sandbox: no network, no access to your files or other programs, and limits on memory, time and disk. Only this item goes in; the result goes on the shelf.</p>
          <div className="flex flex-col gap-2">
            <PrimaryAction onClick={() => void answer("always")} disabled={busy}>
              Always allow {name(asking.requester)} for {taskLabel(asking.task).toLowerCase()}
            </PrimaryAction>
            <div className="grid grid-cols-2 gap-2">
              <Button variant="outline" disabled={busy} onClick={() => void answer("once")}>
                Allow once
              </Button>
              <Button variant="danger" disabled={busy} onClick={() => void answer("deny")}>
                Deny
              </Button>
            </div>
          </div>
        </div>
      )}
    </Modal>
  );
}

// --- On the Devices cards ---

/** What a device offers and allows: switches and grants on this device's card, a summary on the others. */
export function ComputeOnCard({ d }: { d: Device }) {
  const { tasks, grants, backend } = useJobs();
  const { me, toast } = useTether();
  const name = useNames();
  const [busy, setBusy] = useState(false);

  const act = async (what: () => Promise<unknown>) => {
    setBusy(true);
    try {
      await what();
      await useJobs.getState().refresh();
    } catch (e) {
      toast("That did not work", errorText(e));
    } finally {
      setBusy(false);
    }
  };

  if (!d.isMe) {
    const offers = d.offers ?? [];
    const mayRun = grants.filter((g) => g.on === d.id && g.to === me).map((g) => taskLabel(g.task).toLowerCase());
    if (!offers.length && !mayRun.length && !d.jobs) return null;
    return (
      <div className="mt-5 flex flex-col gap-1.5 text-xs text-muted-foreground">
        {offers.length > 0 && (
          <span className="flex items-center gap-1.5">
            <Icon icon={icons.cpu} size={14} className="shrink-0" />
            Runs jobs: {offers.map((t) => taskLabel(t).toLowerCase()).join(", ")}
            {d.jobs ? ` · ${d.jobs} under way` : ""}
          </span>
        )}
        {mayRun.length > 0 && <span>You may run {mayRun.join(" and ")} there without asking.</span>}
      </div>
    );
  }

  const mine = grants.filter((g) => g.on === me);
  return (
    <div className="mt-5 border-t border-border pt-4">
      <p className="text-xs font-medium text-foreground">Jobs for your other devices</p>
      {!tasks.supported ? (
        <p className="mt-2 text-xs text-muted-foreground">This system cannot run jobs safely yet.</p>
      ) : (
        <ul className="mt-2 flex flex-col gap-2">
          {TASKS.map((t) => {
            const missing = missingTools(t.task, tasks.tools);
            return (
              <li key={t.task} className="flex items-center justify-between gap-3">
                <span className={cn("text-xs", missing.length ? "text-subtle" : "text-muted-foreground")}>
                  {t.label}
                  {missing.length > 0 && ` · needs ${missing.join(" and ")}`}
                </span>
                <Switch label={`Offer ${t.label.toLowerCase()} jobs`} checked={tasks.offered.includes(t.task)} disabled={busy || missing.length > 0} onChange={(on) => void act(() => backend.offer(t.task, on))} />
              </li>
            );
          })}
        </ul>
      )}
      {tasks.supported && (
        <ul className="mt-3 flex flex-col gap-1.5">
          {(["ffmpeg", "whisper"] as const).map((tool) => {
            const have = tasks.tools.find((x) => x.tool === tool);
            return (
              <li key={tool} className="flex items-center justify-between gap-2 text-xs text-muted-foreground">
                <span className="min-w-0 truncate" title={have?.version}>
                  {tool === "ffmpeg" ? "ffmpeg" : "whisper.cpp"}: {have ? `${have.version.split(" ").slice(0, 3).join(" ")} · ${bytes(have.bytes)}` : "not turned on"}
                </span>
                <span className="flex shrink-0 gap-1">
                  {tool === "ffmpeg" && (
                    <Button size="sm" variant="ghost" disabled={busy} onClick={() => void act(() => backend.toolFind(tool))}>
                      Find it
                    </Button>
                  )}
                  <Button size="sm" variant="ghost" disabled={busy} onClick={() => void act(() => backend.toolPick(tool))}>
                    {have ? "Change…" : "Choose…"}
                  </Button>
                </span>
              </li>
            );
          })}
        </ul>
      )}
      {mine.length > 0 && (
        <ul className="mt-3 flex flex-col gap-1">
          {mine.map((g) => (
            <li key={`${g.to}:${g.task}`} className="flex items-center justify-between gap-2 text-xs text-muted-foreground">
              <span className="min-w-0 truncate">
                {name(g.to)} may run {taskLabel(g.task).toLowerCase()} here without asking
              </span>
              <IconButton icon={icons.revoke} tone="danger" label="Take back: ask each time" disabled={busy} onClick={() => void act(() => backend.grantSet(g.to, g.task, false))} />
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
