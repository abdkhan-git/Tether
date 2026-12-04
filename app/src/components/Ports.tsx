// The localhost bridge (F3) in the app: share a port of this computer with
// your other devices, and open the ports they share with it. No page of its
// own (owner: no tab per feature): it lives on the Devices cards. This
// device's card has "Shared ports" and the share sheet; every other device's
// card has "Ports shared with this PC". Design and threat model:
// docs/bridge-design.md.

import { useEffect, useMemo, useState } from "react";
import { createPortal } from "react-dom";
import { errorText } from "@/data/daemon";
import {
  localAddress,
  parsePort,
  trimLabel,
  usePorts,
  type MyPortView,
  type PortCheck,
} from "@/data/ports";
import { useTether } from "@/data/store";
import type { Device } from "@/data/types";
import { cn } from "@/lib/cn";
import { os } from "@/lib/platform";
import { Modal } from "./Modal";
import { Icon, icons } from "./Icon";
import { Button, IconButton, PrimaryAction, SectionLabel, Switch } from "./ui";

const thisComputer = os === "macos" ? "this Mac" : "this PC";

function useNames(): (id: string) => string {
  const devices = useTether((s) => s.devices);
  return useMemo(() => {
    const byId = new Map(devices.map((d) => [d.id, d]));
    return (id: string) => byId.get(id)?.name ?? "another device";
  }, [devices]);
}

/** Run an action on the bridge, keep the view it returns, toast a failure. */
function useAct(): [
  boolean,
  (what: () => Promise<unknown>) => Promise<boolean>,
] {
  const { toast } = useTether();
  const [busy, setBusy] = useState(false);
  const act = async (what: () => Promise<unknown>) => {
    setBusy(true);
    try {
      const view = await what();
      if (view && typeof view === "object" && "mine" in view)
        usePorts.getState().take(view as never);
      else await usePorts.getState().refresh();
      return true;
    } catch (e) {
      toast("That did not work", errorText(e));
      return false;
    } finally {
      setBusy(false);
    }
  };
  return [busy, act];
}

/** The bridge's section of a Devices card. */
export function PortsOnCard({ d }: { d: Device }) {
  return d.isMe ? <SharedFromHere /> : <SharedWithHere d={d} />;
}

// --- This device: "Shared ports" ---

function SharedFromHere() {
  const { view, backend } = usePorts();
  const name = useNames();
  const [busy, act] = useAct();
  const [editing, setEditing] = useState<MyPortView | "new" | null>(null);

  return (
    <div className="mt-5 border-t border-border pt-4">
      <div className="flex items-center justify-between gap-2">
        <p className="text-xs font-medium text-foreground">Shared ports</p>
        {!view.unavailable && (
          <Button
            size="sm"
            variant="ghost"
            icon={icons.link}
            onClick={() => setEditing("new")}
          >
            Share a port…
          </Button>
        )}
      </div>
      {view.unavailable ? (
        <p className="mt-2 text-xs text-muted-foreground">
          Sharing ports is off on {thisComputer}: {view.unavailable}
        </p>
      ) : view.mine.length === 0 ? (
        <p className="mt-2 text-xs text-muted-foreground">
          Share a program running here, like a dev server on localhost:3000,
          with your other devices. Nothing is shared until you choose.
        </p>
      ) : (
        <ul className="mt-2 flex flex-col gap-2.5">
          {view.mine.map((m) => (
            <li key={m.port} className="flex flex-col gap-1">
              <div className="flex items-center justify-between gap-2">
                <span className="min-w-0 truncate text-xs">
                  <span className="font-mono text-foreground">{m.port}</span>
                  {m.label && (
                    <span className="text-foreground"> · {m.label}</span>
                  )}
                  <span className="text-muted-foreground">
                    {" "}
                    to {m.to.map(name).join(", ")}
                  </span>
                </span>
                <span className="flex shrink-0 gap-0.5">
                  <IconButton
                    icon={icons.edit}
                    label={`Change who can reach ${m.port}`}
                    disabled={busy}
                    onClick={() => setEditing(m)}
                  />
                  <IconButton
                    icon={icons.revoke}
                    tone="danger"
                    label={`Stop sharing ${m.port}`}
                    disabled={busy}
                    onClick={() => void act(() => backend.stop(m.port))}
                  />
                </span>
              </div>
              <span
                className="text-[11.5px] text-subtle"
                title={m.programPath ?? undefined}
              >
                {m.program
                  ? m.program
                  : "Bound to the first program that answers on it"}
                {m.open > 0 ? ` · ${m.open} open` : ""}
              </span>
              {m.paused && (
                <div className="flex items-center justify-between gap-2 rounded-xl bg-muted px-3 py-2">
                  <span className="text-xs text-muted-foreground">
                    Paused: another program took this port, so nothing gets
                    through.
                  </span>
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={busy}
                    onClick={() => void act(() => backend.reshare(m.port))}
                  >
                    Share again
                  </Button>
                </div>
              )}
            </li>
          ))}
        </ul>
      )}
      <ShareSheet editing={editing} onClose={() => setEditing(null)} />
    </div>
  );
}

/** Share a port, or change who may reach one. */
function ShareSheet({
  editing,
  onClose,
}: {
  editing: MyPortView | "new" | null;
  onClose: () => void;
}) {
  const { backend } = usePorts();
  const devices = useTether((s) => s.devices);
  const others = devices.filter((d) => !d.isMe);
  const existing = editing && editing !== "new" ? editing : null;
  const [portText, setPortText] = useState("");
  const [label, setLabel] = useState("");
  const [to, setTo] = useState<string[]>([]);
  const [check, setCheck] = useState<PortCheck | null>(null);
  const [confirming, setConfirming] = useState(false);
  const [busy, act] = useAct();

  // Fresh each time it opens: every other device ticked for a new share.
  useEffect(() => {
    if (!editing) return;
    setPortText(existing ? String(existing.port) : "");
    setLabel(existing?.label ?? "");
    setTo(existing ? existing.to : others.map((d) => d.id));
    setConfirming(false);
  }, [editing]);

  const parsed = parsePort(portText);
  const port = "port" in parsed ? parsed.port : null;
  useEffect(() => {
    setCheck(null);
    setConfirming(false);
    if (port === null) return;
    let live = true;
    backend.check(port).then(
      (c) => live && setCheck(c),
      () => live && setCheck(null),
    );
    return () => {
      live = false;
    };
  }, [port, backend]);

  const toggle = (id: string) =>
    setTo((t) => (t.includes(id) ? t.filter((x) => x !== id) : [...t, id]));
  const control = check?.control ?? null;
  const share = async () => {
    if (port === null || to.length === 0) return;
    if (control && !confirming) {
      setConfirming(true);
      return;
    }
    if (
      await act(() =>
        backend.share(port, trimLabel(label) || null, to, !!control),
      )
    )
      onClose();
  };

  return (
    // A portal: the sheet opens from inside a card, and the cards are animated
    // (a transform), which would pin a fixed overlay to the card, under the
    // cards after it.
    createPortal(
      <Modal
        open={!!editing}
        onClose={onClose}
        title={existing ? `Port ${existing.port}` : "Share a port"}
        width={480}
      >
        {editing && (
          <div className="flex flex-col gap-5">
            <div className="flex gap-3">
              <label className="flex w-32 flex-col gap-1.5 text-[12px] text-subtle">
                Port
                <input
                  value={portText}
                  onChange={(e) => setPortText(e.target.value)}
                  placeholder="3000"
                  inputMode="numeric"
                  maxLength={5}
                  spellCheck={false}
                  disabled={busy || !!existing}
                  autoFocus={!existing}
                  aria-invalid={!!portText && port === null}
                  className="selectable h-9 rounded-xl border border-border bg-surface-2 px-3 font-mono text-[13px] text-foreground outline-none focus:border-border-hover disabled:opacity-60"
                />
              </label>
              <label className="flex min-w-0 flex-1 flex-col gap-1.5 text-[12px] text-subtle">
                Name (optional)
                <input
                  value={label}
                  onChange={(e) => setLabel(e.target.value)}
                  placeholder="Vite, API, Storybook…"
                  maxLength={64}
                  disabled={busy}
                  autoFocus={!!existing}
                  className="selectable h-9 rounded-xl border border-border bg-surface-2 px-3 text-[13px] text-foreground outline-none focus:border-border-hover"
                />
              </label>
            </div>
            {portText && "error" in parsed && (
              <p className="-mt-3 text-xs text-destructive" role="alert">
                {parsed.error}
              </p>
            )}

            <div>
              <SectionLabel>Who can reach it</SectionLabel>
              {others.length === 0 ? (
                <p className="rounded-xl bg-muted px-3.5 py-3 text-sm text-muted-foreground">
                  Pair another device first.
                </p>
              ) : (
                <ul className="flex flex-col gap-1.5">
                  {others.map((d) => {
                    const on = to.includes(d.id);
                    return (
                      <li key={d.id}>
                        <button
                          role="checkbox"
                          aria-checked={on}
                          onClick={() => toggle(d.id)}
                          disabled={busy}
                          className={cn(
                            "flex w-full items-center gap-3 rounded-2xl border px-4 py-2.5 text-left transition-colors",
                            on
                              ? "border-foreground/40 bg-muted"
                              : "border-border hover:bg-muted",
                          )}
                        >
                          <span
                            className={cn(
                              "flex size-4 shrink-0 items-center justify-center rounded-[5px] border",
                              on
                                ? "border-foreground bg-foreground text-background"
                                : "border-border-hover",
                            )}
                          >
                            {on && <Icon icon={icons.tick} size={12} />}
                          </span>
                          <span className="min-w-0 flex-1 truncate text-sm">
                            {d.name}
                          </span>
                          {d.connection === "offline" && (
                            <span className="text-xs text-subtle">offline</span>
                          )}
                        </button>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>

            {control && (
              <p
                className="rounded-xl border border-destructive/40 px-3.5 py-3 text-sm text-foreground"
                role="alert"
              >
                Port {port} is usually {control}. Anyone you share it with could
                control {thisComputer}. Share it only if you mean to.
              </p>
            )}

            <div className="flex items-center justify-between gap-3 border-t border-border pt-4">
              <p className="text-xs text-subtle">
                Only the devices you tick can reach it, and nothing on your
                network can. Stop sharing at any time.
              </p>
              <PrimaryAction
                icon={icons.link}
                onClick={share}
                disabled={
                  busy ||
                  port === null ||
                  (!!portText && !check?.shareable) ||
                  (to.length === 0 && !existing)
                }
              >
                {control && confirming
                  ? "Yes, share it"
                  : to.length === 0 && existing
                    ? "Stop sharing"
                    : "Share"}
              </PrimaryAction>
            </div>
          </div>
        )}
      </Modal>,
      document.body,
    )
  );
}

// --- Another device: "Ports shared with this PC" ---

function SharedWithHere({ d }: { d: Device }) {
  const { view, backend } = usePorts();
  const { toast } = useTether();
  const [busy, act] = useAct();
  const theirs = view.theirs.filter((t) => t.on === d.id);
  if (theirs.length === 0) return null;
  const offline = d.connection === "offline";

  const copy = async (address: string) => {
    try {
      await navigator.clipboard.writeText(address);
      toast(`Copied ${address}`);
    } catch (e) {
      toast("Could not copy", errorText(e));
    }
  };

  return (
    <div className="mt-5 border-t border-border pt-4">
      <p className="text-xs font-medium text-foreground">
        Ports shared with {thisComputer}
      </p>
      <ul className="mt-2 flex flex-col gap-2.5">
        {theirs.map((t) => {
          const address = localAddress(t);
          return (
            <li key={t.port} className="flex flex-col gap-1">
              <div className="flex items-center justify-between gap-2">
                <span className="min-w-0 truncate text-xs">
                  <span className="font-mono text-foreground">{t.port}</span>
                  {t.label && (
                    <span className="text-foreground"> · {t.label}</span>
                  )}
                </span>
                <span className="flex shrink-0 items-center gap-0.5">
                  {t.enabled && address && !offline && (
                    <>
                      <IconButton
                        icon={icons.external}
                        label="Open in browser"
                        disabled={busy}
                        onClick={() =>
                          void act(() => backend.open(t.on, t.port))
                        }
                      />
                      <IconButton
                        icon={icons.copy}
                        label="Copy address"
                        onClick={() => void copy(address)}
                      />
                    </>
                  )}
                  <Switch
                    label={`Open ${t.port} on ${thisComputer}`}
                    checked={t.enabled}
                    disabled={busy}
                    onChange={(on) =>
                      void act(() => backend.listen(t.on, t.port, on))
                    }
                  />
                </span>
              </div>
              <span className="text-[11.5px] text-subtle">
                {!t.enabled ? (
                  `Not opened on ${thisComputer}.`
                ) : offline ? (
                  `Opens when ${d.name} is online.`
                ) : address ? (
                  <>
                    <span className="font-mono text-muted-foreground">
                      {address}
                    </span>
                    {t.open > 0 ? ` · ${t.open} open` : ""}
                    {t.note
                      ? ` · ${t.note}`
                      : " · only programs you run can use it"}
                  </>
                ) : (
                  (t.note ?? "Opening…")
                )}
              </span>
            </li>
          );
        })}
      </ul>
    </div>
  );
}
