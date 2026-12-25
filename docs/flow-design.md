# Flow (F2): one keyboard and mouse for all your computers — design

Push the cursor off the right edge of the desktop's screen and it appears on the laptop's, and the keyboard follows it. Copy on one, paste on the other. Drag a file from the desktop's Explorer across the edge and drop it into a folder on the laptop. If the link drops or you touch the laptop's own touchpad, control is back where it belongs at once, with no key left stuck down. The goal is that it feels like one computer with two screens, even while a 10 GB file is copying between them.

This note fixes the design before code. Its threat model is at the end and moves into SECURITY.md when the feature ships. Flow is the most powerful capability in Tether (`input.control`): whoever controls the keyboard can do anything the user can. Everything below starts from that.

**Home (no new tab):** the **Devices** page gets **Arrange screens**: every device's monitors drawn to scale, dragged into place the way Windows' display settings work. Each device's card has a Flow switch and shows "Controlled from Desktop" while it is. A tray item turns Flow on and off, and a small on-screen indicator shows on any device being controlled.

## Decided (2026-12-24)

The owner asked for "the best of the best picks" and for the mouse to be seamless, so these were chosen for them; any can be overruled before the code that depends on it.

- **Switching:** move off a shared screen edge. A light **push-through** (keep moving into the edge for about 120 ms or 30 px) stops accidental crossings when you aim for a scrollbar or a maximised window's close button. **Corners never cross** (24 px), so Windows' corner targets keep working. Hotkeys too: Ctrl+Alt+Right/Left moves to the next device, and **Scroll Lock locks the cursor to the screen it is on** (for games and for presenting).
- **The keyboard follows the cursor.** Keys pressed before a crossing stay with the device they went down on (below), so nothing sticks.
- **Consent, on the controlled device:** the first time, "Desktop wants to use this PC's keyboard and mouse. It will be able to do anything you can do here." Allow once / Always allow Desktop / Don't allow. "Always" is a grant you can revoke from the device's card at any time. Off by default for every device.
- **Local input wins.** Touching the controlled device's own mouse, touchpad or keyboard pauses remote input there for one second. Pressing **Ctrl+Alt+Pause** on the controlled device ends the session and turns Flow off there until it is turned on again.
- **Losing the link ends control** within 250 ms: the controlled device releases every key and button Tether pressed, and the cursor returns to the controlling device's screen at the edge it left from.
- **The clipboard follows.** It already syncs; on a crossing, a pending copy is sent before the cursor arrives, so the first paste on the other side is never stale.
- **Drag and drop files across screens** (milestone 6), carried by Drop's shelf and chunks.
- **Windows ↔ Windows first** (the owner's two machines); macOS and Linux follow and stay marked unverified until run on real machines (ROADMAP: "Decisions to make along the way").

## What has to be true

1. **Nothing is typed without the affected device's consent.** A device injects input only from a peer holding a grant it signed itself, in force now, during a session it accepted. No other device can forge that grant.
2. **No stuck keys, ever.** Every key or button Tether presses down on a device is released on that same device, whatever happens: crossings, lost packets, a dropped link, a crash of the controlling daemon, the user taking over locally. A key-up is never sent for a key Tether did not press.
3. **One owner of the cursor.** At any moment the keyboard and mouse drive exactly one device, and both devices agree which. Racing crossings cannot leave input going to two devices or to none.
4. **The user can always take back control locally,** without the controlling device's cooperation.
5. **Input is never behind a file.** Pointer and key latency stay within budget during the largest Drop or Drive transfer. Target on a LAN: added latency p50 under 5 ms, p99 under 16 ms (one frame at 60 Hz).
6. **Keystrokes are never stored.** Captured input goes only to the device being controlled, is never logged, written to disk or kept after it is injected; while the cursor is local, the hook only looks for Flow's own hotkeys and edge.

## The model

### In the log: grants and screen layout

```
Capability::InputControl                                   // joins TasksRun, PortsConnect, FilesRead
OpKind::Grant { to, cap: InputControl, allowed }          // "Always allow Desktop", signed by the controlled device
OpKind::Desk  { screens: [Screen], links: [EdgeLink] }    // this device's monitors and where it placed its neighbours; latest per author
Screen   { id, px: (w, h), mm: (w, h), dpi_scale, primary }
EdgeLink { from: (screen, edge, span), to: (device, screen, edge, span) }
```

- **The arrangement is per device, agreed by both sides:** each device signs where *its* edges lead, and a crossing happens only where both devices' `Desk` entries agree on the link. A compromised device cannot redirect your cursor to a device you did not place, and a stale layout cannot send it off a screen that no longer exists.
- Monitors change (the laptop docks, a lid closes): the new layout is signed, and links to screens that vanished are ignored until the user arranges again. The Devices page shows the mismatch.
- "Allow once" is not in the log: it is session state on the controlled device, gone when the session ends.

### Outside the log: sessions on their own connection

- **A dedicated QUIC connection, ALPN `tether-input/1`**, as the bridge has its own: its congestion window and flow control are not shared with Drop's or Drive's transfers, so a full pipe of chunks cannot queue a mouse move. Measured, not assumed (the bridge's measurement showed the main connection held a request for over 3 s behind stalled streams).
- **Pointer motion travels as unreliable datagrams** carrying the **absolute** position on the target screen and a sequence number. A lost or reordered move is simply superseded by the next one (latest wins), with no retransmission delaying it. Absolute positions mean a loss can never leave the cursor drifting.
- **Keys, buttons and wheel travel on one reliable, ordered stream.** These are tiny and must never be lost or reordered: a lost key-up is a stuck key. Each event carries a sequence number; the stream stays open for the whole session.
- **Session handshake:** `Enter { session, seq, screen, at, keys_held }` → the controlled device checks the grant (or asks) and answers `Accept` or `Refuse`. Then events flow. `Leave { session }` ends the session, and so does silence: a heartbeat every 50 ms, with 250 ms of nothing counting as gone. Session ids are random; events of an ended session are dropped.

### The key-state machine (`tether-core::flow`, pure)

- Tracks, per device, every key and button Tether has pressed there. Rule: **a key belongs to the device where it went down.** Its key-up goes to that device even if the cursor has crossed since: hold Shift on the desktop, cross, let go, and the desktop gets the Shift-up.
- **Modifiers held during a crossing** (Ctrl, Shift, Alt, Win) are also pressed on the new device, so Ctrl-click right after crossing works. On release, each device gets its own key-up.
- On a session end for any reason, the controlled device releases everything in its own pressed set: it does not depend on the controlling device sending key-ups.
- **No crossing while a mouse button is held**, unless the button is dragging files (cross-device drag, below). A text selection or window drag stops at the edge instead of leaking a held button into another machine.
- Property-tested over random event sequences with crossings, drops and local takeovers: every injected down has exactly one up on the same device, and no up without a down.

### Geometry (`tether-core::flow::desk`, pure)

- All screens are placed on one **desk** in physical millimetres (from each monitor's reported size, falling back to its DPI). A crossing maps the exit point to the entry point **proportionally along the shared stretch of edge**, so a 27-inch monitor beside a 14-inch laptop lines up the way they stand on the desk, and gaps and offsets behave.
- **Speed matches across screens:** while the cursor is on another device, the controlling device turns raw mouse counts into movement using its own pointer-speed curve (Windows' setting, applied in core), scaled by the target screen's physical size, so moving the mouse 1 cm moves the cursor the same distance on every screen.
- Property tests: every point on a linked edge maps into a valid screen; going there and back returns within a pixel; no point maps into a corner dead zone or off every screen.

## On the controlling device (input capture, `tether-os::input`)

- **Hooks on a dedicated high-priority thread:** `WH_MOUSE_LL` and `WH_KEYBOARD_LL`, each callback doing nothing but pushing to a lock-free queue and returning within microseconds. Windows silently removes a low-level hook whose callback exceeds `LowLevelHooksTimeout`; the hook thread checks it is still installed and reinstalls it, and the self-test measures callback time.
- **While the cursor is local,** hooks pass every event through untouched and only watch the edge and the hotkeys.
- **While the cursor is remote,** the local cursor is parked and hidden, hooks swallow input, and motion is read as raw counts (Raw Input `WM_INPUT`) rather than screen coordinates, so the local screen's edges cannot clip it. Events injected by other software (`LLMHF_INJECTED`) are not forwarded.
- **No timer waits on the hot path.** Datagrams are sent as each event arrives. Coalescing for 1000 Hz mice merges motion only when the previous send has not left yet, never by sleeping: the bridge's measurement found that a zero-length tokio sleep costs about 10 ms on Windows (clock tick).

## On the controlled device (injection)

- `SendInput` with scan codes (`KEYEVENTF_SCANCODE`), so the **controlled device's own keyboard layout and input method apply**: a key is a physical key, and typing in Japanese IME or on a French layout works as if typed there. Mouse moves as absolute positions across the virtual desktop; wheel as high-resolution deltas, horizontal too; buttons 4 and 5.
- **Local input wins:** the injection thread watches for physical input (events without the injected flag). Remote input then pauses for one second, and the controlling device is told, so its cursor waits at the edge.
- **What cannot be injected, and is said plainly:** the secure desktop (Ctrl+Alt+Del, the sign-in screen, UAC prompts) and windows of programs running as administrator (Windows' UIPI). When the target is locked or on the secure desktop, the session is refused with "Laptop is locked", and the cursor stays home. An elevated helper that could reach admin windows is a later decision, with its own threat model.
- **The indicator:** while controlled, a thin border around the screen and a small badge "Controlled from Desktop · Ctrl+Alt+Pause to stop", drawn by an always-on-top, click-through Tether window.

## Feature list

Everything below is in scope; the milestone that brings each one is in brackets.

**Seamless movement**
- Cross at any shared edge, any number of monitors per device, three or more devices in a row or around a desk. [3, 5]
- Arrange screens by dragging them to scale on the Devices page; Tether suggests a layout from where the devices report their monitors. [4]
- Push-through, corner dead zones, and a short "where is my cursor" ring on arrival. [3, 4]
- Same cursor speed on every screen, whatever its size or scaling. [1, 3]
- Hotkeys to jump between devices, and Scroll Lock to lock to a screen. [3]
- Wakes the other screen as the cursor arrives; refuses calmly (a toast, the cursor stays) if the other device is locked or asleep. [3]

**Keyboard**
- Physical keys on the other device's own layout and input method. [2, 3]
- No stuck keys: keys belong to the device they went down on; modifiers carry across; everything released on any loss. [1, 3]
- Media and volume keys go to the device the cursor is on, or optionally always to one device. [5]

**Everything follows you**
- Clipboard ready before you arrive. [3]
- **Drag files across screens:** drag from Explorer on the desktop, cross, drop into Explorer (or any app) on the laptop. The transfer starts the moment the drag crosses, through Drop's chunks; the drop target gets the files as they arrive. [6]
- Notifications go to the device you are using (the one with the cursor) instead of every device. [6]
- Lock one, lock both (optional): locking the device you are using locks the others you control. [6]

**Games and full-screen apps**
- Scroll Lock (or a game holding the cursor) keeps it on that screen; relative mouse movement for games that hide the cursor. [5]

**Safety you can see**
- Consent on the controlled device, once or always; revoke from its card. [3, 4]
- The indicator on any controlled screen; a session history on the device's card ("Controlled from Desktop, 14:02 to 14:40"). [4]
- Local input wins; Ctrl+Alt+Pause on the controlled device stops everything. [3]
- Control ends within 250 ms of a dropped link. [3]

**Measured**
- Added latency p50 and p99, idle and during a 10 GB Drop transfer, shown in Sync details and published in the README with hardware and method. [5]

## Platforms

- **Windows (first):** low-level hooks, Raw Input, `SendInput`, `ClipCursor`, monitor and DPI enumeration (`EnumDisplayMonitors`, `GetDpiForMonitor`, EDID physical size), session lock state (`WTSRegisterSessionNotification`). All `unsafe` FFI in `tether-os`.
- **macOS:** a `CGEventTap` for capture and `CGEventPost` for injection, both behind the Accessibility and Input Monitoring permissions, which the app explains before asking. Compiled; unverified.
- **Linux:** X11 with XInput2 for capture and XTest for injection; Wayland through the InputCapture and RemoteDesktop portals (`libei`), which ask the user themselves. Compiled; unverified.
- Where a platform cannot capture or inject, Flow says so on that device's card and the device cannot be controlled or control (fail closed).

## Limits

| | |
| --- | --- |
| Pointer datagrams | at most 1,000 a second received per session; extras dropped |
| Key and button events | at most 200 a second per session; a burst beyond it ends the session (no human types that fast) |
| Keys held | at most 32 at once per device; more is refused |
| Session | one controlling device at a time per controlled device; heartbeats every 50 ms, gone after 250 ms |
| Desk | 16 screens per device, 64 edge links per device |
| Consent prompt | expires after 30 s as "Don't allow" |

## Simulator invariants

A Flow model in `tether-sim`. Devices hold arrangements, cross edges at random moments (two crossing towards each other at once included), press and release keys with crossings in between, lose datagrams, lose the link, crash and restart, and take over locally. The adversary sends input without a grant, after a revoke, in an ended session, with a replayed session id, and sends layouts that try to redirect a crossing.

- **No stuck keys:** at the end of every run, and at every session end, every device's injected set is empty; no device ever receives an up for a key Tether did not press there.
- **Consent:** no device ever injects an event without a grant it signed, or an "allow once" it gave, in force at that moment.
- **One owner:** at every step at most one device is injecting; after quiet, the devices agree on the owner.
- **Agreed links only:** a crossing happens only along a link both devices' layouts contain.

## Measurements

- **On one machine (milestones 1 to 3):** the pipeline from a synthetic event at the controlling daemon to the injector's call on the controlled daemon, over loopback, p50 and p99, idle and beside a large Drop transfer between the same two daemons. Hook callback time and `SendInput` time on this PC.
- **Between the two machines (milestone 5, needs the laptop):** end-to-end added latency from the hook on the desktop to the injection on the laptop. The clocks are aligned by an NTP-style four-timestamp exchange on the input connection, keeping the lowest-RTT samples. Idle, during a 10 GB Drop transfer, on Wi-Fi and on wired, with hardware and method stated. Also: crossing time (edge to cursor visible), and how often a push-through stops an unwanted crossing.

## Build order

1. **Core (one machine):** `Capability::InputControl`, `OpKind::Desk`, the key-state machine, desk geometry and pointer-speed mapping, session messages and their limits; the simulator Flow model and invariants, with mutation checks; property tests.
2. **`tether-os::input` (one machine):** Windows capture (hooks on their own thread, Raw Input), injection with scan codes, cursor park and hide, monitor and DPI enumeration, lock-state detection, a self-test that injects into its own session and sees its hook report the injected flag. macOS and Linux compiled, failing closed.
3. **Daemon (one machine, then two):** the `tether-input/1` connection, sessions, consent prompt through the app, local-input-wins, release on loss; end-to-end tests with two daemons and a recording injector (synthetic events, stuck-key safety under killed connections and daemons); the one-machine pipeline measurement.
4. **App:** Arrange screens on the Devices page, the consent prompt (main window only), the indicator window, the tray switch, session history, hotkey settings.
5. **The two machines (needs the laptop, CLAUDE.md):** real crossings, push-through and speed tuning, latency measured idle and during a transfer, games mode, media keys.
6. **Everything follows you:** cross-device drag and drop through Drop, notifications to the active device, lock one lock both.

Milestones 1 to 4 do not need the laptop, so the day the laptop is beside the desktop is spent on measuring and tuning, not on building.

### As built: milestone 1 (2026-12-24)

- `tether_core::flow::desk`: `Screen`, `Span`, `Side`, `EdgeLink`, `Desk` (16 screens, 64 links, spans clear of the 24 px corners, links into the opposite edge, no two links on one stretch of an edge); `Links::agreed` keeps a link only when the other device's desk holds its exact mirror and both screens exist; `cross` maps the exit point proportionally onto the other span; `arrives` is the controlled device's own check; `jump` for the hotkeys; `Push` (30 px or 120 ms); `Mover` turns mouse counts into target pixels with Windows' speed table (1 to 20, without "Enhance pointer precision", which is tuned on the two machines) and the screens' physical sizes, keeping fractions. Property tests: every point on a link lands on the other screen, inside the span (never in a corner) and comes back within one pixel of the coarser side; the mapping stays inside the target span; a hand movement covers the same millimetres on a 27" and a 14" screen.
- `flow::keys`: `Keys` (a key belongs to the device it went down on; auto-repeat only there; modifiers carried to a controlled device; no crossing with a button held; `lost` forgets a device; at most 32 held) and `Pressed` (the controlled side: never a release for a key not pressed). **A change from the note above:** modifiers are not carried back onto the controlling device itself, so the controlling daemon never presses keys on its own machine and its crash cannot leave one down. Property test over random presses, crossings and lost sessions: every press has exactly one release on the same device, none without a press, nothing held at the end.
- `flow::session`: the messages (`Enter` with the arrival point, edge and carried modifiers, `Accept`, `Refuse`, `Leave`, `Heartbeat`, `Pointer`, `Input`, `Wheel`; 256 bytes, exact decoding, carried keys must be modifiers) and `Controlled`, the controlled device's state machine: off by default; refuses when off, locked, paused after local input, busy (another controller heard within 250 ms, or its own cursor away), without a grant or "allow once" (good for one session, 30 s), off a link both placed, or with **a session id seen before** (added: a replayed `Enter` cannot restart a session); checks the grant on every event (withdrawal ends the session); **a closed connection ends the session** (`disconnected`, added: found by simulator seeds 2353, 4284 and 8448, where the key-up was the last message on a stream when the link dropped, and only datagrams, which carry no stream sequence, followed, so the controlled device never saw the gap and kept Shift down); stream order (a gap ends it), 200 inputs a second (more ends it), 1,000 pointer moves a second (extras dropped, latest wins); echoes heartbeats so the controlling side notices a dead link; every end releases everything it pressed. `OpKind::Desk` and `Capability::InputControl` are in the log; `OpLog::desks()` takes each active member's latest.
- Simulator (`tether-sim/src/flow.rs`): four devices in a row sign desks (sometimes stale, sometimes with a link no one mirrors), grant and withdraw (also mid-session), switch Flow, answer "allow once", lock, press Ctrl+Alt+Pause; users type, click, move and cross (push-through, hotkeys, races towards each other, a second user trying to take over), controllers crash, links drop and partitions cut sessions. The adversary replays messages, types into others' sessions, misbehaves in its own (key-ups for keys never pressed) and asks to enter from anywhere. Judged at every step: consent from what the device itself signed or answered; what Tether holds down always equals what its session pressed (so every end releases all); no release without a press; no device controlled while its own cursor is away; a session starts only along a link both devices' own latest desks hold; no session id accepted twice; no takeover while the controller is still heard. At the end: nothing held anywhere, and both sides agree on every session.
- Mutation checks, 300 seeds each, all caught: consent ignored at `Enter` (69 seeds failed), no release on end (115), a release without a press (28), two controllers at once (19), links ignored (295), withdrawal ignored mid-session (27), replayed session ids accepted (31), controlled while its own cursor is away (61), a key-up sent to where the cursor is instead of where the key went down (7), a closed connection leaving its session running (1 of 1,000 seeds, caught by the takeover check rather than a stuck key: weak).
- For milestone 3 (the daemon): if the controlled daemon itself crashes, keys it pressed stay down in the operating system. On start, it must release what it may have pressed (its own record, or modifiers and buttons that are down logically but not physically). Not modelled yet.

## Out of scope for the first version

Controlling another person's computer (that is remote support, not Flow); viewing another screen (screen sharing); controlling a device over the internet (P5); forwarding touchpad gestures as gestures (they arrive as wheel and clicks); injecting into the secure desktop.

## Threat model

```
Feature: Flow (F2): one device's keyboard and mouse drive another device's while the cursor
  is on its screen. Capture and injection in tether-os input; sessions on a dedicated QUIC
  connection (ALPN tether-input/1); pointer motion as datagrams, keys and buttons on a
  reliable stream; tether-core flow (key-state machine, desk geometry); the Devices page
  (Arrange screens, consent, indicator).
Capability it needs: input.control, granted by the controlled device to a controlling
  device, off by default; "Allow once" per session or "Always allow" as a signed grant;
  revocable from the controlled device's card.
What an attacker gains if it is abused: everything the user can do on the controlled
  device: run programs, read and send files, change Tether's own settings (pair a new
  device, grant capabilities) through the UI. Input control is full control.
Who could abuse it: a compromised member that was granted input.control (types at will
  during a session it can start); a compromised member without a grant (tries to inject
  anyway, replays a session, redirects crossings with a forged layout); malware on the
  controlling device (sees what the hook sees, as any keylogger on that device could);
  someone on the network (gets nothing: rule 1).
Mitigations:
  - Off by default; consent on the controlled device that says plainly what it allows;
    a grant only the controlled device can sign; checked at every session start and
    re-checked on every log change (a revoke ends a session at once).
  - The indicator on every controlled screen; local input wins; Ctrl+Alt+Pause on the
    controlled device ends the session and turns Flow off there; control ends within
    250 ms of silence, releasing every key Tether pressed (no stuck keys).
  - Crossings only along links both devices signed; sessions with random ids; events of
    ended sessions dropped; rate limits that end a session on inhuman bursts.
  - Keystrokes never logged or stored; while the cursor is local, hooks look only for
    Flow's edge and hotkeys; events injected by other software are not forwarded.
  - Nothing is injected into a locked session or the secure desktop.
Limits: see "Limits" above.
Test or invariant proving the main property: the simulator Flow model (no injection
  without the controlled device's own consent in force; no stuck keys under crossings,
  loss, crashes and takeovers; one owner; agreed links only), with mutation checks;
  property tests on the key-state machine and geometry; end-to-end tests with two daemons
  and a recording injector (a peer without a grant injects nothing; a killed controlling
  daemon leaves no key down; a revoke ends a session).
Residual risk the user should know about: a device you allowed can do anything you could
  do on this one while it is controlling it, including approving things in Tether; an
  "Always allow" lasts until you revoke it; on the controlling device, Tether's hook sees
  every keystroke you type while the cursor is on another screen, as that device's own
  programs could; admin windows and the sign-in screen cannot be controlled (by design,
  until a later helper).
```
