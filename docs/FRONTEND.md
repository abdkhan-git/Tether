# Tether frontend

The desktop UI lives in [`app/`](../app): React 19 + TypeScript + Tailwind v4 + Motion, in a Tauri 2 shell (`app/src-tauri`, the `tether-app` crate). Inside the app it shows live data from `tetherd`; in a plain browser it runs against preview data, so the design can be worked on without a daemon.

```sh
cd app
npm install
npm run app        # the desktop app (builds tetherd first), against the daemon
npm run dev        # the browser preview at http://localhost:1420, sample data
npm test           # unit tests (Vitest)
npm run build      # typecheck + tests + production build of the page
npm run app:build  # release app and installer (stages tetherd beside it)
```

The app talks to the daemon for the `default` profile. Pass another with `npx tauri dev -- -- --profile left` (the second `--` hands the rest to the app), matching `tetherd --profile` and `tether --profile`. The first dev launch takes a while: Vite pre-bundles dependencies once.

## Design language

A calm, professional desktop app in the spirit of Apple's own software, and at home on Windows, where the owner works.

| Aspect | Decision |
| --- | --- |
| Palette | Neutral graphite (`#0f0f11` dark, `#f5f5f7` light). Colour is a signal, never decoration: system green means connected, live or done; red means destructive. Selection, hover and primary buttons are neutral. No gold, no purple or blue. |
| Depth | Surfaces step up from background to surface to glass, separated by hairlines, with a faint neutral sheen at the top of the window. Cards catch a barely visible neutral highlight under the cursor. |
| Type | Geist throughout (semibold, tight tracking for titles and figures, like SF Pro Display), IBM Plex Mono for code, IDs and speeds. |
| Navigation | A floating glass pill bar across the top (React Bits `PillNav`). There is no sidebar. |
| Pages | A small grey eyebrow, a bold title, a one-line subtitle, at most one primary action (an inverted pill). |
| Code | Syntax colours follow Xcode's default themes (light and dark), defined as `--syn-*` tokens. |
| Icons | Hugeicons (`@hugeicons/core-free-icons`), 1.5 px stroke, all named in `components/Icon.tsx`. |
| Motion | Springs everywhere (around `duration: 0.5, bounce: 0.15`). Pages cross-fade with a slight blur; lists animate by layout; selection highlights glide. Respects `prefers-reduced-motion`. |

Tokens are in `app/src/index.css`. Libraries that need hex values (shaders, contrast maths) read them from `palette` in `app/src/components/ui.tsx`; keep the two in step.

## Platform awareness

`app/src/lib/platform.ts` detects the OS and the UI follows it:

- **Search:** a field in the title bar that opens a results flyout below it, as in Windows 11. It is focused with `Ctrl+F` (`⌘F` on a Mac) or `/`. There is no Mac-style command palette.
- **Wording:** "Copy to this PC", "Show in File Explorer"; on macOS, "this Mac" and "Finder".
- **Notifications:** bottom-right, where Windows shows its own.
- **This device:** its icon and default name follow the detected OS. Other devices report their OS in their heartbeats (Pulse), so their icons follow it once they have been heard from; until then a neutral computer icon and "Paired device".

User-agent sniffing is enough for this device inside the app too (WebView2 reports Windows, WKWebView macOS).

## Content-aware clipboard

The clipboard does not just store text: it works out what the text *is* and shows it accordingly. The engine lives in `app/src/lib/content/` and is pure TypeScript with unit tests (`content.test.ts`), so it can later move into the Rust core if the daemon needs it.

| Detected | Shown as | Extras |
| --- | --- | --- |
| JSON | Pretty-printed, syntax-highlighted, line numbers | Shape summary (keys, depth, size); formatted / original toggle |
| Code (18 languages) | Highlighted in the detected language | Real formatting for JS, TS, CSS, Markdown, YAML (Prettier) and SQL (sql-formatter); other languages get their indentation repaired, including the "copied from mid-line" case |
| Link | Title for known sites (GitHub PRs, issues, files; YouTube), query parameters | Trackers (`utm_*`, `fbclid`, `gclid`, ...) flagged; copy without trackers |
| Colour | Swatch | HEX, RGB, HSL conversions; WCAG contrast on white and black |
| Date / timestamp | Local time and relative time | Unix seconds, milliseconds, ISO 8601, UTC |
| Table (CSV, TSV, spreadsheet copy) | A real table | Copy as Markdown or JSON |
| File path | Breadcrumb | Show in File Explorer / Finder; Windows ⇄ WSL path conversion |
| JWT | Decoded header and payload | Expiry status; always kept on this device |
| Secrets (AWS, GitHub, OpenAI, Anthropic, Stripe, Slack, Google keys, private keys, connection strings with passwords, password-like tokens) | Masked until revealed | Automatically marked sensitive, so they never sync |
| Arithmetic | The answer | Copy result |
| UUID, email | Clean value | Case and format variants; write an email |
| Plain text | Readable text | Join lines broken mid-sentence (PDF copies); case conversions; word count |

Detection order and rules are in `detect.ts`; language rules are in `language.ts`. Heuristics run first, with highlight.js auto-detection as a fallback only for text that looks like code. Formatters are loaded lazily, so they cost nothing until that language is copied. Results are cached per clip.

## Component libraries

Polished interaction components are vendored from React Bits and Magic UI into `app/src/components/rb` and `app/src/components/magic`. See [VENDORED.md](../app/src/components/VENDORED.md) for what each one does, where it came from and its licence. React Bits is MIT + Commons Clause: fine to ship inside Tether, not to resell on its own.

Pages use the wrappers in `components/ui.tsx` (`Card`, `PrimaryAction`, `IconButton`, `Segmented`, `Switch`, `Figure`, ...) rather than the vendored files directly, so the look stays consistent and the vendored code can be refreshed from upstream.

## Adding a feature (module)

**First decide where it lives.** Most features belong on a page that exists (Pulse on Devices, the shelf in Files, Handoff in Workspaces) and are built as a section or panel of it, not a module of their own: the top navigation must not grow a tab per feature (owner, 2026-11-26). A new module is for a separate activity, like Notes.

Tether is a set of modules on one synced core. The top navigation, the search flyout and the Modules page are all generated from a registry, so a new module touches three places:

1. **Operation type.** Add the variant to `OpKind` in `crates/tether-core/src/op.rs`, with its merge rule, and extend the simulator's invariants (CLAUDE.md: every sync change keeps the simulator green).
2. **Module file.** Create `app/src/modules/<name>.tsx` exporting a `TetherModule`:

   ```tsx
   export const vaultModule: TetherModule = {
     id: "vault",
     label: "Vault",
     icon: icons.key,               // from components/Icon.tsx
     group: "Sync",
     summary: "One line for the Modules page and search.",
     status: "preview",             // stable | preview | planned
     view: VaultView,               // starts with <PageHeader eyebrow title subtitle />
     commands: () => [...],         // optional search-flyout actions
   };
   ```

3. **Registry.** Add it to `liveModules` in `app/src/modules/registry.ts`, and delete its entry from `planned.ts` if it was listed there.

Users can turn any non-core module off from the Modules page (the grid button in the title bar); the choice is stored locally.

### Notes (`app/src/modules/notes`, `app/src/lib/notes`)

- **Editor:** a plain textarea driven by a `NoteSession` (`lib/notes/session.ts`), which batches typing (150 ms), keeps one edit in flight, carries incoming changes over what is unsent, and undoes only what was typed here (Ctrl+Z, Ctrl+Y). No DOM in the session: it is unit-tested against a stand-in daemon (`fake-daemon.ts`) with lag, lost answers, restarts and an input method. Deltas (`delta.ts`) mirror the Rust ones and are checked against cases the Rust tests generate.
- **Keys:** Enter continues a list or checklist (an empty item ends it), Tab and Shift+Tab indent, Ctrl+B and Ctrl+I wrap the selection, Ctrl+Enter ticks the checklist item under the caret.
- **Views:** Write, Read (Markdown from `lib/notes/markdown.ts`, rendered as React elements, never HTML; checkboxes tick the source; links go through `open_link`) and History (revisions by device, any version shown with who wrote it, restore as a new change).
- **Who wrote what:** a tint layer under the textarea (`.note-stack` in `index.css`), off until asked for. Tints `--author-0..5`: this device is a neutral grey, others muted teal, clay, rose, moss and stone (no green, red, blue, purple or gold).
- **Hidden characters** from other devices (escape codes, direction overrides, a lone carriage return) are shown as visible stand-ins of the same length (`visible()` in session.ts), so the textarea and the note line up one to one.
- **Secrets:** when the daemon finds a key or token in an edit, the page asks "Take it out" / "Keep it in the note" before anything is recorded.
- **Scratchpad:** a third window (label `scratchpad`, `app/src/scratchpad/`), Alt+Shift+N or the tray, floating and frameless, Esc puts it away. In the browser preview, `?scratchpad`.
- **Preview:** `data/notes.ts` holds sample notes in the browser, and another "device" types into one every few seconds, so merging and tints can be seen without the app.

### Planned modules

`app/src/modules/planned.ts` lists features that are designed but not built, in the order agreed in ROADMAP.md (Pulse, Compute, Drive, Rules, Timeline, then Vault and Spaces; Notes is built). Each needs its own threat model before it is built. Drop (the shared shelf) is the Files page (it replaced Transfers); Handoff grows out of Workspaces and is shown under "Coming" inside the app.

## Data layer

`app/src/data/store.ts` is a zustand store of devices, clips, workspaces and log operations (the shelf and notes have stores of their own, `shelf.ts` and `notes.ts`), plus a `Backend`: what the UI asks of whoever holds the data (revoke, pause, pair, join, pin, delete, older history, open a link, open at sign-in).

- **In the desktop app** (`main.tsx` checks `inDesktopApp`), `live.ts` swaps in the daemon backend. `daemon.ts` is the typed bridge: one function per Tauri command, and listeners for `tether://event` (new copies, device changes, pause) and `tether://link` (whether the daemon can be reached). `map.ts` turns daemon shapes into UI shapes and is unit-tested. Round trips are re-read every 3 s while the window is visible.
- **In a browser**, the preview backend and `startMockDaemon()` simulate peers copying text, transfer progress and latency jitter.

Modules carry `daemon: true` when the daemon implements what they show (Overview, Clipboard, Notes, Devices). Diagnostics is no longer a module: it is the "Sync details" section at the bottom of Devices.

### Files: the shared shelf (`app/src/modules/files.tsx`, `app/src/data/shelf.ts`)

- **What it shows:** files and folders, then text and links, newest first, each with who put it there, when, and when it leaves (or "pinned"). Files show Save once they are here (then "Show in File Explorer"), Get when they are not (bigger than 64 MB, or never fetched), a progress bar with speed while fetching, "Waiting for a device…" or the reason it stopped. Text has Copy, links Open and Copy. Pin and remove on every item.
- **Adding:** "Add files" and "Add a folder" open the native dialog from Rust (`rfd`); files dropped anywhere on the main window are handled by Tauri's native drop in Rust (`shelf::add_paths`) and the page only hears their names (`tether://drop`: over, leave, adding, added, failed). Dragging files over the window switches to Files. Text goes in the field at the top. The page never sees a path and has no file-system access; there is no command that adds a file by path.
- **Preview without saving:** click a file or folder and a split view opens beside the list (Esc or × closes it). A folder lists its files, and any of them can be opened; text and code go through the clipboard's content engine (`Preview` from `clipboard/previews`, first 64 KB; plain text beyond); PNG, JPEG, GIF, WebP and BMP up to 25 MB are shown as images. The type comes from the first bytes (`imageType`, `isText` in `shelf.ts`, mirrored in Rust). Only what is shown is fetched (`shelf_preview` in Rust, over the daemon's `ShelfEntries` and `ShelfRead`). In the browser preview, picked files are read locally the same way.
- **Saving:** to Downloads\Tether, marked as downloaded; the command returns only the name used. "Show in File Explorer" works for items this window saved in this run, by the path Rust remembered (local paths only, never a network path).
- **Floating shelf:** a fourth window (label `shelf`, `app/src/shelfwin/`), Alt+Shift+D, the tray's "Shelf" or the button on Files; frameless, on top, Esc puts it away. A compact list with one action per item (Save, Show, Get, Copy), a text field, Add files, and a preview when an item is clicked. It takes file drops (handled in Rust). Its capability (`capabilities/shelf.json`) leaves out removing and pinning. In the browser preview, `?shelf`.
- **Drag out:** a file or folder that is all here can be dragged from its row (Files or the floating shelf) into File Explorer, the desktop or another app. The page names the item; Rust stages it in %TEMP%\Tether-drag (Mark of the Web) when the mouse goes down on the row (`shelf_drag_prepare`), and starts the native drag (the `drag` crate) only while the button is still held (`tether_os::pointer`); otherwise the page hears "Hold the mouse button down while dragging it out." In the browser preview, picked files drag out through Chrome's DownloadURL.
- **Progress:** `shelfProgress` events update a per-item record between list refreshes (`haveOf` takes the freshest); `shelfChanged` refreshes the list.
- **Preview:** sample items in the browser, one fetching; drops in the browser preview use the page's own drop handler, as the app's do not reach the page.

### Compute: jobs on your devices (`app/src/components/Compute.tsx`, `app/src/data/jobs.ts`)

No page of its own (no tab per feature). Design and threat model: docs/compute-design.md, SECURITY.md ("Compute").

- **Files:** each file and folder row has a CPU button ("Run a job on it…") that opens the Run sheet: job type (Archive, Images, Video, Transcribe), preset (ZIP or tar.zst; JPEG, PNG or WebP at 1920, 3840 or original size; MP4 1080p, MP4 720p, H.265 or audio only; text, SRT or WebVTT), and the devices that could run it, best first, from the daemon's picker. A device that would ask its owner first, or is on a low battery, says so; it is never hidden. A **Jobs** section under the shelf lists jobs asked for here or running here, with progress (from `jobProgress` events between refreshes), Cancel, the reason a job failed or was refused, and Allow once / Deny for a request waiting here.
- **The prompt:** when another device asks to run a job here, a dialog in the main window (mounted once in `App.tsx`) names the device, the job, the preset and the item, says what the sandbox blocks, and offers "Always allow <device> for <type>", "Allow once" and "Deny". Closing it is not an answer: the job waits in Jobs and is refused after 10 minutes. When the window is not in front, Rust shows a notification naming the device and job type only, never the file.
- **Devices:** this device's card has "Jobs for your other devices" (a switch per job type, greyed with "needs ffmpeg" or "needs whisper" until its tools are on; nothing if this system has no sandbox), a row per tool with its version and size, "Find it" (ffmpeg) and "Choose…" (the native dialog, opened in Rust: `tool_find`, `tool_pick`, main window only), and each "always allow" in force here with a Revoke button. Other devices' cards say which job types they run, how many jobs are under way there, and whether you may run some there without asking.
- **Names:** presets and job types travel as the core's names (`zip`, `jpeg:1920`, `archive`), the same the CLI uses.
- **Preview:** sample jobs in the browser; one runs, and after 12 s another device asks to run one here, so the prompt can be seen without the app.

### Localhost bridge: shared ports (`app/src/components/Ports.tsx`, `app/src/data/ports.ts`)

No page of its own (no tab per feature): it lives on the Devices cards. Design and threat model: docs/bridge-design.md, SECURITY.md ("Localhost bridge").

- **This device's card:** "Shared ports", with "Share a port…" (the share sheet: port, optional name, the devices, all ticked by default; for a port that gives control of the machine, the reason and a second "Yes, share it"). Each share shows who can reach it, the program it is bound to (full path on hover) and how many connections are open, with Change and Stop. A paused share (another program took the port) says so, with "Share again". If the bridge cannot run here, the card says why.
- **Every other device's card:** "Ports shared with this PC": the local address (`localhost:5173`, or another number with the reason when that one is taken here), Open in browser (Rust builds the address from the share; the page never sends a URL), Copy address, and a switch to stop opening it here.
- **The sheet is rendered through a portal** (`createPortal` to `document.body`): it opens from inside a card, and the cards' motion transform would pin a fixed overlay to the card.
- **Names and checks:** `parsePort` and `trimLabel` mirror the core's rules; `controlPort` mirrors the core's list for the browser preview, and a test reads `crates/tether-core/src/bridge.rs` and compares every port from 0 to 65535.
- **Preview:** two sample shares here (one paused) and two from the MacBook (one on another number), so the cards can be designed without the app.

### Devices and Pulse (`app/src/modules/devices/`)

Each card shows the device's health (CPU, memory, storage as thin neutral bars that turn red only for a problem: CPU at 95 % or more, low storage), uptime, battery, OS, a round-trip sparkline, and a note when its heartbeats go quiet ("Quieter than usual", "Not responding"). An offline device that has reported an adapter address gets a Wake button. While the page is open it calls `watch_devices` every 4 s, so every device samples every 2 s; otherwise every 30 s. "Sync details" (folded away) holds the version vectors and the operation log that were the Diagnostics page. Inside the app the others (Workspaces) are listed under "Coming" on the Modules page instead of showing sample data. Pin and "Delete everywhere" go through the daemon (signed operations merged on every device; see SECURITY.md, "Pins and deletes"). "Keep on this device" for an item already synced and "push to one device" are preview-only and hidden in the app.

### The desktop shell (`app/src-tauri`)

- **Commands:** `watch_devices`, `wake_device`, `status`, `devices`, `history`, `pair`, `join`, `revoke`, `rename_device`, `set_paused`, `set_pinned`, `delete_item`, `send_item`, `copy_here`, `open_link`, `autostart`, `set_autostart`, `notifications`, `set_notifications`, `palette_shortcut`, `scratchpad_shortcut`, `show_scratchpad`, the notes commands (`notes`, `note_create`, `note_open`, `note_edit`, `note_meta`, `note_history`, `note_at`, `note_restore`), the shelf commands (`shelf`, `shelf_add_text`, `shelf_remove`, `shelf_pin`, `shelf_fetch`, `shelf_copy`, `shelf_save`, `shelf_show`, `shelf_pick`, `shelf_preview`, `shelf_drag`, `shelf_shortcut`, `show_shelf`; the floating shelf gets a subset, see below), the jobs commands (`jobs`, `job_choices`, `job_submit`, `job_cancel`, `job_answer`, `tasks`, `task_offer`, `grants`, `grant_set`, `tool_find`, `tool_pick`; main window only), the bridge commands (`ports`, `port_check`, `port_share`, `port_stop`, `port_listen`, `port_reshare`, `port_open`; main window only), and the scratchpad window's two (`scratch_open`, `scratch_edit`), and nothing else. Adding one means adding it to `generate_handler!` in `main.rs`, to `COMMANDS` in `build.rs`, and its `allow-<name>` permission to the capability of each window that needs it (`capabilities/main.json`, `capabilities/palette.json`); without all three the page cannot call it.
- **Rules for the page** (SECURITY.md, "Desktop app"): no remote content, no inline `<style>` or `<script>` (the CSP blocks them), links only through `backend.openLink`, never `window.open` or `<a href>` to outside pages (the window refuses to navigate away from the app).
- **Window:** closing it hides it to the tray. Tray menu: Open Tether, Pause sync, Quit Tether. Its state always comes from the daemon.
- **Quick paste palette:** a second window (label `palette`, `app/src/palette/`), hidden until Alt+Shift+V; `main.tsx` mounts the palette instead of the app in that window (or with `?palette` in the browser preview). Its capability grants only status, devices, history and `copy_here`. Copying a history item here (palette, "Copy to this PC", search) goes through the daemon (`copy_here`), so it is not recorded as a new copy; derived text (formatted JSON, a link without trackers) still uses the browser clipboard, because it is new content.
- **Notifications:** sent from Rust (`notify.rs`) when a copy or a send arrives and the window is not focused. They never contain the copied text. Settings live in `%APPDATA%\Tether\app-<profile>.json`.
- **Daemon:** if none answers for the profile, the app starts the `tetherd` next to its executable with `--managed`, which stops when the app does. Its log is `%LOCALAPPDATA%\Tether\logs\tetherd-<profile>.log`.

## Known gaps

- Native window chrome for now: no Mica/vibrancy, no custom title bar, no global hotkey. The title bar still carries `data-tauri-drag-region` for later.
- Workspace capture is UI only; the daemon does not implement it yet.
- "Show in File Explorer" for copied paths is not offered: a network path from another device would leak the NTLM hash. It needs a local-paths-only check.
- Other devices' OS, names you choose for them, and their version vectors are not reported by the daemon yet.
- The JS bundle is about 245 KB gzipped. That's fine for a local app, but worth code-splitting per module if it grows.
- No automated UI tests yet; the shell was checked by hand through the WebView2 DevTools protocol.
