# Tether

Peer-to-peer, end-to-end encrypted sync for clipboard, files and workspaces across Windows, macOS and Linux. Rust core on a replicated operation log, verified by a deterministic simulator.

## Continuing work

When the owner says "let's continue" (or starts a new session without a specific task), read [docs/HANDOFF.md](docs/HANDOFF.md) first; its "Current state" says where to start (as of 2026-12-24: **F12 Drive, milestone 2 (daemon, sharing side)**; Drive and F2 Flow are designed and their milestone 1 (core and simulator) is done, see [docs/drive-design.md](docs/drive-design.md) and [docs/flow-design.md](docs/flow-design.md); the F3 localhost bridge is done on one machine (milestones 1 to 5: core and simulator, `tether_os::net`, the daemon with `tether ports`, the app on the Devices page, measurements), threat model in SECURITY.md, see [docs/bridge-design.md](docs/bridge-design.md); F8 Compute is done on one machine, see [docs/compute-design.md](docs/compute-design.md); Drop is done on one machine). It holds the current state, the next unchecked step, open decisions and the working agreements. Check it against the code (`git log`, the files it names) before acting. At the end of every task or session, update HANDOFF.md: tick finished steps, rewrite "Current state" and "Next up", add a session-log line. The owner runs git: give commands, never commit, no Claude attribution.

## Work that needs a second device

Some steps can only be done with two real machines. The owner has a Windows desktop and a Windows laptop (no Mac), and the laptop is not always at hand. Everything must still work across Windows, macOS and Linux; the macOS and Linux code is checked by CI builds and, where a desktop is needed, stays listed as unverified. When the owner says the laptop is available ("I have my laptop", "let's do the two-machine check"), set the current single-machine work aside at a clean point and do these, in order. Details and checklists are in HANDOFF.md under "Waiting for a second device".

1. **P1 step 7, the two-machine check:** build the app on both machines, pair them, copy both ways, turn on "Open at sign-in", reboot each machine and record how long sync takes to resume. This is also the first real run of the macOS tray, WKWebView, Keychain and `changeCount` clipboard code. Record hardware, network and method for every number.
2. **P1 step 8, close out P1** (ROADMAP, SECURITY status table, PROJECT_CONTEXT, README, HANDOFF).
3. **P2's published latency:** p50/p99 copy-to-paste latency between the two machines, for the README.
4. **F2 Flow (one keyboard and mouse),** which needs both machines side by side: measure and tune it then ([docs/flow-design.md](docs/flow-design.md); its milestones 1 to 4 can be built on one machine beforehand).

Until then, keep working on single-machine items from HANDOFF "Next up". Test multi-device behaviour with two profiles on one machine (`--profile left` / `--profile right`, `npx tauri dev -- -- --profile left`) and the simulator, and say plainly which results came from one machine.

## Reference docs

Before planning or changing anything, read:

- [docs/DESIGN.md](docs/DESIGN.md): the full design doc (architecture, sync protocol, security, roadmap).
- [docs/PROJECT_CONTEXT.md](docs/PROJECT_CONTEXT.md): why this project exists, what the owner is optimizing for (big-tech offer; latency, race conditions, correctness), ideas rejected, key decisions, and current build status.
- [docs/SECURITY.md](docs/SECURITY.md): threat model, the rules every change must follow, the capability model, and known open vulnerabilities. Security is a hard requirement from the owner.
- [docs/ROADMAP.md](docs/ROADMAP.md): the flagship features (F1 to F15), how each stays safe, the phase order, and the in-app feature map (which page each feature lives on).
- Feature design notes: [docs/notes-design.md](docs/notes-design.md) (F11 Notes: Fugue CRDT, editors and OT), [docs/drop-design.md](docs/drop-design.md) (F4 Drop: shelf, chunks, the owner's decisions), [docs/compute-design.md](docs/compute-design.md) (F8 Compute: grants, jobs, sandbox, the owner's decisions), [docs/bridge-design.md](docs/bridge-design.md) (F3 localhost bridge: port grants, the bridge connection, loopback and rebinding checks, the owner's decisions, measurements), [docs/drive-design.md](docs/drive-design.md) (F12 Drive: signed heads, Merkle directory pages, cache, File Explorer, read-write later), [docs/flow-design.md](docs/flow-design.md) (F2 Flow: input connection, key-state machine, desk geometry, consent).

## Layout

- `crates/tether-core`: no-I/O core (DeviceId, HLC, Op, OpLog, wire Message, notes CRDT and deltas, Pulse detector, shelf and chunk fetch scheduler, Drive's shares, signed heads and Merkle trees, Flow's desk geometry, key-state machine and sessions). Keep it free of I/O so the simulator can run it.
- `crates/tether-daemon`: `tetherd` binary (mDNS, QUIC via quinn, clipboard, the shelf, Compute's worker in `jobs.rs`). `tetherd job <preset>` is the job program the sandbox runs.
- `crates/tether-sim`: deterministic simulator and convergence invariants.
- `crates/tether-os`: OS integration, the only crate allowed `unsafe` (every block has a `// SAFETY:` comment, enforced by clippy). Holds the owner-only local channel (named pipe / Unix socket) and clipboard change detection plus app privacy marks (`clipboard`), the job sandbox (`sandbox`: AppContainer + Job Object on Windows; refuses elsewhere for now), and the bridge's loopback helpers (`net`: which program and user hold the other end of a loopback connection, loopback-only listeners; Windows and Linux, refuses on macOS). Tests that touch the real clipboard are `#[ignore]`d; run them by hand with `-- --ignored`.
- `crates/tether-ipc`: the local control protocol (frames, mutual token handshake, requests/replies/events, client) used by the daemon, the CLI and the desktop app.
- `crates/tether-job`: Tether's own Compute jobs (archive, images), a binary run inside the job sandbox (`tether_os::sandbox`); accepts only the arguments of one `Preset`.
- `crates/tether-cli`: the `tether` command (status, devices, history, watch, pair, join, revoke, shelf, job, tasks, ports). A client of the control channel only; everything it prints from the daemon goes through `term::safe` (no terminal escapes).
- `app/src-tauri`: the `tether-app` crate, the Tauri 2 shell (window, tray). A thin client of the control channel; the page may call only the commands listed in `build.rs` and granted in `capabilities/main.json`, and the window refuses to navigate anywhere but the bundled page. Starts `tetherd --managed` from beside its own executable when no daemon answers.
- `app`: desktop UI (React + TypeScript + Tailwind v4 + Motion). Pages today: Overview, Clipboard, Notes, Files (the shared shelf), Workspaces, Devices (with Pulse and the old Diagnostics as "Sync details"); windows: main, quick paste palette (Alt+Shift+V), scratchpad (Alt+Shift+N). Live data from the daemon inside the app, sample data in a plain browser. Features are modules in `app/src/modules/`, registered in `registry.ts`. Read [docs/FRONTEND.md](docs/FRONTEND.md) before touching it: it has the design language (neutral graphite, Apple-like; colour only as a status signal; no gold, purple or blue; no sidebar), the content-aware clipboard engine (`app/src/lib/content/`, unit-tested), platform awareness (owner is on Windows: Ctrl shortcuts, File Explorer wording), the vendored React Bits / Magic UI components, and how to add a module.

## Commands

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all
cargo run --release -p tether-sim -- --seeds 10000
cargo run -p tether-daemon -- --stdin --profile left  # two daemons on one machine: /pair in one, /join CODE ADDR in the other
cargo run -p tether-cli -- --profile left status      # the CLI, talking to that daemon over the control channel
cd app && npm install && npm run app                 # the desktop app against the daemon (builds tetherd first)
cd app && npm run dev                                # browser preview at http://localhost:1420, sample data
cd app && npm run build                              # typecheck + tests + production build
cd app && npm run app:build                          # release app and installer, tetherd staged beside it
```

## Conventions

- **No tab per feature.** New features join an existing page (Pulse lives on Devices; Drop lives in Files); a new top-level tab only for a separate activity, like Notes. Say which page a feature lives on before building it.

- Follow the rules in docs/SECURITY.md on every change: authenticate before serving anything, verify signed operations, never execute received content, gate powerful features behind capabilities that are off by default and confirmed on the affected device, bound every input, no `unsafe` outside the OS-integration crate, never log secrets. New features need a threat model (template in SECURITY.md) and a test or invariant for their security property.
- Every change to sync logic must keep the simulator green; add an invariant or fault when adding a feature.
- Never hold the `std::sync::Mutex` in the daemon across an `.await`.
- Performance claims in the README must be measured, with hardware and method stated.
