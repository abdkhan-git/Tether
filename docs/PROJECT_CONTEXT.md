# Tether: project context and decision history

A condensed record of the planning conversation (2026-11-23) that led to Tether. It captures what the owner wants, the ideas considered, why Tether won, and where the build stands. Read this together with [DESIGN.md](DESIGN.md).

## What the owner is optimizing for

- **Purpose of the project:** land a big-tech (FAANG-level) software engineering offer in the 2027 market. It must be resume-worthy and give deep material to discuss in interviews, not a cookie-cutter project.
- **Skills to showcase:** the "gritty" engineering that is valued more in the age of AI. An Amazon applied scientist told the owner that engineers who prioritize **latency, race conditions, concurrency and correctness** stand out. Distributed systems, networking and performance over frontend, CRUD or finance/stock apps.
- **Must solve a real problem** that the owner would use day to day as an individual, not a demo built only to exist.
- **Must be ambitious and non-obvious.** The owner rejected ideas that duplicate features mainstream products already have.
- **Cost:** as close to $0 as possible. Running locally is fine; hosted pieces must fit a free tier.
- **Language:** not limited to Go. Rust was chosen for the core.
- **Room to grow:** the owner wants to keep scaling features after the core works.

## Ideas considered and why they were dropped

| Idea | Verdict |
| --- | --- |
| LLM inference gateway (routing, semantic caching) | Only valuable at company scale; owner felt it read as a "token tracker" |
| Agent firewall for MCP / prompt injection | Timely, but its hard parts are security policy, not latency or concurrency |
| Local LLM inference engine (mini-vLLM) | Very gritty, but Ollama/llama.cpp already do the job, so no real daily purpose |
| Durable execution engine (Temporal-lite) | Strong fundamentals, but the user is a developer, not a person with a daily need |
| Real-time local voice assistant | Owner rejected it: mainstream LLM apps already have voice modes |
| Kafka-compatible log in Rust | Very gritty, but no daily use; Redpanda/WarpStream exist |
| Deterministic simulation tester (standalone) | Matches "race conditions" best, but abstract without a real system to test |
| Instant code-search daemon | Incremental over ripgrep/Zoekt |
| Distributed builds across own devices | Niche |
| "Why is my PC slow" kernel-tracing recorder | Steep, platform-specific start |
| Along-route stops for maps (owner's idea) | Useful but shallower; possible small side project later |
| Real-time transit reliability platform | Needs always-on ingestion; only useful to transit riders |

**On Kafka specifically:** do not bolt Kafka onto a personal project for resume value; interviewers will ask "why Kafka here?". Instead, Tether *builds* what Kafka is (a replicated, append-only log with offsets and compaction) because the problem needs it.

## Why Tether won

The cross-device workspace was the owner's own idea. It wins when combined with two of the other ideas:

1. **Daily purpose:** clipboard, files and workspace sync between the owner's own Windows/macOS/Linux machines.
2. **The Kafka story, earned:** each device keeps an append-only operation log replicated to peers (offsets = per-device `seq`, version vectors, compaction).
3. **Race conditions, proven:** a deterministic simulation harness (FoundationDB/TigerBeetle style) runs thousands of seeded fault scenarios and checks invariants. This turns "I built a sync app" into "I can prove my distributed system converges".
4. **Concrete latency numbers:** copy-to-paste latency, transfer throughput, resume time.

**Differentiation from LocalSend, KDE Connect, Syncthing and Apple Continuity:** works across all three desktop OSes, is correct while offline (backed by published simulation results), and offers workspace resume.

## Key decisions

- **Rust core** (tokio, quinn for QUIC, mdns-sd), **Tauri + React** for the desktop UI. Native app with tray, main window and CLI; **no web app** (a web page cannot read the clipboard in the background or open P2P sockets).
- **Peer-to-peer and end-to-end encrypted.** The only cloud piece is a Cloudflare Worker for signaling and a ciphertext-only relay fallback (free tier).
- **Hybrid logical clocks** for ordering across skewed clocks; clipboard history ordered by `(hlc_ts, device_id)` so every device shows the same order.
- **Pairing:** Ed25519 device keys, Noise handshake with a short code, pinned keys.
- **Files:** content-defined chunking (FastCDC), BLAKE3 hashes, resumable and deduplicated transfers.
- **Mobile is last** (iOS restricts background clipboard access).
- **Roadmap:** stages 1–4 (~16 weeks part-time) to a public v1 with published benchmarks. Stage 2 (replicated log + simulator) is the core and gets the most time.

## Later decisions (2026-11-23)

- **Frontend:** neutral, Apple-like UI in `app/` built from vendored React Bits and Magic UI components; content-aware clipboard previews. The owner rejected a generic sidebar look and a black-and-gold "luxury" look.
- **No account sign-in for trust.** Pairing and device keys decide trust; an account could at most help devices find each other later.
- **Security is a hard requirement.** docs/SECURITY.md holds the rules; P0 (security foundation) came before any new feature.
- **Feature direction:** "your computers act as one machine": flagships F1 to F10 in docs/ROADMAP.md.

## Build status (2026-11-23)

Done and verified on Windows:

- Phase P0 complete: Ed25519 device keys in the OS credential store; SPAKE2 pairing bound to the TLS channel; mutual TLS with pinned keys; signed operations; membership and revocation in the log; protocol limits and rate limits; content policy (secrets stay local, pastejacking held); durable log re-verified on load; reconnect loop.
- P1 step 1, encrypted storage: the log and group root live in SQLite (WAL, synchronous=FULL, exclusive lock), each value sealed with XChaCha20-Poly1305 under a key in the OS credential store and bound to its row. Checked on Windows with the real Credential Manager: the keys persist, the database survives a hard kill, and no plain text reaches disk.
- P1 step 2, local control channel: a named pipe with a protected, owner-only DACL (read back in tests and checked live with `Get-Acl`), or a 0600 Unix socket with peer-uid checks; both ends prove knowledge of a per-run token (keyed BLAKE3 over both nonces); bounded frames, 8 clients, 5 s to authenticate. API: status, devices, paged history, pair, join, revoke, events. The console uses the same code path.
- P1 step 3, `tether` CLI: status, devices, history (paged), watch, pair (waits for the other device), join, revoke (confirms first). Everything a peer chose (clipboard text, names) is sanitised before printing, so escape sequences such as OSC 52 cannot act on the terminal.
- P1 step 4, clipboard change events: Windows `AddClipboardFormatListener` (no polling), X11 XFixes, macOS `changeCount` every 50 ms, polling only as a fallback. Copies that password managers mark private (Windows `ExcludeClipboardContentFromMonitorProcessing` / `CanUploadToCloudClipboard=0` / `CanIncludeInClipboardHistory=0`; macOS nspasteboard.org types) stay local. Measured on Windows 11, Core i7-1265U: change detected in 1.1 ms p50; copy on one daemon to printed by another over loopback QUIC in 4.0 ms p50.
- P1 step 5, reconnect with backoff: a pure schedule in `tether-core` (exponential 1 to 30 s, equal jitter, a short session counts as a failure, never two dials at once; property-tested), driven by device events instead of a 5 s tick. QUIC stateless-reset and connection-ID keys are derived from the device key, so a restarted peer is reconnected in 0.9 s instead of waiting out the idle timeout (measured on loopback).
- 97 Rust tests pass (cli, core, daemon, ipc, os, simulator), plus 3 ignored ones that use the real clipboard and were run by hand; including 4 end-to-end tests of the CLI, 6 of the control channel and 4 end-to-end tests that run real daemons over loopback QUIC (stranger refused, pastejacking held, secrets kept local, brute force stopped, revocation enforced). Clippy (`-D warnings`) and rustfmt clean.
- Simulator: 10,000 seeds × 4 devices, 0 failures: 2.0M ops, 201k network faults, 149k forged or injected operations (none accepted), 3,923 compromised-and-revoked devices (206 s on 12 threads; seeds run in parallel because every op is now signed and verified, about 27 µs to sign and 84 µs to verify).
- Live sync between two paired daemons on loopback: about 0.8 ms round trip including signing and verification.
- Frontend: 36 unit tests for content detection; typecheck and build clean; `npm audit` clean.

Not done yet:

- Not tested between two physical machines or with the real clipboard on two OSes.
- The UI is not connected to the daemon (P1); no Tauri shell, no `tether` CLI, no file send.

## Later decisions (2026-11-26)

- **Features join existing pages; no tab per feature.** Pulse lives on Devices, Drop in Files (today's Transfers), Handoff in Workspaces; a new top-level tab only for a separate activity (Notes).
- **Notes (F11)** use a Fugue CRDT between devices and operational transformation between an editor and its daemon; the scratchpad is one note every group shares from the start.
- **Pulse (F10):** heartbeats as QUIC datagrams, never in the log; a phi-accrual failure detector; Wake-on-LAN only to addresses a member reported about itself.
- **Compute tools (2026-11-30):** the owner had ffmpeg installed with winget (Gyan.FFmpeg) and whisper.cpp (64-bit CPU build) with the base model in `%LOCALAPPDATA%Programswhisper-cpp`; Tether copies the tools it is pointed at and never bundles or downloads them.
- **Drop (F4), decided with the owner:** items up to 64 MB fetched ahead, bigger ones when taken; unpinned items leave after 7 days; taken-out files go to Downloads\\Tether with the Mark of the Web; the bytes never enter the log; a fetch never leaves less than 2 GB free on the disk (2026-11-27, replacing Pulse's 5 GB / 5 % line, which the owner's desktop is below). Order after P3 (2026-11-27): finish Drop, then Compute, then F3 localhost bridge, F12 Drive, and F2 Flow when the laptop is beside the desktop.

- **Localhost bridge (F3), decided with the owner (2026-11-30):** lives on Devices, no tab; the devices that may reach a port are picked per share (all ticked by default); the other device listens on its own localhost automatically while both are online; a share lasts until stopped and pauses itself if a different program takes the port. Design: [bridge-design.md](bridge-design.md).
- **Compute (F8), decided with the owner (2026-11-30):** all four job types (folder to archive, images, video with ffmpeg, transcription with whisper.cpp), fixed presets defined on the worker; results become shelf items the requesting device fetches at once; it lives on Files and Devices, no tab. Design: [compute-design.md](compute-design.md).
- **Drive (F12) and Flow (F2), 2026-12-24:** the owner asked for "the best of the best picks", a feature-rich list, and a seamless mouse across devices ("a project like no other"), and left the user-facing choices to Claude. They are recorded under "Decided" in [drive-design.md](drive-design.md) (Files page then File Explorer; devices per share; secrets and programs kept out by default; one cache with Drop; 30 days of versions; read-only first) and [flow-design.md](flow-design.md) (edge crossing with push-through and corner dead zones; consent on the controlled device; local input wins; release within 250 ms; drag files across screens), and stay open to the owner's veto.

## Build status (2026-11-26)

This section supersedes the one above. P0 and P1 steps 1 to 6 are done (P1 steps 7 and 8, the two-machine check, wait for the laptop). Since then: pins and deletes, open at sign-in, the quick wins (rename devices, notifications, send to one device, quick paste palette), **F11 Notes** (Notes page and floating scratchpad), **F10 Pulse** (device health, failure detection and Wake-on-LAN on the Devices page), **F4 Drop milestone 1** (shelf operations and simulator oracle) , **milestone 2** (chunk store, verified and resumable transfers, prefetch, garbage collection, quota, saving out with the Mark of the Web; `tether shelf` in the CLI), **milestone 3** (the Files page; files reach the shelf only from the OS, never as paths from the page) and **milestone 4** (preview without saving, the floating shelf on Alt+Shift+D, drag out): Drop is done on one machine, Compute is next. 223 Rust and 79 frontend tests; 10,000 simulator seeds green with notes, lagging editors, the shelf and chunk transfers under attack. Everything is verified on one Windows machine only; [HANDOFF.md](HANDOFF.md) has the details, the measurements and what is next.

## Environment notes

- Rust 1.100 stable and Visual Studio 2022 Build Tools (C++ workload) were installed on 2026-11-23.
- In the original temporary folder, linking failed with `LNK1104` because the path exceeded Windows' 260-character limit; the fix was a short `CARGO_TARGET_DIR`. In `IdeaProjects` this should not be needed.
