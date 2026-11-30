# Compute (F8): borrow processing power — design

From the laptop, convert a video, resize a folder of photos, transcribe a recording or pack a folder into an archive on the desktop. Tether picks the best device, streams progress, and lets you cancel; the result appears on the shelf. This note fixes the design before code; its threat model (end of this note) moves into SECURITY.md when the feature ships. Compute builds the **first capability grant** (`tasks.run`: off by default, granted only by the device it affects). The F3 localhost bridge (`ports.connect`) and F2 Flow (`input.control`) reuse it.

**Home (no new tab):** jobs start from a shelf item on the **Files** page ("Run on…"), with a Jobs list under the shelf. Each **Devices** card shows the job types that device offers, the jobs running there, and the devices it always allows, each with Revoke. Offering a job type is a switch on this device's own card.

## Decided with the owner (2026-11-30)

- **Job types:** all four: video conversion, transcription, image conversion and resizing, and folder to archive. All are fixed presets defined on the worker. Build order (technical, chosen here): archive first, because it needs no external tool and tests the whole pipeline in CI; then images (Tether's own code); then video (ffmpeg); then transcription (whisper.cpp, which also needs ffmpeg to prepare the audio).
- **Output:** a job's result is a **new shelf item** added by the worker, visible on every device (7-day expiry unless pinned, like any item). The device that asked **fetches it at once**, whatever its size (still under the quota and the 2 GB free rule), and gets a "ready" notification. Nothing is written into the user's folders until they Save or drag it out.
- **Home:** Files and Devices, as above.

## What has to be true

1. **No arbitrary execution.** A peer chooses a job type and a preset from a list the worker defines. It never supplies a program, an argument, a path or a file name that reaches a command line.
2. **Only the affected device grants.** A job runs on a device only if that device's own user allowed it, either once or "always" for this requester and this job type. No other device, including a compromised one, can create or forge that permission.
3. **Contained.** The worker's tool (ffmpeg, whisper.cpp, Tether's image and archive code) runs in an OS sandbox: no network, no files except the job's own folder, no child processes, and limits on memory, CPU, time and disk. If a crafted input takes over the tool, the attacker gets the job's folder and nothing else.
4. **Each request runs at most once on its worker,** even across crashes and restarts. A retry is a new request, decided by the device that asked.
5. **Every device agrees on each job's state** (asked, cancelled, finished, failed, refused), whatever order the operations arrived in.
6. **The desktop stays usable.** Jobs run at low priority. Clipboard, notes and Flow never wait behind a job or its file transfer.

## The model: requests and outcomes in the log, progress outside it

```
OpKind::Grant     { to: DeviceId, cap: Capability, allowed: bool }       // about the author's own device only
OpKind::JobSubmit { preset: Preset, input: ShelfRef, worker: DeviceId, ttl_ms: u64 }  // the job type follows from the preset
OpKind::JobCancel { job: JobRef }                                         // effective only from the job's submitter
OpKind::JobEnd    { job: JobRef, outcome: Outcome }                       // effective only from the job's worker
Outcome = Done { output: ShelfRef } | Failed(FailCode) | Refused(RefuseCode) | Cancelled
```

- **A grant is always about its author.** `Grant` has no field naming the device it applies to: the device it applies to is whoever signed it. Forging one would mean forging that device's signature. `OpLog::grants()` takes the latest grant per `(author, to, capability)` by `order_key`; grants from a revoked device, or to one, count for nothing. `Capability::TasksRun(TaskKind)` is the only variant for now; `PortsConnect` and `InputControl` join it with F3 and F2. Grants live in the log, not in local settings, because SECURITY.md wants them agreed on by every device and auditable. The requester can then show which devices will take a job without asking, and the Devices page can show every grant.
- **Why requests go in the log** (not as direct messages): they are signed, survive a disconnect (a job asked of a sleeping desktop starts when it wakes, by Wake-on-LAN or by hand), apply once, and leave a record for Timeline (F14) and Rules (F13) later. Each is about 120 bytes. A request names its input as a shelf item, so **inputs come only from your devices**, as chunks already verified by hash.
- **`ttl_ms`** (at most 24 h) bounds how long a request waits. A request older than that is refused, never started. A request may claim to be up to 5 minutes in the future, so a worker whose clock is a minute behind still takes it (the first version allowed 30 s, like `Send`, and the simulator, which skews clocks by up to a minute each way, showed workers refusing good requests). Without that bound, a timestamp far in the future would keep a request alive past its time to live.
- **The job state is a function of the log**, like the shelf: `OpLog::jobs(now)` gives each job's state, and `JobCancel` and `JobEnd` from the wrong author are ignored. The first `JobEnd` wins; a later one is ignored. The simulator checks this against an oracle.
- **Progress is not in the log.** The worker sends a small `JobStatus` QUIC datagram (job, phase, per mille, ETA) at most twice a second while a job runs, alongside Pulse's beats. Receivers drop anything faster. A lost datagram costs nothing: the next one replaces it.

## Defining a job type on the worker

A job type is **off** until the worker's user turns it on (Devices, this device's card, "Offer to my devices"). Turning it on is the "defined locally" step SECURITY.md asks for:

| Job type | Presets (the only choices a peer has) | Accepts (by first bytes, never by name) | Tool |
| --- | --- | --- | --- |
| Folder to archive | `.zip`, `.tar.zst` | a shelf folder or file | Tether's own (`tether-job`) |
| Images | to JPEG, PNG or WebP; long edge 1920, 3840 or unchanged | PNG, JPEG, WebP, GIF, BMP (one image or a folder of them; others skipped) | Tether's own (`tether-job`, `image` crate with decode limits) |
| Video | MP4 H.264 1080p, MP4 H.264 720p, MP4 H.265 same size, audio to M4A | MP4/MOV, Matroska/WebM | ffmpeg, installed by the user (for example `winget install Gyan.FFmpeg`); not bundled |
| Transcription | text, SRT or WebVTT; model size picked on the worker | the video types above, plus WAV, MP3, M4A, FLAC, Ogg | whisper.cpp plus a model the user downloads; ffmpeg prepares the audio |

- Turning on an external tool **copies it into Tether's tools folder** (`%LOCALAPPDATA%\Tether\<profile>\tools\`) and records its BLAKE3 hash and version. The sandbox can only run programs from that folder, and nothing outside Tether's own folder needs its permissions changed. The copy cannot change under a running job. Updating ffmpeg means turning the job type on again. Tether's own jobs run the same way, from a copy of `tether-job`.
- Each job type has worker-side limits (input size, memory, time). Defaults below; the worker's user can lower them.

## How a job runs

1. **Ask.** On the Files page, "Run on…" on an item: pick the job type and preset; the scheduler suggests a device, and the user can choose another. The daemon signs a `JobSubmit`.
2. **Check on the worker** (in this order, failing closed with a `Refused` reason): the submitter is an active member; the job type is turned on here; the request is fresh; the input is a live shelf item within the size limit; the worker has room (queue, quota, the 2 GB free rule).
3. **Permission.** If this worker has an "always allow" grant for this requester and job type, or the request is its own, go on. Otherwise ask **on the worker**: an OS notification opens the app to a prompt in the main window: "Work laptop asks to run *Video: MP4 1080p* on *clip.mov* (1.2 GB) on this PC. Allow once / Always allow Work laptop for Video / Deny". Only the main window's local control channel can answer (`Request::JobAnswer`); no peer and no other window can. "Always allow" signs a `Grant`. No answer within 10 minutes means `Refused(NoAnswer)`.
4. **Fetch the input** with Drop's machinery (verified chunks, resumable). Check its type from the first bytes against what the job type accepts.
5. **Run in the sandbox.** Write the input into a fresh job folder, under a fixed name Tether chooses (`input.mp4`, never the peer's name). Start the tool with arguments built only from the preset. Parse progress from the tool's output (bounded lines; ffmpeg's `-progress pipe:1`).
6. **Finish.** Check the output exists, is within its limit and has the expected type; add it to the shelf as a `ShelfAdd` (named from the input's safe name plus the preset, for example `clip (1080p).mp4`), then sign `JobEnd { Done { output } }`. Delete the job folder. The requester fetches the output and notifies.
7. **Cancel.** The submitter's `JobCancel`, or the worker's own user pressing Stop, ends the whole sandbox within a second (`TerminateJobObject`), deletes the folder and signs `JobEnd { Cancelled }`.

**Once only.** Before starting, the worker records "started" for the job in its sealed store. After a crash it finds jobs it started without a `JobEnd`, and ends each as `Failed(Interrupted)` rather than running it again.

**Retries belong to the requester:** after `Failed(Interrupted)`, or when the worker has been Down (Pulse) for 60 s mid-job, the requester cancels the old request and submits a new one, to the same or the next-best device. It retries at most 2 times, with `backoff`. A failure of the tool itself (a crash or a rejected input) is never retried, because the same input would fail again. If an old worker comes back and finishes anyway, the first `Done` in the chain is kept, and the requester removes the extra shelf item.

## Choosing a device

`tether_core::compute::choose`, a pure function and unit-tested, called with Pulse's data:

- **Candidates:** live members (the phi detector says Live), including this device, that offer the job type and that would run it for this requester (a grant, or "ask"; devices that need asking are ranked after those that don't). Excluded: devices on battery below 50 % and not charging, and devices whose free disk would drop below 2 GB with the input plus the expected output.
- **Rank** by estimated finish time: input bytes the device lacks divided by a LAN throughput estimate, plus work divided by `cores × (1 − CPU load)`, plus its queue. Ties go to the lowest `DeviceId`, so the choice is deterministic.
- **Pulse needs two additions:** `Health.cpus` (core count) and, in each beat, the job types the device offers and its running jobs (at most 8, each with phase and per mille), so the Devices cards show them. Beat decoding keeps its limits. This makes the beat a protocol change.

## The sandbox (`tether-os::sandbox`)

The tool must be contained even when it is fully compromised by its input. A crafted video is a realistic attack: ffmpeg has a long history of parser bugs, and of HLS playlists hidden inside media files that read local files into the output.

**Windows (built and verified first):**
- An **AppContainer** (`CreateAppContainerProfile`, one per Tether profile, with no capabilities): **no network** and no access to the user's files, the registry's user keys, or other processes. Only the job folder and the tool's copy are given an access entry for the container's SID. A low integrity level comes with it.
- A **Job Object**: memory limit, one active process (no children), CPU at below-normal priority with an optional hard rate cap, kill-on-close, no UI access (no clipboard, desktop or global atoms). The process is created suspended, put in the job, then resumed, so there is no window before the limits apply. Only the three standard pipes are inherited (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`), with a minimal environment.
- **Time:** a watchdog in the daemon kills the job at its limit. **Disk:** the container can write only in the job folder; the daemon checks its size every second and kills the job past its limit. Before starting, it checks that the 2 GB free rule would still hold.
- For ffmpeg in addition: the demuxer is forced from the type sniffed from the first bytes (`-f mov` or `-f matroska`), which stops ffmpeg probing the input as a playlist; `-protocol_whitelist file`; `-nostdin`; output to a fixed name.

**Built (milestone 2, `tether_os::sandbox`), and what building it taught:**
- The program has no console (`DETACHED_PROCESS`), so Windows cannot add a console host to the job and trip the one-process limit. Output still flows through the two pipes.
- Its environment is `SystemRoot`, `TEMP`/`TMP` (the job folder), `LOCALAPPDATA` and the caller's extras. Without `LOCALAPPDATA`, `CreateProcess` fails with `ERROR_ENVVAR_NOT_FOUND`, because Windows needs it to place the AppContainer's own folder. It reveals the user's profile path, not access to it.
- Profiles are created one at a time. Two threads creating the same profile at once made Windows answer `ERROR_BAD_ENVIRONMENT`, or "already exists" before the profile's folder was there, and the process then failed with "file not found".
- A job's memory and child-process events arrive on an I/O completion port, so a killed job says why: time, memory, disk, a child process, or a cancel.
- Tested with a hostile program: the test executable itself, copied into a tools folder like a real tool. It tries to read, list and write the user's files, reach loopback, start `cmd.exe`, read the parent's environment, and exceed memory, time and disk. Each attempt must end in a refusal the program itself reports, and the same attempt outside the sandbox must succeed, so a refusal can't come from a broken probe. Taking the AppContainer away fails the file and network tests; taking the one-process limit away fails the child test.

**macOS and Linux** (not built yet: `sandbox::run` refuses and `sandbox::supported()` is false, so no job type can be turned on there. Planned: compiled in CI and unverified until run on a real machine, as for the clipboard): macOS uses a `sandbox_init` profile (deny network; read the tool and the job folder; write the job folder) plus `setrlimit`. Linux uses Landlock (files), seccomp (no sockets, no `fork` beyond the tool), `setrlimit`, and a cgroup when one is delegated. **Fail closed:** if the platform's sandbox cannot be set up, the job type cannot be turned on.

## Limits (defaults; the worker can lower them)

| | Archive | Images | Video | Transcription |
| --- | --- | --- | --- | --- |
| Input | 20 GB | 2 GB, 1,000 images, 100 Mpx each | 20 GB | 4 GB |
| Output | input + 1 % | 2 GB | 2 × input, at most 40 GB | 64 MB |
| Memory | 1 GB | 2 GB | 4 GB | 8 GB |
| Time | 1 h | 1 h | 6 h | 4 h |

Per worker: 1 job running at a time (adjustable to 4), at most 32 waiting, at most 8 waiting from any one requester. Requests: `ttl_ms` at most 24 h. Progress: at most 2 datagrams a second per job.

## The daemon worker as built (milestone 3)

- **One program.** The sandbox runs a copy of `tetherd` itself in `job` mode (`tetherd job zip`), which goes straight to the `tether-job` library: no runtime, no keys, no network. Nothing extra ships, and the daemon's tests always have the tool. The copy lives in `<profile>\tools\` and is replaced only when `tetherd` changes (by hash).
- **First run is slow, once.** Windows checks a newly written program on its first run: about 2.4 s here, against 69 ms for the next job. Real profiles keep the copy, so only the first job after an install or update pays it.
- **Order matters.** A job is recorded as started (sealed in the store) in the same step that starts it; one found started but not running after a restart ends as `Failed(Interrupted)`. The job folder, which holds the input unencrypted, is removed *before* `JobEnd` is signed (the end-to-end test caught it the other way round), and the whole jobs folder is emptied at every start.
- **Progress** is a `Datagram::Jobs` (at most 8 statuses), sent when it changes at most twice a second. Only beats feed the failure detector. Each beat now carries the device's core count and the job types it offers.
- **Sandboxes per profile.** Each real profile has its own AppContainer (`Tether.Compute.<profile>`); throwaway daemons share `Tether.Compute.Ephemeral`, so tests leave no profile per run behind. Creating a profile retries briefly, for two processes doing it at once.
- **Not yet:** a requester retries interrupted jobs (at most twice, best device first), but not yet a job whose worker went silent mid-run; video and transcription refuse to be offered until milestone 5.

## Simulator invariants

A compute model in `tether-sim`. Devices offer job types, grant and withdraw permissions, submit and cancel jobs; workers start and finish them, and crash and restart from their store. The adversary signs grants as itself that try to name another device as the one affected (impossible by construction, and checked), sends `JobEnd` for jobs it is not the worker of and `JobCancel` for jobs it did not submit, and submits jobs with no grant.

- A worker starts a job only if, at that moment, the submitter is an active member and the worker holds its own grant for that submitter and job type (or a local "allow once", or the job is its own).
- No job starts twice on its worker, across crashes.
- After a worker withdraws a grant, no job from that requester and job type starts on it without being asked again.
- Every honest device computes the same state for every job, equal to an oracle, and `JobEnd` and `JobCancel` from the wrong author never take effect.

## Build order

1. **Core:** the `Grant`, `JobSubmit`, `JobCancel` and `JobEnd` operations with decode limits; `OpLog::grants()` and `OpLog::jobs(now)`; `compute::choose`; the simulator compute model and its invariants, with mutation checks.
2. **Sandbox and `tether-job`:** the Windows AppContainer and Job Object in `tether-os`. They are tested with a hostile helper that tries to read a user file, open a socket, start a child, write outside its folder, and exceed memory and time; each attempt must fail. The `tether-job` binary does archive and images. The macOS and Linux sandboxes are built and clippy-clean for their targets, and stay unverified.
3. **Daemon worker:** queue, permission prompt, run, progress datagrams, cancel, interrupted jobs, output to the shelf, the requester's auto-fetch and retries. Control protocol v11 (`Jobs`, `JobSubmit`, `JobCancel`, `JobAnswer`, `Tasks`, `TaskEnable`, `Grants`, `GrantRevoke`; events `JobsChanged`, `JobProgress`, `JobAsk`). CLI `tether job` and `tether tasks`. End-to-end with two daemons: archive and image jobs run, stream progress, cancel within a second, are refused without permission, and are refused after a grant is withdrawn.
4. **App:** "Run on…" and the Jobs list in Files; job types, running jobs and grants on the Devices cards; the permission prompt in the main window only; the "ready" notification. All commands go to the main window only.
5. **Video, then transcription,** with the hardening listed under the sandbox. A crafted-file test: a media file that embeds an HLS playlist pointing at a local file converts without that file's bytes in the output.

Two profiles on one machine cover everything up to the P3 target. The target itself, "a job runs on the desktop from the laptop, streams progress and cancels cleanly", is checked with the laptop.

## Out of scope for the first version

Arbitrary commands or scripts (never), code builds (build scripts are arbitrary code), GPU jobs, splitting one job across devices, jobs whose input is not on the shelf (a file on the worker's own disk), and local AI beyond transcription (F6).

## Threat model (moves into SECURITY.md when it ships)

```
Feature: run a predefined job (archive, images, video, transcription) on another of your
  devices, chosen by a scheduler from Pulse data; inputs and outputs are shelf items; signed
  Grant/JobSubmit/JobCancel/JobEnd operations; progress as datagrams; the tool runs in an OS
  sandbox (tether-core compute.rs; tether-os sandbox; tether-job; daemon jobs.rs).
  Design: docs/compute-design.md.
Capability it needs: tasks.run, per job type and per requester, off by default. Granted only
  by the device it affects (a Grant is about its author), confirmed there by a person
  (allow once, always allow, deny); revocable from that device's Devices card.
What an attacker gains if it is abused: remote code execution on the worker (directly, or
  through a crafted input that exploits ffmpeg, whisper.cpp or an image decoder); reading
  the worker's files (ffmpeg's HLS/concat tricks, path or argument injection); network
  access from the worker; using the worker's CPU, memory or disk until it is unusable;
  running a job the worker's user never allowed; forging or hiding a job's outcome; a result
  that is not what the tool produced.
Who could abuse it: a compromised member (hostile inputs, request floods, forged grants or
  outcomes); content (a malicious media file put on the shelf by anyone); a dependency (the
  external tool itself); someone on the network (gets nothing: rule 1).
Mitigations:
  - No arbitrary execution: a request names a job type and a preset, both enums; arguments
    are built on the worker from the preset alone; input and output file names are fixed by
    Tether; no peer string reaches a command line. The only programs that run are copies in
    Tether's tools folder, chosen by the worker's user and pinned by hash.
  - Grants cannot be forged: a Grant applies to the device that signed it; grants from or to
    a revoked device count for nothing; JobCancel counts only from the submitter and JobEnd
    only from the worker. Permission is asked on the worker, answered only over its local
    control channel from the main window; unanswered requests are refused after 10 min.
  - Sandbox: AppContainer with no capabilities (no network, no user files, no other
    processes); Job Object (memory, one process, below-normal priority, no UI access,
    kill on close; created suspended and assigned before it runs); time and disk enforced by
    the daemon; only the job folder writable. Fail closed if the sandbox cannot be built.
  - ffmpeg hardening: demuxer forced from sniffed type, protocol whitelist "file", -nostdin;
    image decoding with pixel and allocation limits.
  - Inputs only from your devices, as verified shelf chunks; types checked from first bytes;
    outputs checked for type and size, then put on the shelf, where Drop's rules apply
    (Mark of the Web on save, never opened by Tether).
  - Once only: "started" recorded before running; interrupted jobs end as failed, never
    rerun silently. Retries are new, signed requests from the requester.
  - Bounded: per-job-type limits on input, output, memory and time; 1 running and 32 waiting
    per worker, 8 per requester; ttl 24 h; progress 2 datagrams a second; quota and the
    2 GB free rule before fetching and before running.
Limits: see "Limits" in docs/compute-design.md.
Test or invariant proving the main property: simulator compute model (a job starts only
  under the worker's own grant, at most once across crashes, outcomes from the wrong author
  ignored, all devices agree with an oracle), with mutation checks; sandbox tests with a
  hostile helper (no file read outside the job folder, no socket, no child, memory and time
  limits kill it); end-to-end refusal without a grant and after withdrawal; the crafted HLS
  file test for video.
Residual risk the user should know about: while a job runs, its input and output sit
  unencrypted in the job folder (readable by the user's own processes). Turning on "always
  allow" means a compromised requester can keep the worker busy within the limits. A tool
  exploit still sees its own job's input. The macOS and Linux sandboxes are unverified until
  run on those systems. The output of an external tool is only as trustworthy as that tool.
```
