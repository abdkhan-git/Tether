# Drive (F12): your folders on every computer — design

A folder you share on the desktop appears on the laptop as **"Projects on Desktop"**. You can browse it at once, even while the desktop is asleep. Files download when you open them, big ones stream, and anything you mark stays available offline. A save on the desktop shows up on the laptop about a second later, and only the changed pieces travel. Later the same folders appear in File Explorer beside OneDrive, with the same cloud and tick icons, and read-write sharing follows once read-only has proved itself.

This note fixes the design before code. Its threat model is at the end and moves into SECURITY.md when the feature ships. Drive is the **third capability** on the grant system Compute built (`files.read`, later `files.write`). It reuses Drop's content-addressed chunks, its fetch scheduler, its sealed chunk store and its verification: Drop moves one thing once, and Drive keeps a whole tree current.

**Home (no new tab):** the **Files** page gets a **Shared folders** section next to the shelf. Drop's design reserved this spot ("shared folders, F12, join it later"). Each device's card on Devices shows what it shares, with live activity. From milestone 5 the folders are also in **File Explorer**, under "Tether" in the navigation pane.

## Decided (2026-12-24)

The owner asked for "the best of the best picks", so these were chosen for them; any of them can be overruled before the code that depends on it.

- **Where it shows:** the Files page first (milestones 2 to 4); File Explorer through the Windows Cloud Files API (the API OneDrive uses) in milestone 5. The order keeps every milestone usable, and puts the hardest platform code where the model is already proven.
- **Who sees a folder:** chosen per share, with all devices ticked by default (as for ports). One grant per device, so a device paired later sees nothing until it is added.
- **What can be shared:** any folder you pick, except places that would expose far more than you meant: drive roots, the Windows folder, Program Files, ProgramData, your whole user folder, AppData, and Tether's own data folder. Inside a share, these are **left out by default**, with a visible count ("3 secret files left out") and a per-share switch: secret stores (`.ssh`, `.gnupg`, `.aws`, `.azure`, `.kube`, `.env*`, private key files by content); OS clutter (`Thumbs.db`, `desktop.ini`, `.DS_Store`); temporary and lock files (`~$*`, `*.tmp`, `*.swp`, `*.partial`); hidden and system files. A `.tetherignore` file uses gitignore syntax, and there is an option to also honour `.gitignore`. Links and junctions are never followed; they are listed as "link, not shared".
- **Cache:** one store and one quota with Drop: at most 10 GB or 10 % of the disk, whichever is smaller, and never less than 2 GB left free. Identical content is stored once across the shelf, every share and every version. Unpinned content is evicted least-recently-used first. **Keep available offline** pins a file or folder: it is fetched in full, kept up to date, and never evicted. If pins alone exceed the quota, the page says so instead of evicting them.
- **Changes:** live. A save on the sharing device is visible on the others about a second later. A file deleted there disappears here; if it was pinned here, you are told, and the last copy stays in Previous versions.
- **Previous versions:** 30 days, within the quota. The sharing device keeps replaced versions' chunks, and any device can open or save an old version.
- **Programs:** files that run code when opened (`.exe`, `.msi`, `.bat`, `.cmd`, `.ps1`, `.vbs`, `.js` run by Windows Script Host, `.lnk`, `.scr`, `.hta` and similar) are listed but **cannot be opened from a share**, unless that share's "Allow programs" switch is on (off by default, confirmed on the receiving device). They can always be saved as a copy, which carries the Mark of the Web like any download.
- **Read-only first.** Read-write sharing is milestone 7, behind its own grant (`files.write`), confirmed on the sharing device. Nothing the other devices do can change the shared folder until then.

Decided here (technical): heads are signed and travel outside the log (below); the folder is a Merkle tree of directory pages; the sharing device serves chunks straight from the original files, re-verified on every read, so sharing a 200 GB folder does not take another 200 GB; a device holding cached chunks may serve them to other devices that have the same share (swarm); directory metadata replicates eagerly and file contents lazily.

## What has to be true

1. **Nothing is readable unless the affected device shared it with you.** A device gets a share's tree or bytes only if the sharing device signed a `files.read` grant for it, for that share, and the grant is in force when it asks. No other device can create such a grant. Stopping a share or revoking a device ends access at once, and an honest device that loses access deletes what it cached.
2. **What you see is what the sharing device published.** Every directory page, file manifest and chunk is checked against the hash it was named by, back to a head signed by the sharing device. A device that relays or caches content can withhold it, but cannot alter it.
3. **Never backwards.** A device never accepts a head older than one it has seen (rollback). A replayed old head cannot make a deleted file come back or a fixed file revert.
4. **Only what was chosen.** A share never includes anything outside its folder: no `..`, no link or junction followed out of it, nothing from the blocked places. The excluded-by-default rules apply before anything is hashed or announced.
5. **The log stays small.** Editing a file all day must not add an operation to the log each time. Only shares, grants and stops are operations; snapshots are not.
6. **Nothing received runs by itself.** Opening is always the user's own act. Programs are blocked by default, and saved copies carry the Mark of the Web.
7. **Bounded.** A member cannot fill another device's disk, exhaust its memory with a huge directory, or make it hash forever.
8. **Clipboard, notes and input never wait** behind a Drive transfer, a scan or a cold folder browse.

## The model

### In the log: shares and grants only

```
OpKind::DriveShare { share: ShareId, name: String }       // ShareId: 16 random bytes; name: the folder's own name only ("Projects"), never its path
OpKind::DriveStop  { share: ShareId }                     // final, like a delete; the share id is never reused
Capability::FilesRead(ShareId)                            // joins TasksRun(TaskKind), PortsConnect(u16)
OpKind::Grant { to, cap: FilesRead(share), allowed }      // existing op, about its author only
```

- A share is owned by its author and named by **(author, ShareId)**, never by the id alone, so no device can take over another's share by signing a `DriveShare` with the same id. `Drives::from_log(log)` resolves every share: it was started by `DriveShare` and not ended by a `DriveStop` from the same author, and its author is an active member. `Drives::may_read(on, share, peer)` is the pure access check the daemon runs on every request and the simulator judges against what the sharing device itself signed.
- **The local path never leaves the sharing device.** Peers see "Projects", never `C:\Users\abd\Clients\Acme\Projects`.

### Outside the log: signed heads

The current state of a share is a **head**:

```
Head { share: ShareId, version: u64, root: Hash, files: u64, bytes: u64, at: Hlc }
SignedHead { head, sig: Ed25519 by the share's author }
```

- **Why not in the log:** a head changes whenever a file is saved. In the log, a day of editing would add thousands of operations that every device keeps forever. A signed head gets the log's guarantees (authenticity and order) without its permanence: devices exchange the newest head they hold on connect and whenever it changes, and any device may pass on a head it holds. The signature keeps a relaying device from forging one.
- **Rollback protection:** `version` strictly increases. Each device stores the highest version it has accepted per share, with that head's root (sealed), and refuses anything lower. The floor outlives the head: a device that loses access drops the head and keeps the floor, and when access comes back it takes the head at the floor again only if the root matches. Equal versions with different roots mean the author signed two heads at once, which an honest device never does (the counter is persisted before signing): the receiver keeps the first, stops accepting heads for that share (the freeze also outlives losing access), and reports it.
- **Freshness:** a receiver shows how old its head is ("updated 3 min ago, Desktop offline"). A withheld head cannot be hidden from the user.
- Publishing is debounced: at most one new head per share per second, sent only after the tree it names is complete.

### The tree: Merkle directory pages

```
FileManifest { size, chunks: [(hash, len)] }                       // as Drop's per-file manifest; named by its BLAKE3 hash
DirPage { entries: [Entry], next: Option<Hash> }                  // sorted by name; ≤ 4,096 entries per page
Entry   { name, kind: File | Dir | Link, size, mtime, flags (readonly, hidden, program), hash (manifest or child dir), excluded? }
```

- A head's `root` names the top directory. Each directory names its children by hash, so **two heads differ only along the paths that changed**. Comparing them walks only unequal hashes: O(changes × depth) work and transfer, whatever the folder's size.
- **Big directories** (a `node_modules` with 40,000 entries) are split into pages at content-defined boundaries over the entries' hashes, as in a prolly tree. Adding one file changes one page, not every page after it.
- Small files (under 4 KiB) ride inline in their manifest to save round trips on trees of tiny files.
- `Link` entries record that a link exists and nothing about its target.

## On the sharing device

- **First scan:** walk the folder without following links. Hash files in parallel at below-normal priority, a bounded number at a time, stopping when the device is on battery under 20 %. A sealed **metadata cache** keyed by (file id, size, mtime, ctime) remembers each file's manifest, so a restart re-reads only what changed (a `stat` per file, no reading).
- **Change detection:** `ReadDirectoryChangesW` on the share root (recursive). On buffer overflow, the affected subtree is rescanned with the metadata cache. After the daemon was down, the NTFS change journal (USN) catches up if it still covers the gap; otherwise a metadata rescan runs.
- **Torn reads:** a changed file is hashed once it has been quiet for 500 ms. The file's size and mtime are checked after reading, and the hash is redone if they moved. A file locked for exclusive use (an open database) is listed as busy, with its last good version.
- **Serving from the original:** chunks are read from the file itself at the recorded offset, and re-hashed before they are sent. A mismatch means the file changed: the chunk is refused, and a rescan of that file starts. The original is never copied into the chunk store; only replaced versions kept for Previous versions are.
- **Previous versions:** when a file changes, the chunks of its old version that the new one does not reuse are copied into the sealed store first (from the cache when possible), kept 30 days within the quota, oldest first out.
- **Serving rules:** a blob is served only if it is reachable from the current head, or from a head of the last 30 days for version history, of a share that `may_read` allows for the asker. The daemon keeps an index from blob hash to shares. A request for anything else gets "not here", the same answer as for a blob it does not hold, so a peer cannot probe what exists.

## On the other devices

- **Metadata eagerly, contents lazily.** When a head arrives for a share this device may read, it fetches the directory pages and manifests that differ from its current tree (bounded at 512 MB of metadata per share). Browsing, sizes, search and the "changed" badges then work without the sharing device online.
- **Opening a file:** the needed chunks are fetched by byte range, so a video can be scrubbed and a 4 GB log tailed without downloading it all. Reading ahead grows from 4 MB to 32 MB when reads are sequential.
- **Where bytes come from:** every connected device that holds the chunk and may read the share: the sharing device, or another device's cache (swarm). Each chunk is verified against its hash, and a forging peer is dropped for good, as in Drop.
- **Priority:** opening something now, then pinned folders catching up, then prefetch. Each is its own class over the existing stream priorities, so prefetch never delays an open, and no Drive class ever delays sync.
- **Prefetch:** small files (under 1 MB) in a folder you open; files recently opened on another of your devices; the next files in a folder you are going through in order. Prefetch stops on battery, on a metered network, and near the quota.
- **Losing access:** when a share stops or the grant goes, its head and tree are dropped and its chunks become unreferenced, so garbage collection removes any not used elsewhere. Open views close with "no longer shared".

## Feature list

Everything below is in scope; the milestone that brings each one is in brackets.

**Sharing**
- Share a folder from the Files page, from File Explorer's right-click menu ("Share with my devices") or with `tether drive share PATH`; pick the devices, and see what will be left out and why before confirming. [2, 4, 5]
- A share appears on the other devices as "<name> on <device>", with the sharing device's live state (online, asleep, last updated). [3, 4]
- Pause a share, stop it, or untick one device. Revoking a device ends all of its access. [2, 4]
- Per-share switches: leave out hidden files, honour `.gitignore`, allow programs, keep versions. [2, 4]

**Browsing and opening**
- Browse instantly, offline included: the folder tree is already on the device. [3]
- Instant filename search across every share (a local index of names). Content search joins F5 later. [4]
- Previews without downloading the whole file: images, text and code (through the content engine), and the first page of a PDF later. [4]
- Open big files without waiting: range fetches and read-ahead. [3]
- Save a copy anywhere (with the Mark of the Web), drag out to any app, or copy it to this PC's clipboard as a file. [4]
- "Changed on Desktop 2 min ago" badges, and an activity list per share: added, changed, deleted, with times. [4]

**Offline and cache**
- Keep available offline per file or folder, kept current as the source changes. [3]
- One quota with Drop, deduplicated across everything; least-recently-used eviction of what is not pinned; a cache view with "free up space" per share. [3, 4]
- Previous versions for 30 days: open, preview or save any version, even with the sharing device offline once it is cached. [3, 4]

**Speed**
- Only changed chunks move after an edit (content-defined chunking). [3]
- Fetch from every device that has the bytes. [3]
- Change-to-visible in about a second; prefetch that learns from what you open. [3]

**File Explorer (milestone 5)**
- "Tether" in the navigation pane, with a folder per share; files are placeholders with the standard cloud, available and always-available icons.
- Double-click to open: the file is fetched while the app waits, with Explorer's own progress.
- "Always keep on this device" and "Free up space" in Explorer's menu, mapped to pins and eviction.
- Read-only enforced by the provider. Programs blocked unless allowed. Thumbnails only for files already on the device, so browsing a folder of photos does not download all of them.
- Folders filled in as you open them, so a share with a million files does not create a million placeholders up front.

**Working with the rest of Tether**
- **Run on…** a Drive file: Compute runs the job on the device that holds the original, so nothing is transferred to start it, and the result comes back on the shelf. [6]
- Put a Drive file on the shelf without copying it (same chunks). [6]
- Devices cards show each device's shares and the transfers in flight (Pulse). [4]
- "Notify me when this file changes" (with F13 Rules later). [6]
- Timeline (F14) shows share activity next to copies and notes. [later]

**Read-write (milestone 7)**
- Edit a shared file on the laptop and the save goes back to the desktop. An edit made against a version that is no longer current is never lost: it lands as "report (Laptop's edit 2026-12-24 14.02).docx" beside the newer one.
- Behind `files.write`, per share and per device, confirmed on the sharing device; the sharing device applies every change itself and keeps the replaced version in Previous versions.

## Read-write, sketched now so read-only does not block it (milestone 7)

- The sharing device stays the **single writer** of its folder. Another device sends a **proposal**: the path, the new file manifest, and the version of the file it edited (its manifest hash). The bytes come as chunks the sharing device fetches and verifies.
- The sharing device applies a proposal only if the file still has that base version; otherwise it writes the proposal as a conflict copy beside it. A new head follows either way. Creates, renames and deletes are proposals too, with the same base check; a delete of a changed file is refused and reported.
- Simulator invariant: **no lost update**. Every proposal the sharing device accepted is either the current content of its path or a conflict copy, and the replaced version stays in Previous versions.
- On the other devices, local edits (from the Files page in milestone 7; in File Explorer, through the Cloud Files provider's write notifications) become proposals queued offline and sent when the sharing device is reachable.

## Platforms

- **Windows (first):** `ReadDirectoryChangesW`, the USN journal, file ids, the Cloud Files API (`cfapi`) for Explorer. All of it is `unsafe` FFI in `tether-os`, every block with a `// SAFETY:` comment, as for the clipboard and the sandbox.
- **macOS:** FSEvents for change detection; File Provider (`NSFileProviderReplicatedExtension`) for Finder, which needs an app extension and signing. Compiled in CI; unverified until run on a Mac.
- **Linux:** inotify (fanotify where allowed); a FUSE mount (`fuser`) for file managers. Compiled; unverified.
- Sharing and the Files page work on every platform once change detection compiles. Only the file-manager integration differs.

## Limits

| | |
| --- | --- |
| Shares | 32 per device; 32 shares received from each device |
| A share | up to 1,000,000 entries, path depth 64, names 255 bytes (cleaned as Drop's `safe_name`), files up to 256 GiB (Drop's item limit) |
| Directory pages | up to 4,096 entries and 1 MiB each |
| Metadata per received share | 512 MB |
| Heads | at most 1 published per share per second; at most 8 received per share per second per peer, the rest dropped |
| Hashing | a bounded pool at below-normal priority; files over 1 GiB hashed by one thread with progress |
| Fetches | Drop's windows and rate limits (16 chunk requests per peer per connection, 4,096 a second) |
| Previous versions | 30 days, within the quota |

## Simulator invariants

A Drive model in `tether-sim`. Sharing devices mutate a model file system at random (create, modify, delete, rename, move folders, big directories), publish heads, and stop and restart shares. Other devices browse, open, pin and evict, under partitions, reordering and crashes. The adversary replays old heads, forges heads and blobs, asks for shares it was never given, and keeps asking after it is unticked or revoked.

- **Converge to the source:** once the network heals, every device that may read a share holds a tree equal to the sharing device's latest head, and the tree it built from diffs equals one built from scratch (oracle).
- **Never backwards:** no device ever accepts a head with a lower version than one it accepted, and replays never change what it shows.
- **Access:** a blob of a share is served only to a device for which `may_read` holds at that moment, judged against what the sharing device itself signed. After a stop or a revocation it is never served again, by the sharing device or by any honest cache.
- **Integrity:** no device ever stores or shows a blob that fails its hash.
- **Cache:** a pinned file is never evicted; the store never passes the quota; a file that is open is never evicted under its reader.
- **Read-write (milestone 7):** no lost update, as above.

Property tests in `tether-core`: tree diff and patch round-trip over random trees and mutations; page splitting is stable (one insert changes O(1) pages); the exclusion rules and blocked places (path tricks, case, short names such as `PROGRA~1`, trailing dots, alternate data streams, Unicode look-alikes).

## Measurements (published with hardware and method)

- First scan: files per second and MB/s hashed, for 100,000 small files and for one 20 GB file.
- Change to visible: from a save on one device to the new version on the other, p50 and p99.
- Time to first byte opening an uncached 1 GB file; throughput of a full fetch; an open served from the cache.
- Cold browse of a 100,000-entry share once its metadata is in; metadata transfer size for that share.
- Clipboard latency during a large Drive fetch (must stay at its normal p99).

On one machine first (two profiles), stated as such; between the two machines when the laptop is at hand.

## Build order

1. **Core:** `ShareId`, `DriveShare`, `DriveStop`, `Capability::FilesRead`; `drive::shares` and `may_read`; `SignedHead` with rollback state; tree pages, manifests, diff and patch; exclusion rules and blocked places; the simulator Drive model and its invariants, with mutation checks.
2. **Daemon, sharing side:** the scanner, metadata cache (sealed), watcher and USN catch-up, serving from the original with re-verification, previous versions, heads, control protocol v15 (`DriveShares`, `DriveShare`, `DriveStop`, `DriveList`, `DriveRead`, `DrivePin`, events), and `tether drive`.
3. **Daemon, receiving side:** tree replication by diff, range reads with read-ahead, cache with pins and eviction under the shared quota, prefetch, the swarm, losing access. End-to-end tests with two daemons.
4. **App:** Shared folders on the Files page (share sheet with the left-out preview, browser, search, preview, save, keep offline, versions, activity); Devices card summary; notifications.
5. **File Explorer** (Cloud Files API in `tether-os`): sync root, placeholders filled on demand, hydration from range fetches, pins and Free up space, read-only and the programs rule enforced by the provider. Measurements on one machine.
6. **Working with the rest:** Run on… a Drive file on the device that has it, Drive files on the shelf, change notifications.
7. **Read-write:** proposals, conflict copies, `files.write`, the no-lost-update invariant.

The laptop run (two machines, the measurements between them) happens whenever the laptop is at hand.

### As built: milestone 1 (2026-12-24)

- `tether_core::drive` holds `ShareId`, `Share`, `Drives` (shares and grants resolved from the log, `may_read`, `may_hold`), `Head`, `SignedHead` (domain `tether/drive-head/v1`) and `Heads` (offer, floors with roots, freezes, `forget_unreadable`). `OpKind::DriveShare` / `DriveStop` and `Capability::FilesRead` are at the end of their enums; `OpLog::drive_shares` counts only effective operations and only an author's own stop.
- `drive::tree`: content-addressed nodes (`Page` of sorted entries, `Index` of child pages, split where a name's hash hits 1 in 512) and file manifests (inline up to 4 KiB, otherwise chunk refs), every blob decoded only after its hash and limits check. `Replica` keeps the blobs of a share with a completeness set, so `want` and `settle` walk only what is not yet complete; `diff` walks only unequal hashes; `retain` drops old versions. Property tests: a diff carries one tree into the other, and a replica filled step by step equals one built at once.
- `drive::rules`: blocked places (drive roots, system folders, home itself, any folder holding one), left-out files (secrets and private keys, clutter, temporary, hidden), the programs rule, and a gitignore subset with bounds.
- Simulator (`tether-sim/src/drive.rs`): devices share, tick and untick, stop, change files and publish; heads travel between devices; trees are fetched from the sharing device or any copy, with a bad device answering first at random; the adversary replays, forges and tampers with heads, poisons blobs and probes. Checked at every serve (against the sharing device's own signed operations), every accepted head (genuinely signed, never lower), and at the end (shares and readers equal an oracle; readers hold the latest head and a complete, equal tree; everyone else holds nothing). Mutation checks, 300 seeds each, all caught: `may_read` ignoring grants (208 seeds failed), heads allowed to go back (22), head signatures unchecked (101), blob hashes unchecked (200), stops ignored (30), lost access keeping heads (8).
- Found by the simulator: a device given access again before the author published anything new refused the current head as old (seed 9924). Fixed with the floor's root, above.
- Not yet: a share's 30-day previous versions in the serving rule (the sharing device keeps every version's blobs in the model), and a cap on heads received per peer per second (milestone 2, in the daemon).

## Out of scope for the first version

Sharing with other people (Spaces, P8); devices on another network (P5 relay); mounting a share as a drive letter; syncing a share both ways without a single writer (multi-master folders); app-specific merging inside files (a conflict is a copy, not a merge); streaming media transcoding (Compute can convert a file instead).

## Threat model

```
Feature: Drive (F12): a device shares a folder (read-only first) with chosen devices; they
  receive its tree (Merkle directory pages under a head signed by the sharing device) and
  fetch file contents on demand, verified by hash, cached under Drop's quota. tether-core
  drive (shares, may_read, heads, tree, exclusion rules), tetherd drive (scanner, watcher,
  serving, cache), tether-os (change journal, Cloud Files provider), the Files page,
  `tether drive`.
Capability it needs: files.read, per share and per device, off by default; files.write
  (milestone 7), separately, confirmed on the sharing device. A Grant applies only to its
  signer, so no other device can share anything on it.
What an attacker gains if it is abused: the contents of folders the user never meant to
  share (keys, documents); files changed under the user (read-write); a crafted file
  that runs when opened; a full disk or a hung daemon on a receiving device; old,
  vulnerable versions of files presented as current.
Who could abuse it: a compromised member (asks for shares it was not given, keeps asking
  after a stop or revoke, sends forged or replayed heads and blobs, floods heads or huge
  directories); a program on the sharing device that swaps a file for a link while it is
  scanned; a crafted file name from a peer (path tricks); someone on the network (gets
  nothing: rule 1).
Mitigations:
  - Nothing shared by default; a grant per share and per device, signed by the sharing
    device; may_read checked on every request and judged by the simulator; stop and revoke
    end serving at once, and honest receivers drop what they cached.
  - Blocked places and excluded-by-default secrets, shown before confirming; links never
    followed; paths opened relative to the share root by handle, refusing reparse points
    (no swap-to-link race); the local path never leaves the device.
  - Integrity: every page, manifest and chunk verified by hash back to a signed head;
    strictly increasing versions stored per share (no rollback); a double-signed version
    stops the share and is reported.
  - "Not here" for anything not reachable from an allowed head, the same as for a blob
    not held (no probing).
  - Names from peers rebuilt with Drop's safe_name rules; files written only under their
    own new folder; the Mark of the Web on every saved copy; programs not openable from a
    share unless allowed per share on the receiving device; Tether never opens a file
    itself.
  - Bounded: entries, depth, page size, metadata per share, heads per second, quota and
    free-space line, hashing at low priority; Drive traffic in its own priority classes,
    never ahead of sync.
Limits: see "Limits" above.
Test or invariant proving the main property: the simulator Drive model (access judged
  against the sharing device's own grants; never backwards under replay; convergence to
  the latest head; no forged blob stored), with mutation checks; property tests on tree
  diff and the exclusion rules; end-to-end tests with two daemons (a share not granted
  gets "not here"; stop and revoke end access; a link swapped in during a scan is not
  followed; a replayed head is refused).
Residual risk the user should know about: whatever is in a shared folder is readable by
  every device it is shared with, including files added later; a compromised device you
  shared with keeps whatever it already fetched; the exclusion rules catch common secret
  files, not every secret; file names and sizes in a share are visible to the devices it
  is shared with even before they open anything; read-write (later) lets those devices
  change the folder, with every replaced version kept for 30 days.
```
