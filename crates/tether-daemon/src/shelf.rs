//! Drop (F4), the daemon side of the shared shelf. Design:
//! docs/drop-design.md; threat model: docs/SECURITY.md ("Drop: the shared shelf").
//!
//! The shelf itself is a function of the log (`OpLog::shelf`). This module
//! moves the bytes:
//!
//! - **Adding** a file or folder chunks it (FastCDC), seals every chunk and the
//!   manifest into the chunk store (`chunks.rs`), and signs a ~200-byte
//!   `ShelfAdd` that names the manifest by its root.
//! - **Serving**: a peer's `GetBlob` is answered only for a live item's
//!   manifest or one of its chunks, from the store, after the session layer
//!   has checked the peer is an active member.
//! - **Fetching** asks connected peers for the manifest, then for the chunks
//!   the store lacks, through `tether_core::fetch::Fetch` (window, ticketed
//!   requests, every chunk verified). Interrupted transfers resume by asking
//!   for what is still missing. Items up to 64 MB are fetched as soon as they
//!   appear; bigger ones when asked.
//! - **Garbage collection** deletes blobs no live item uses (removed, expired,
//!   from a revoked device), sparing anything written in the last hour.
//! - **Quota**: the store holds at most 10 GB or 10 % of its disk, whichever
//!   is smaller, and a fetch never leaves less than 2 GB free on the disk.
//! - **Saving out** assembles a fetched item from verified chunks into a new
//!   file (or folder) under Downloads\Tether, with names rebuilt to be safe,
//!   never overwriting anything, and marked as downloaded on Windows.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use fastcdc::v2020::StreamCDC;
use quinn::Connection;
use tether_core::content;
use tether_core::fetch::{Answer, Fetch, Verdict, WINDOW};
use tether_core::shelf::{
    chunk_hash, safe_name, safe_path, ChunkRef, Entry, Manifest, ShelfKind, ShelfRef, CHUNK_AVG, CHUNK_MAX, CHUNK_MIN,
    DEFAULT_TTL_MS, MAX_ENTRIES, MAX_INLINE_BYTES, MAX_ITEM_BYTES, MAX_MANIFEST_BYTES, PREFETCH_MAX_BYTES,
};
use tether_core::{Blob, DeviceId, Op, OpKind, ShelfItem};
use tether_ipc::{
    Event, ShelfEntry, ShelfId, TransferState, MAX_SHELF_ENTRIES, MAX_SHELF_ITEMS, MAX_SHELF_READ, SHELF_PREVIEW_CHARS,
};
use tokio::sync::{broadcast, mpsc, Notify, Semaphore};
use tracing::{debug, info, warn};

use crate::chunks::ChunkStore;
use crate::ctx::Ctx;
use crate::net;

/// The shelf store's cap: this, or a tenth of its disk, whichever is smaller.
pub const QUOTA_MAX: u64 = 10_000_000_000;
/// A fetch never leaves less than this free on the disk (decided with the
/// owner, 2026-11-27, instead of Pulse's 5 GB / 5 % warning line).
pub const KEEP_FREE: u64 = 2_000_000_000;
/// Blobs written this recently are never collected (an item being added or
/// fetched has blobs that no live item names yet).
const GC_GRACE: Duration = Duration::from_secs(3600);
/// The background loop looks again at least this often (expiry, retries).
const TICK: Duration = Duration::from_secs(30);
/// Garbage collection runs at most this often (and after items leave).
const GC_EVERY: Duration = Duration::from_secs(600);
/// A transfer with nobody to ask gives up after this long; it resumes when a
/// device connects.
const STALL_LIMIT: Duration = Duration::from_secs(60);
/// A preview waits this long for a device that has what it needs.
const PREVIEW_LIMIT: Duration = Duration::from_secs(15);
/// Progress events per transfer, at most one per this long.
const PROGRESS_EVERY: Duration = Duration::from_millis(250);
/// How often a running transfer checks the item is still on the shelf.
const LIVE_CHECK: Duration = Duration::from_secs(2);
/// Disk space is read again after this long.
const SPACE_EVERY: Duration = Duration::from_secs(10);
/// Longest path the app may hand over.
const MAX_PATH_BYTES: usize = 32 << 10;

#[derive(Debug, Clone)]
struct Transfer {
    have: u64,
    total: u64,
    state: TransferState,
}

/// What may be served: live items' roots, and the chunks of those whose
/// manifest is here.
#[derive(Default)]
struct Serving {
    roots: HashSet<[u8; 32]>,
    chunks: HashSet<[u8; 32]>,
}

#[derive(Clone, Copy)]
struct Space {
    cap: u64,
    /// Free bytes on the disk at the last reading (`None` in memory), and
    /// what the store held then.
    free: Option<u64>,
    used_at_read: u64,
    read: Option<Instant>,
}

pub struct Shelf {
    pub store: ChunkStore,
    manifests: Mutex<HashMap<[u8; 32], Arc<Manifest>>>,
    transfers: Mutex<HashMap<[u8; 32], Transfer>>,
    serving: RwLock<Serving>,
    space: Mutex<Space>,
    /// Something changed: the background loop looks again.
    pub wake: Notify,
    /// Blob requests in flight per connection (by QUIC stable id), at most
    /// the fetch window across every transfer, so sync always has streams.
    permits: Mutex<HashMap<usize, Arc<Semaphore>>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl Shelf {
    pub fn new(store: ChunkStore) -> Self {
        Self {
            store,
            manifests: Mutex::new(HashMap::new()),
            transfers: Mutex::new(HashMap::new()),
            serving: RwLock::new(Serving::default()),
            space: Mutex::new(Space { cap: QUOTA_MAX, free: None, used_at_read: 0, read: None }),
            wake: Notify::new(),
            permits: Mutex::new(HashMap::new()),
        }
    }

    /// The blob request permits for one connection.
    pub fn permits(&self, connection: usize) -> Arc<Semaphore> {
        lock(&self.permits).entry(connection).or_insert_with(|| Arc::new(Semaphore::new(WINDOW))).clone()
    }

    pub fn connection_closed(&self, connection: usize) {
        lock(&self.permits).remove(&connection);
    }

    /// An item's manifest, if the store holds it (decoded once, then kept).
    pub(crate) fn manifest(&self, root: &[u8; 32]) -> Option<Arc<Manifest>> {
        if let Some(m) = lock(&self.manifests).get(root) {
            return Some(m.clone());
        }
        let bytes = self.store.get(Blob::Manifest, root)?;
        let m = Arc::new(Manifest::decode(&bytes, *root).ok()?);
        lock(&self.manifests).insert(*root, m.clone());
        Some(m)
    }

    /// Bytes of an item held here, counting each distinct chunk once.
    pub(crate) fn have(&self, item: &ShelfItem) -> u64 {
        if item.text.is_some() {
            return item.size;
        }
        let Some(m) = self.manifest(&item.item.root) else { return 0 };
        let mut seen = HashSet::new();
        m.entries
            .iter()
            .flat_map(|e| &e.chunks)
            .filter(|c| seen.insert(c.hash) && self.store.has(Blob::Chunk, &c.hash))
            .map(|c| u64::from(c.len))
            .sum()
    }

    pub(crate) fn complete(&self, item: &ShelfItem) -> bool {
        item.text.is_some()
            || self
                .manifest(&item.item.root)
                .is_some_and(|m| m.entries.iter().flat_map(|e| &e.chunks).all(|c| self.store.has(Blob::Chunk, &c.hash)))
    }

    /// The cap and the disk's free space, read again every few seconds.
    fn space(&self) -> Space {
        let mut s = lock(&self.space);
        if s.read.is_some_and(|t| t.elapsed() < SPACE_EVERY) {
            return *s;
        }
        if let Some((free, total)) = self.store.dir().and_then(tether_os::health::disk_space) {
            s.cap = QUOTA_MAX.min(total / 10);
            s.free = Some(free);
            s.used_at_read = self.store.bytes();
        }
        s.read = Some(Instant::now());
        *s
    }

    /// Room for `more` bytes in the store, or why not: within the quota, and
    /// leaving at least [`KEEP_FREE`] on the disk (decided with the owner).
    fn room_for(&self, more: u64) -> Result<()> {
        let space = self.space();
        let used = self.store.bytes();
        if let Some(free) = space.free {
            // Free space is read every few seconds; count what was written since.
            let free_now = free.saturating_sub(used.saturating_sub(space.used_at_read));
            if free_now.saturating_sub(more) < KEEP_FREE {
                bail!(
                    "this device is low on disk space ({} MB free; the shelf keeps {} GB free)",
                    free_now / 1_000_000,
                    KEEP_FREE / 1_000_000_000
                );
            }
        }
        if used.saturating_add(more) > space.cap {
            bail!("the shelf store is full ({} MB of {} MB)", used / 1_000_000, space.cap / 1_000_000);
        }
        Ok(())
    }

    /// Rebuild what may be served from the live items.
    fn refresh_serving(&self, live: &[ShelfItem]) {
        let mut serving = Serving::default();
        for item in live.iter().filter(|i| i.text.is_none()) {
            serving.roots.insert(item.item.root);
            if let Some(m) = self.manifest(&item.item.root) {
                serving.chunks.extend(m.entries.iter().flat_map(|e| e.chunks.iter().map(|c| c.hash)));
            }
        }
        *self.serving.write().unwrap_or_else(|p| p.into_inner()) = serving;
    }

    /// A blob for a peer, if it belongs to a live item and is here. Blocking.
    pub fn serve(&self, blob: Blob, hash: &[u8; 32]) -> Option<zeroize::Zeroizing<Vec<u8>>> {
        let allowed = {
            let s = self.serving.read().unwrap_or_else(|p| p.into_inner());
            match blob {
                Blob::Manifest => s.roots.contains(hash),
                Blob::Chunk => s.chunks.contains(hash),
            }
        };
        if allowed {
            self.store.get(blob, hash)
        } else {
            None
        }
    }

    /// Delete every blob no live item uses, except recent ones. Blocking.
    fn collect(&self, live: &[ShelfItem], grace: Duration) -> usize {
        let mut keep: HashSet<(Blob, [u8; 32])> = HashSet::new();
        for item in live.iter().filter(|i| i.text.is_none()) {
            keep.insert((Blob::Manifest, item.item.root));
            if let Some(m) = self.manifest(&item.item.root) {
                keep.extend(m.entries.iter().flat_map(|e| e.chunks.iter().map(|c| (Blob::Chunk, c.hash))));
            }
        }
        let mut removed = 0;
        for (blob, hash) in self.store.keys() {
            if !keep.contains(&(blob, hash)) && !self.store.is_recent(blob, &hash, grace) {
                self.store.remove(blob, &hash);
                if blob == Blob::Manifest {
                    lock(&self.manifests).remove(&hash);
                }
                removed += 1;
            }
        }
        let live_roots: HashSet<[u8; 32]> = live.iter().map(|i| i.item.root).collect();
        lock(&self.manifests).retain(|root, _| live_roots.contains(root));
        removed
    }

    /// Chunk one file into the store. Blocking.
    fn chunk_file(&self, path: &Path, rel: String) -> Result<Entry> {
        let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
        let mut chunks = Vec::new();
        let mut size = 0u64;
        for chunk in StreamCDC::new(file, CHUNK_MIN as usize, CHUNK_AVG as usize, CHUNK_MAX as usize) {
            let chunk = chunk.map_err(|e| anyhow!("reading {}: {e}", path.display()))?;
            let hash = chunk_hash(&chunk.data);
            self.store.put(Blob::Chunk, &hash, &chunk.data)?;
            size += chunk.data.len() as u64;
            chunks.push(ChunkRef { hash, len: chunk.data.len() as u32 });
            if chunks.len() > tether_core::shelf::MAX_CHUNKS {
                bail!("{} is too large for the shelf", path.display());
            }
        }
        Ok(Entry { path: rel, size, chunks })
    }
}

/// The files of a folder, depth first in name order, as (path on disk, safe
/// relative path). Links are skipped (they could point anywhere, or loop);
/// a name that is not safe on every OS is rebuilt, and kept distinct from its
/// neighbours. Empty folders are not kept.
fn walk(root: &Path) -> Result<Vec<(PathBuf, String, u64)>> {
    let mut out = Vec::new();
    let mut stack: Vec<(PathBuf, Vec<String>)> = vec![(root.to_path_buf(), Vec::new())];
    while let Some((dir, rel)) = stack.pop() {
        if rel.len() >= 32 {
            bail!("the folder is nested too deeply for the shelf");
        }
        let mut entries: Vec<fs::DirEntry> = fs::read_dir(&dir)?.collect::<std::io::Result<_>>()?;
        entries.sort_by_key(|e| e.file_name());
        let mut used: HashSet<String> = HashSet::new();
        let mut subdirs = Vec::new();
        for entry in entries {
            let meta = fs::symlink_metadata(entry.path())?;
            if meta.file_type().is_symlink() || !(meta.is_file() || meta.is_dir()) {
                continue;
            }
            let mut name = safe_name(&entry.file_name().to_string_lossy());
            let mut n = 2;
            while !used.insert(name.to_lowercase()) {
                name = safe_name(&format!("{} ({n})", safe_name(&entry.file_name().to_string_lossy())));
                n += 1;
            }
            let mut path = rel.clone();
            path.push(name);
            if meta.is_dir() {
                subdirs.push((entry.path(), path));
            } else {
                out.push((entry.path(), path.join("/"), meta.len()));
                if out.len() > MAX_ENTRIES {
                    bail!("the folder has more than {MAX_ENTRIES} files");
                }
            }
        }
        stack.extend(subdirs.into_iter().rev());
    }
    Ok(out)
}

/// A name free in `dir`: `name`, else `stem (2).ext`, `stem (3).ext`, ...
fn free_name(dir: &Path, name: &str) -> PathBuf {
    let first = dir.join(name);
    if fs::symlink_metadata(&first).is_err() {
        return first;
    }
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name, ""),
    };
    (2..10_000)
        .map(|n| dir.join(safe_name(&format!("{stem} ({n}){ext}"))))
        .find(|p| fs::symlink_metadata(p).is_err())
        .unwrap_or_else(|| dir.join(safe_name(&format!("{stem} ({:08x}){ext}", getrandom::u32().unwrap_or(0)))))
}

/// Mark a file as downloaded from another computer (the Mark of the Web), so
/// SmartScreen and Office treat it with care. Best effort: drives without
/// alternate data streams (FAT, exFAT) cannot carry it.
#[cfg(windows)]
fn mark_downloaded(path: &Path) {
    let mut stream = path.as_os_str().to_owned();
    stream.push(":Zone.Identifier");
    if let Err(e) = fs::write(&stream, b"[ZoneTransfer]\r\nZoneId=3\r\n") {
        warn!(error = %e, "could not mark a saved file as downloaded");
    }
}

#[cfg(not(windows))]
fn mark_downloaded(_path: &Path) {
    // macOS quarantine and Linux have no equivalent wired up yet (follow-up).
}

/// Write `entry` from the store into a new file at `path`, never replacing
/// anything: the name is claimed first, the bytes go to a temporary file
/// beside it, which is flushed and renamed over the claim.
pub(crate) fn write_entry(store: &ChunkStore, entry: &Entry, path: &Path) -> Result<()> {
    let dir = path.parent().ok_or_else(|| anyhow!("no folder to write into"))?;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    let tmp = dir.join(format!(".tether-{:016x}.part", getrandom::u64().unwrap_or(0)));
    let result = (|| -> Result<()> {
        let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        for c in &entry.chunks {
            let bytes = store.get(Blob::Chunk, &c.hash).ok_or_else(|| anyhow!("a piece of it is missing"))?;
            f.write_all(&bytes)?;
        }
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
        let _ = fs::remove_file(path);
    }
    result?;
    mark_downloaded(path);
    Ok(())
}

fn default_save_dir() -> Result<PathBuf> {
    let downloads = dirs::download_dir()
        .or_else(|| dirs::home_dir().map(|h| h.join("Downloads")))
        .ok_or_else(|| anyhow!("could not find the Downloads folder"))?;
    Ok(downloads.join("Tether"))
}

fn is_link(text: &str) -> bool {
    (text.starts_with("https://") || text.starts_with("http://"))
        && text.len() > 8
        && !text.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn preview(text: &str) -> String {
    text.chars().map(|c| if c.is_control() { ' ' } else { c }).take(SHELF_PREVIEW_CHARS).collect()
}

impl Ctx {
    /// The live shelf now.
    fn live_shelf(&self) -> Vec<ShelfItem> {
        let now = self.clock.now_ms();
        self.lock().log.shelf(now)
    }

    pub(crate) fn shelf_item(&self, id: ShelfId) -> Result<ShelfItem> {
        self.live_shelf()
            .into_iter()
            .find(|i| i.item.device == id.author && i.item.seq == id.seq)
            .ok_or_else(|| anyhow!("that item is not on the shelf"))
    }

    /// The shelf for the app: newest first, with what of each is here.
    pub fn shelf_list(&self) -> Vec<ShelfEntry> {
        let items = self.live_shelf();
        let transfers = lock(&self.shelf.transfers).clone();
        items
            .into_iter()
            .take(MAX_SHELF_ITEMS)
            .map(|i| ShelfEntry {
                id: ShelfId { author: i.item.device, seq: i.item.seq },
                kind: i.kind,
                name: i.name.clone(),
                size: i.size,
                root: i.item.root,
                preview: i.text.as_deref().map(preview),
                added: i.added,
                pinned: i.pinned,
                expires_ms: i.expires_ms,
                have: self.shelf.have(&i),
                transfer: transfers.get(&i.item.root).map(|t| t.state.clone()),
            })
            .collect()
    }

    /// Sign a shelf operation, store it, and tell everyone. Returns it to broadcast.
    fn shelf_op(&self, kind: OpKind) -> Result<Op> {
        let now = self.clock.now_ms();
        let op = {
            let mut s = self.lock();
            if s.log.is_revoked() {
                bail!("this device was removed from its group");
            }
            let op = s.log.append_local(kind, now).map_err(|e| anyhow!("{e:?}"))?;
            Ctx::persist_all(&mut s, std::slice::from_ref(&op));
            op
        };
        self.shelf_changed();
        Ok(op)
    }

    /// The shelf changed (here or from a peer): serve what is live now, and
    /// let the background loop look again.
    pub fn shelf_changed(&self) {
        let live = self.live_shelf();
        self.shelf.refresh_serving(&live);
        self.shelf.wake.notify_one();
        self.jobs_wake.notify_one(); // a job's input may have arrived or gone
        self.emit(Event::ShelfChanged);
    }

    /// Put a file or folder on the shelf. Blocking (it reads and seals the
    /// whole item): call it off the async runtime.
    pub fn shelf_add_path(&self, path: &str) -> Result<(ShelfId, Op)> {
        if path.len() > MAX_PATH_BYTES {
            bail!("that path is too long");
        }
        let path = Path::new(path);
        if !path.is_absolute() {
            bail!("the path must be absolute");
        }
        if self.lock().log.is_revoked() {
            bail!("this device was removed from its group");
        }
        // The top level may be a link the user chose; links inside a folder are skipped.
        let meta = fs::metadata(path).with_context(|| format!("reading {}", path.display()))?;
        let name = safe_name(&path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default());
        let (kind, manifest) = if meta.is_file() {
            if meta.len() > MAX_ITEM_BYTES {
                bail!("that file is too large for the shelf");
            }
            self.shelf.room_for(meta.len())?;
            (ShelfKind::File, Manifest { entries: vec![self.shelf.chunk_file(path, String::new())?] })
        } else if meta.is_dir() {
            let files = walk(path)?;
            let total: u64 = files.iter().map(|f| f.2).fold(0, u64::saturating_add);
            if total > MAX_ITEM_BYTES {
                bail!("that folder is too large for the shelf");
            }
            self.shelf.room_for(total)?;
            let entries =
                files.into_iter().map(|(p, rel, _)| self.shelf.chunk_file(&p, rel)).collect::<Result<Vec<_>>>()?;
            (ShelfKind::Folder, Manifest { entries })
        } else {
            bail!("only files and folders can go on the shelf");
        };
        let encoded = manifest.encode();
        if encoded.len() > MAX_MANIFEST_BYTES || !manifest.within_limits() {
            bail!("that item has too many files or pieces for the shelf");
        }
        let root = manifest.root();
        self.shelf.store.put(Blob::Manifest, &root, &encoded)?;
        let size = manifest.size();
        let op = self.shelf_op(OpKind::ShelfAdd { kind, name, size, root, text: None, ttl_ms: DEFAULT_TTL_MS })?;
        let chunks = manifest.entries.iter().flat_map(|e| &e.chunks).map(|c| c.hash).collect::<HashSet<_>>().len();
        info!(seq = op.seq, size, files = manifest.entries.len(), chunks, "put an item on the shelf");
        Ok((ShelfId { author: op.device, seq: op.seq }, op))
    }

    /// Put text or a link on the shelf. Secrets stay on this device.
    pub fn shelf_add_text(&self, text: &str) -> Result<(ShelfId, Op)> {
        let text = text.trim_end_matches(['\r', '\n']);
        if text.is_empty() {
            bail!("there is nothing to put on the shelf");
        }
        if text.len() > MAX_INLINE_BYTES {
            bail!("that text is too long for the shelf (64 KB); put it in a file");
        }
        if let Some(kind) = content::secret_kind(text) {
            bail!("that looks like a secret ({kind}); it stays on this device");
        }
        let kind = if is_link(text) { ShelfKind::Link } else { ShelfKind::Text };
        let first = text.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("");
        let name = safe_name(&first.chars().take(60).collect::<String>());
        let op = self.shelf_op(OpKind::ShelfAdd {
            kind,
            name,
            size: text.len() as u64,
            root: tether_core::shelf::text_root(text),
            text: Some(text.to_string()),
            ttl_ms: DEFAULT_TTL_MS,
        })?;
        Ok((ShelfId { author: op.device, seq: op.seq }, op))
    }

    pub fn shelf_remove(&self, id: ShelfId) -> Result<Op> {
        let item = self.shelf_item(id)?.item;
        self.shelf_op(OpKind::ShelfRemove { item })
    }

    pub fn shelf_pin(&self, id: ShelfId, pinned: bool) -> Result<Op> {
        let item = self.shelf_item(id)?.item;
        self.shelf_op(OpKind::ShelfPin { item, pinned })
    }

    /// Put a text or link item on this device's clipboard (an explicit local
    /// action, like copying a history item here).
    pub fn shelf_copy(&self, id: ShelfId) -> Result<()> {
        let text = self.shelf_item(id)?.text.ok_or_else(|| anyhow!("only text and links can be copied; save files"))?;
        self.deliver(crate::ctx::Delivered::Text(text));
        Ok(())
    }

    /// Fetch an item now (no size limit). Returns at once; progress follows as events.
    pub fn shelf_fetch(&self, id: ShelfId) -> Result<()> {
        let item = self.shelf_item(id)?;
        if item.text.is_some() || self.shelf.complete(&item) {
            return Ok(());
        }
        lock(&self.shelf.transfers).remove(&item.item.root); // forget a failure: the user asked again
        start_transfer(self, item.item.root, item.size);
        Ok(())
    }

    /// Write a fetched item out. Blocking.
    pub fn shelf_save(&self, id: ShelfId, to: Option<&str>) -> Result<PathBuf> {
        let item = self.shelf_item(id)?;
        if item.text.is_some() {
            bail!("text and links are copied, not saved");
        }
        let dir = match to {
            Some(to) => {
                let dir = PathBuf::from(to);
                if to.len() > MAX_PATH_BYTES || !dir.is_absolute() || !dir.is_dir() {
                    bail!("save into an existing folder (an absolute path)");
                }
                dir
            }
            None => {
                let dir = default_save_dir()?;
                fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
                dir
            }
        };
        let manifest = self.shelf.manifest(&item.item.root).ok_or_else(|| anyhow!("that item is not here yet"))?;
        if !self.shelf.complete(&item) {
            bail!("that item is not all here yet");
        }
        // Names were checked when the operation arrived; rebuild them anyway.
        let name = safe_name(&item.name);
        let target = free_name(&dir, &name);
        match item.kind {
            ShelfKind::File => {
                let entry = manifest.entries.first().ok_or_else(|| anyhow!("that item has no file"))?;
                write_entry(&self.shelf.store, entry, &target)?;
            }
            ShelfKind::Folder => {
                fs::create_dir(&target).with_context(|| format!("creating {}", target.display()))?;
                for entry in &manifest.entries {
                    let parts = safe_path(&entry.path).ok_or_else(|| anyhow!("a file in it has an unsafe name"))?;
                    let mut path = target.clone();
                    for p in &parts {
                        path.push(safe_name(p));
                    }
                    if let Some(parent) = path.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    write_entry(&self.shelf.store, entry, &path)?;
                }
            }
            ShelfKind::Text | ShelfKind::Link => unreachable!("handled above"),
        }
        info!(seq = item.item.seq, "saved a shelf item");
        Ok(target)
    }

    /// The manifest of a file or folder item, fetched if need be (a preview).
    async fn preview_manifest(&self, id: ShelfId) -> Result<([u8; 32], Arc<Manifest>)> {
        let item = self.shelf_item(id)?;
        if item.text.is_some() {
            bail!("text and links are shown on the shelf itself");
        }
        let root = item.item.root;
        let m = manifest_for(self, root, PREVIEW_LIMIT)
            .await?
            .ok_or_else(|| anyhow!("no connected device has that item right now"))?;
        Ok((root, m))
    }

    /// The files of an item (path and size), for a preview.
    pub async fn shelf_entries(&self, id: ShelfId) -> Result<Vec<(String, u64)>> {
        let (_, m) = self.preview_manifest(id).await?;
        Ok(m.entries.iter().take(MAX_SHELF_ENTRIES).map(|e| (e.path.clone(), e.size)).collect())
    }

    /// Bytes `offset..offset + len` of one file of an item, for a preview.
    /// Fetches only the chunks covering that range (into the sealed store,
    /// where they count towards the item); writes nothing anywhere else.
    pub async fn shelf_read(&self, id: ShelfId, file: &str, offset: u64, len: u32) -> Result<Vec<u8>> {
        let (root, m) = self.preview_manifest(id).await?;
        let entry = m.entries.iter().find(|e| e.path == file).ok_or_else(|| anyhow!("that item has no such file"))?;
        if offset >= entry.size || len == 0 {
            return Ok(Vec::new());
        }
        let end = offset.saturating_add(u64::from(len.min(MAX_SHELF_READ))).min(entry.size);
        let mut covering: Vec<(u64, ChunkRef)> = Vec::new();
        let mut pos = 0u64;
        for c in &entry.chunks {
            let next = pos + u64::from(c.len);
            if next > offset && pos < end {
                covering.push((pos, *c));
            }
            if next >= end {
                break;
            }
            pos = next;
        }
        let refs: Vec<ChunkRef> = covering.iter().map(|(_, c)| *c).collect();
        let missing = refs.iter().any(|c| !self.shelf.store.has(Blob::Chunk, &c.hash));
        if missing {
            if !fetch_chunks(self, root, &refs, false, PREVIEW_LIMIT).await? {
                bail!("no connected device has that part of the item right now");
            }
            self.emit(Event::ShelfChanged); // more of it is here now
        }
        let c = self.clone();
        tokio::task::spawn_blocking(move || {
            let mut out = Vec::with_capacity((end - offset) as usize);
            for (start, chunk) in covering {
                let bytes =
                    c.shelf.store.get(Blob::Chunk, &chunk.hash).ok_or_else(|| anyhow!("a piece of it went missing"))?;
                let from = offset.saturating_sub(start) as usize;
                let to = ((end - start) as usize).min(bytes.len());
                out.extend_from_slice(&bytes[from.min(to)..to]);
            }
            Ok(out)
        })
        .await?
    }

    fn set_transfer(&self, root: [u8; 32], have: u64, total: u64, state: Option<TransferState>) {
        {
            let mut t = lock(&self.shelf.transfers);
            match &state {
                Some(s) => {
                    t.insert(root, Transfer { have, total, state: s.clone() });
                }
                None => {
                    t.remove(&root);
                }
            }
        }
        self.emit(Event::ShelfProgress { root, have, total, state });
    }
}

/// Start fetching `root` unless a transfer of it is already running.
pub(crate) fn start_transfer(ctx: &Ctx, root: [u8; 32], size: u64) {
    {
        let mut t = lock(&ctx.shelf.transfers);
        if t.get(&root).is_some_and(|t| t.state == TransferState::Fetching) {
            return;
        }
        t.insert(root, Transfer { have: 0, total: size, state: TransferState::Fetching });
    }
    let ctx = ctx.clone();
    tokio::spawn(async move {
        let outcome = transfer(&ctx, root).await;
        let (have, total) = lock(&ctx.shelf.transfers).get(&root).map_or((0, size), |t| (t.have, t.total));
        match outcome {
            Ok(true) => {
                info!(bytes = total, "fetched a shelf item");
                ctx.set_transfer(root, total, total, None);
                ctx.shelf_changed();
            }
            Ok(false) => ctx.set_transfer(root, have, total, Some(TransferState::Waiting)),
            Err(e) => {
                warn!(error = %e, "a shelf transfer stopped");
                ctx.set_transfer(root, have, total, Some(TransferState::Failed(e.to_string())));
            }
        }
    });
}

/// Where a transfer of `root` to this device stands: (have, total, state).
pub(crate) fn transfer_state(ctx: &Ctx, root: [u8; 32]) -> Option<(u64, u64, TransferState)> {
    lock(&ctx.shelf.transfers).get(&root).map(|t| (t.have, t.total, t.state.clone()))
}

/// Ask connected peers for an item's manifest, one after another.
async fn fetch_manifest(ctx: &Ctx, root: [u8; 32]) -> Option<Arc<Manifest>> {
    for (peer, conn) in ctx.peers() {
        match net::request_blob(ctx, &conn, Blob::Manifest, root).await {
            Ok(Some(bytes)) => match Manifest::decode(&bytes, root) {
                Ok(_) => {
                    let c = ctx.clone();
                    let saved = tokio::task::spawn_blocking(move || {
                        c.shelf.store.put(Blob::Manifest, &root, &bytes).map(|_| c.shelf.manifest(&root))
                    })
                    .await;
                    match saved {
                        Ok(Ok(m)) => return m,
                        Ok(Err(e)) => warn!(error = %e, "could not store a manifest"),
                        Err(e) => warn!(error = %e, "could not store a manifest"),
                    }
                    return None;
                }
                Err(e) => warn!(%peer, ?e, "a device sent a manifest that is not the item's; ignoring it"),
            },
            Ok(None) => {}
            Err(e) => debug!(%peer, error = %e, "could not ask for a manifest"),
        }
    }
    None
}

/// An item's manifest: from the store, or else from connected peers, waiting
/// up to `limit` for one that has it. `None` if nobody did.
async fn manifest_for(ctx: &Ctx, root: [u8; 32], limit: Duration) -> Result<Option<Arc<Manifest>>> {
    let mut events = ctx.events.subscribe();
    let started = Instant::now();
    loop {
        let local = {
            let c = ctx.clone();
            tokio::task::spawn_blocking(move || c.shelf.manifest(&root)).await?
        };
        if let Some(m) = local {
            return Ok(Some(m));
        }
        if let Some(m) = fetch_manifest(ctx, root).await {
            ctx.shelf_changed(); // the manifest is here: its chunks may be served
            return Ok(Some(m));
        }
        if started.elapsed() > limit {
            return Ok(None);
        }
        wait_for_devices(&mut events, Duration::from_secs(5)).await;
    }
}

/// Fetch every missing chunk of `root`. `Ok(true)` when all of it is here,
/// `Ok(false)` when nobody connected has what is missing (it resumes later).
async fn transfer(ctx: &Ctx, root: [u8; 32]) -> Result<bool> {
    let Some(manifest) = manifest_for(ctx, root, STALL_LIMIT).await? else { return Ok(false) };
    let chunks: Vec<ChunkRef> = manifest.entries.iter().flat_map(|e| e.chunks.iter().copied()).collect();
    fetch_chunks(ctx, root, &chunks, true, STALL_LIMIT).await
}

/// Fetch the chunks in `chunks` the store lacks, from every connected peer,
/// through `tether_core::fetch::Fetch`. With `report`, progress goes out as
/// `ShelfProgress` (a whole item's transfer); a preview's reads stay quiet.
async fn fetch_chunks(ctx: &Ctx, root: [u8; 32], chunks: &[ChunkRef], report: bool, limit: Duration) -> Result<bool> {
    let mut events = ctx.events.subscribe();
    let mut fetch: Fetch<DeviceId> = Fetch::new(chunks, |h| ctx.shelf.store.has(Blob::Chunk, h));
    let (tx, mut rx) = mpsc::unbounded_channel::<(u64, Result<Option<Vec<u8>>>)>();
    let mut conns: HashMap<DeviceId, Connection> = HashMap::new();
    let (mut last_progress, mut last_live, mut stalled_since) = (Instant::now(), Instant::now(), None::<Instant>);
    loop {
        // Follow the connections: new peers join, gone ones leave, a
        // reconnected one starts over (its unanswered requests are released).
        let now: HashMap<DeviceId, Connection> = ctx.peers().into_iter().collect();
        for (peer, conn) in &now {
            if conns.get(peer).map(Connection::stable_id) != Some(conn.stable_id()) {
                fetch.add_peer(*peer);
            }
        }
        for peer in conns.keys().filter(|p| !now.contains_key(p)).copied().collect::<Vec<_>>() {
            fetch.remove_peer(peer);
        }
        conns = now;

        if fetch.done() {
            return Ok(true);
        }
        if last_live.elapsed() >= LIVE_CHECK {
            last_live = Instant::now();
            if !ctx.live_shelf().iter().any(|i| i.item.root == root) {
                bail!("the item left the shelf");
            }
        }
        for r in fetch.next_requests() {
            let Some(conn) = conns.get(&r.peer).cloned() else { continue };
            let (tx, c) = (tx.clone(), ctx.clone());
            tokio::spawn(async move {
                let _ = tx.send((r.ticket, net::request_blob(&c, &conn, Blob::Chunk, r.hash).await));
            });
        }
        if fetch.stalled() {
            let since = *stalled_since.get_or_insert_with(Instant::now);
            if since.elapsed() > limit {
                return Ok(false);
            }
            if report {
                let (have, total) = fetch.progress();
                ctx.set_transfer(root, have, total, Some(TransferState::Waiting));
            }
            wait_for_devices(&mut events, Duration::from_secs(5)).await;
            continue;
        }
        stalled_since = None;
        tokio::select! {
            Some((ticket, result)) = rx.recv() => {
                let answer = match &result {
                    Ok(Some(bytes)) => Answer::Bytes(bytes),
                    Ok(None) => Answer::NotHere,
                    Err(_) => Answer::Failed,
                };
                match fetch.answer(ticket, answer) {
                    Verdict::Store(hash) => {
                        let Ok(Some(bytes)) = result else { unreachable!("only bytes are stored") };
                        ctx.shelf.room_for(bytes.len() as u64)?;
                        let c = ctx.clone();
                        tokio::task::spawn_blocking(move || c.shelf.store.put(Blob::Chunk, &hash, &bytes)).await??;
                    }
                    Verdict::Forged => warn!("a device sent a chunk that is not what it was asked for; not asking it again"),
                    Verdict::Nothing => {}
                }
                if report && last_progress.elapsed() >= PROGRESS_EVERY {
                    last_progress = Instant::now();
                    let (have, total) = fetch.progress();
                    ctx.set_transfer(root, have, total, Some(TransferState::Fetching));
                }
            }
            _ = wait_for_devices(&mut events, Duration::from_secs(5)) => {}
        }
    }
}

/// Wait until devices change (one connects or leaves) or `max` passes.
async fn wait_for_devices(events: &mut broadcast::Receiver<Event>, max: Duration) {
    let deadline = tokio::time::sleep(max);
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            _ = &mut deadline => return,
            e = events.recv() => match e {
                Ok(Event::DevicesChanged) | Err(broadcast::error::RecvError::Closed) => return,
                _ => {}
            }
        }
    }
}

/// The background loop: fetch small items ahead, notice expiry, collect garbage.
pub async fn shelf_loop(ctx: Ctx) {
    let mut events = ctx.events.subscribe();
    let mut last_gc: Option<Instant> = None;
    let mut seen: BTreeSet<ShelfRef> = BTreeSet::new();
    loop {
        let live = ctx.live_shelf();
        let now: BTreeSet<ShelfRef> = live.iter().map(|i| i.item).collect();
        let left = seen.difference(&now).count() > 0;
        if now != seen {
            if left {
                // Items expired or were removed while nobody looked.
                ctx.shelf.refresh_serving(&live);
                ctx.emit(Event::ShelfChanged);
            }
            seen = now;
        }

        // Fetch ahead: small files and folders, while sync runs and a device is connected.
        let paused = ctx.lock().paused;
        if !paused && !ctx.peers().is_empty() {
            for item in live.iter().filter(|i| i.text.is_none() && i.size <= PREFETCH_MAX_BYTES) {
                // A failed transfer (store full) waits until the user asks again.
                let busy = lock(&ctx.shelf.transfers)
                    .get(&item.item.root)
                    .is_some_and(|t| matches!(t.state, TransferState::Failed(_) | TransferState::Fetching));
                if !busy && !ctx.shelf.complete(item) {
                    start_transfer(&ctx, item.item.root, item.size);
                }
            }
        }

        if left || last_gc.map_or(true, |t| t.elapsed() >= GC_EVERY) {
            last_gc = Some(Instant::now());
            let c = ctx.clone();
            let live2 = live.clone();
            match tokio::task::spawn_blocking(move || c.shelf.collect(&live2, GC_GRACE)).await {
                Ok(0) => {}
                Ok(n) => info!(blobs = n, "removed shelf data no item uses"),
                Err(e) => warn!(error = %e, "shelf clean-up failed"),
            }
        }

        // Look again when the shelf changes, a device connects or leaves, or
        // after a while (expiry). Other events (typing in notes) are ignored.
        tokio::select! {
            _ = ctx.shelf.wake.notified() => {}
            _ = wait_for_devices(&mut events, TICK) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctx::tests::ctx;

    #[test]
    fn only_blobs_of_items_on_the_shelf_are_served_and_kept() {
        let (ctx, _) = ctx();
        let dir = std::env::temp_dir().join(format!("tether-serve-{}", getrandom::u64().unwrap()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("plan.bin");
        fs::write(&path, (0..600_000u64).map(|i| (i * 7919 % 251) as u8).collect::<Vec<u8>>()).unwrap();
        let (id, _) = ctx.shelf_add_path(&path.to_string_lossy()).unwrap();
        let root = ctx.shelf_item(id).unwrap().item.root;
        let chunk = ctx.shelf.manifest(&root).unwrap().entries[0].chunks[0].hash;
        assert!(ctx.shelf.serve(Blob::Manifest, &root).is_some());
        assert!(ctx.shelf.serve(Blob::Chunk, &chunk).is_some());

        // Held, but no item on the shelf names it: not served, and collected.
        let stray = b"left over from an item that expired".to_vec();
        ctx.shelf.store.put(Blob::Chunk, &chunk_hash(&stray), &stray).unwrap();
        assert!(ctx.shelf.serve(Blob::Chunk, &chunk_hash(&stray)).is_none());
        assert!(ctx.shelf.serve(Blob::Chunk, &[7; 32]).is_none());
        assert_eq!(ctx.shelf.collect(&ctx.live_shelf(), Duration::ZERO), 1);
        assert_eq!(ctx.shelf.collect(&ctx.live_shelf(), GC_GRACE), 0, "recent blobs are spared");
        assert!(ctx.shelf.store.has(Blob::Chunk, &chunk), "the live item's chunks stay");

        // Taken off the shelf: nothing of it is served any more, then it is collected.
        ctx.shelf_remove(id).unwrap();
        assert!(ctx.shelf.serve(Blob::Manifest, &root).is_none());
        assert!(ctx.shelf.serve(Blob::Chunk, &chunk).is_none());
        assert!(ctx.shelf.collect(&ctx.live_shelf(), Duration::ZERO) >= 2);
        assert_eq!(ctx.shelf.store.bytes(), 0);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn text_on_the_shelf_follows_the_content_policy() {
        let (ctx, _) = ctx();
        let err = ctx.shelf_add_text("AKIAIOSFODNN7EXAMPLE").unwrap_err().to_string();
        assert!(err.contains("stays on this device"), "{err}");
        assert!(ctx.shelf_add_text(&"x".repeat(MAX_INLINE_BYTES + 1)).is_err());
        let (id, _) = ctx.shelf_add_text("https://example.com/a").unwrap();
        let item = ctx.shelf_item(id).unwrap();
        assert_eq!((item.kind, item.name.as_str()), (ShelfKind::Link, "https___example.com_a"));
        let (id, _) = ctx.shelf_add_text("shopping\nmilk").unwrap();
        assert_eq!(ctx.shelf_item(id).unwrap().kind, ShelfKind::Text);
        assert!(ctx.shelf_save(id, None).is_err(), "text is copied, not saved");
    }

    #[test]
    fn folders_are_walked_safely() {
        let dir = std::env::temp_dir().join(format!("tether-walk-{}", getrandom::u64().unwrap()));
        fs::create_dir_all(dir.join("sub/deeper")).unwrap();
        fs::create_dir_all(dir.join("empty")).unwrap();
        fs::write(dir.join("a.txt"), b"a").unwrap();
        fs::write(dir.join("sub/b.txt"), b"bb").unwrap();
        fs::write(dir.join("sub/deeper/c.txt"), b"ccc").unwrap();
        let files = walk(&dir).unwrap();
        let rels: Vec<&str> = files.iter().map(|f| f.1.as_str()).collect();
        assert_eq!(rels, ["a.txt", "sub/b.txt", "sub/deeper/c.txt"]);
        assert!(files.iter().all(|f| safe_path(&f.1).is_some()));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn saved_names_never_replace_a_file() {
        let dir = std::env::temp_dir().join(format!("tether-free-{}", getrandom::u64().unwrap()));
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(free_name(&dir, "report.pdf"), dir.join("report.pdf"));
        fs::write(dir.join("report.pdf"), b"x").unwrap();
        assert_eq!(free_name(&dir, "report.pdf"), dir.join("report (2).pdf"));
        fs::write(dir.join("report (2).pdf"), b"x").unwrap();
        assert_eq!(free_name(&dir, "report.pdf"), dir.join("report (3).pdf"));
        assert_eq!(free_name(&dir, ".hidden"), dir.join(".hidden"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn only_one_url_is_a_link() {
        assert!(is_link("https://example.com/a?b=c"));
        assert!(!is_link("https://"));
        assert!(!is_link("see https://example.com"));
        assert!(!is_link("https://example.com\nmore"));
        assert!(!is_link("file:///C:/Windows"));
        assert!(!is_link("javascript:alert(1)"));
    }
}
