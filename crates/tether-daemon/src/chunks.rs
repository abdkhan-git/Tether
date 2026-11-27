//! Drop's chunk store: the bytes of shelf items, outside the log.
//!
//! Each blob (a chunk, or an item's manifest) is one file named by its hash,
//! under `%LOCALAPPDATA%\Tether\<profile>\chunks\` (manifests in
//! `manifests\`), sealed with XChaCha20-Poly1305 under the database key. The
//! blob's kind and hash are the associated data, so a file renamed, moved or
//! swapped for another fails to open. Identical content from any item is
//! stored once. Design: docs/drop-design.md ("Storage and garbage collection").
//!
//! Every read is checked again: a chunk must hash to its name and a manifest
//! must decode to its root, or the file is deleted and the blob counts as
//! missing (a peer sends it again). Writes go to a temporary file that is
//! flushed and renamed into place, so a crash leaves a whole blob or none.
//!
//! An ephemeral daemon keeps blobs in memory and writes nothing.
//!
//! Only the index is behind the lock; file reads and writes happen outside
//! it, on a blocking thread (the callers use `spawn_blocking`).

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use tether_core::shelf::{chunk_hash, Manifest, CHUNK_MAX, MAX_MANIFEST_BYTES};
use tether_core::Blob;
use tracing::warn;
use zeroize::Zeroizing;

use crate::store::{create_private_dir, DbKey, Sealer, Slot};

/// Nonce and tag around every sealed blob.
const SEAL_OVERHEAD: u64 = 24 + 16;

type Key = (Blob, [u8; 32]);

/// A blob as the index knows it: its size on disk, and when this process
/// wrote it (garbage collection spares blobs younger than a grace period, so
/// an item being added or fetched is never collected under it).
#[derive(Debug, Clone, Copy)]
struct Entry {
    size: u64,
    written: Option<Instant>,
}

enum Backend {
    Disk { dir: PathBuf, sealer: Sealer },
    Memory(Mutex<HashMap<Key, Vec<u8>>>),
}

pub struct ChunkStore {
    backend: Backend,
    index: Mutex<HashMap<Key, Entry>>,
}

fn folder(blob: Blob) -> &'static str {
    match blob {
        Blob::Chunk => "chunks",
        Blob::Manifest => "manifests",
    }
}

fn max_plain(blob: Blob) -> u64 {
    match blob {
        Blob::Chunk => u64::from(CHUNK_MAX),
        Blob::Manifest => MAX_MANIFEST_BYTES as u64,
    }
}

/// The bytes are what `hash` names.
fn verify(blob: Blob, hash: &[u8; 32], bytes: &[u8]) -> bool {
    match blob {
        Blob::Chunk => bytes.len() as u64 <= max_plain(blob) && chunk_hash(bytes) == *hash,
        Blob::Manifest => Manifest::decode(bytes, *hash).is_ok(),
    }
}

impl ChunkStore {
    /// The store under `dir` (the profile folder). Leftover temporary files
    /// and files that are not named like a blob are removed.
    pub fn open(dir: &Path, key: &DbKey) -> Result<Self> {
        let mut index = HashMap::new();
        for blob in [Blob::Chunk, Blob::Manifest] {
            let sub = dir.join(folder(blob));
            create_private_dir(&sub).with_context(|| format!("creating {}", sub.display()))?;
            for entry in fs::read_dir(&sub)? {
                let entry = entry?;
                let name = entry.file_name();
                let hash = name.to_str().and_then(|n| hex::decode(n).ok()).and_then(|b| <[u8; 32]>::try_from(b).ok());
                let meta = entry.metadata()?;
                match hash {
                    Some(hash) if meta.is_file() && meta.len() <= max_plain(blob) + SEAL_OVERHEAD => {
                        index.insert((blob, hash), Entry { size: meta.len(), written: None });
                    }
                    _ if meta.is_file() => {
                        let _ = fs::remove_file(entry.path());
                    }
                    _ => {}
                }
            }
        }
        Ok(Self {
            backend: Backend::Disk { dir: dir.to_path_buf(), sealer: Sealer::new(key) },
            index: Mutex::new(index),
        })
    }

    /// A store that keeps everything in memory (ephemeral daemons, tests).
    pub fn memory() -> Self {
        Self { backend: Backend::Memory(Mutex::new(HashMap::new())), index: Mutex::new(HashMap::new()) }
    }

    fn index(&self) -> std::sync::MutexGuard<'_, HashMap<Key, Entry>> {
        self.index.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn has(&self, blob: Blob, hash: &[u8; 32]) -> bool {
        self.index().contains_key(&(blob, *hash))
    }

    /// Bytes the store takes on disk.
    pub fn bytes(&self) -> u64 {
        self.index().values().map(|e| e.size).sum()
    }

    /// Every blob held.
    pub fn keys(&self) -> Vec<(Blob, [u8; 32])> {
        self.index().keys().copied().collect()
    }

    /// Blobs written by this process less than `grace` ago.
    pub fn is_recent(&self, blob: Blob, hash: &[u8; 32], grace: Duration) -> bool {
        self.index().get(&(blob, *hash)).and_then(|e| e.written).is_some_and(|t| t.elapsed() < grace)
    }

    /// Store a blob. The bytes must be what `hash` names; that is checked
    /// here too, so nothing unverified is ever written.
    pub fn put(&self, blob: Blob, hash: &[u8; 32], bytes: &[u8]) -> Result<()> {
        if !verify(blob, hash, bytes) {
            return Err(anyhow!("refusing to store a blob that is not what its name says"));
        }
        if self.has(blob, hash) {
            return Ok(());
        }
        let size = match &self.backend {
            Backend::Memory(map) => {
                map.lock().unwrap_or_else(|p| p.into_inner()).insert((blob, *hash), bytes.to_vec());
                bytes.len() as u64
            }
            Backend::Disk { dir, sealer } => {
                let sealed = sealer.seal(Slot::Blob(blob, *hash), bytes)?;
                let path = dir.join(folder(blob)).join(hex::encode(hash));
                let tmp = path.with_extension(format!("tmp{:08x}", getrandom::u32().unwrap_or(0)));
                let written = (|| -> std::io::Result<()> {
                    let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
                    f.write_all(&sealed)?;
                    f.sync_all()?;
                    drop(f);
                    fs::rename(&tmp, &path)
                })();
                if let Err(e) = written {
                    let _ = fs::remove_file(&tmp);
                    return Err(e).context("writing a blob to the chunk store");
                }
                sealed.len() as u64
            }
        };
        self.index().insert((blob, *hash), Entry { size, written: Some(Instant::now()) });
        Ok(())
    }

    /// A blob's bytes, checked against its name. A blob that fails to open
    /// or to verify is deleted and reported missing.
    pub fn get(&self, blob: Blob, hash: &[u8; 32]) -> Option<Zeroizing<Vec<u8>>> {
        if !self.has(blob, hash) {
            return None;
        }
        let bytes = match &self.backend {
            Backend::Memory(map) => {
                map.lock().unwrap_or_else(|p| p.into_inner()).get(&(blob, *hash)).cloned().map(Zeroizing::new)
            }
            Backend::Disk { dir, sealer } => {
                let path = dir.join(folder(blob)).join(hex::encode(hash));
                let sealed = File::open(&path).ok().and_then(|f| {
                    let mut buf = Vec::new();
                    f.take(max_plain(blob) + SEAL_OVERHEAD + 1).read_to_end(&mut buf).ok().map(|_| buf)
                });
                sealed.and_then(|s| sealer.open(Slot::Blob(blob, *hash), &s))
            }
        };
        match bytes {
            Some(b) if verify(blob, hash, &b) => Some(b),
            _ => {
                warn!(?blob, "a stored blob was unreadable or damaged; it was removed and will be fetched again");
                self.remove(blob, hash);
                None
            }
        }
    }

    pub fn remove(&self, blob: Blob, hash: &[u8; 32]) {
        self.index().remove(&(blob, *hash));
        match &self.backend {
            Backend::Memory(map) => {
                map.lock().unwrap_or_else(|p| p.into_inner()).remove(&(blob, *hash));
            }
            Backend::Disk { dir, .. } => {
                let _ = fs::remove_file(dir.join(folder(blob)).join(hex::encode(hash)));
            }
        }
    }

    /// Where the store lives on disk (`None` in memory).
    pub fn dir(&self) -> Option<&Path> {
        match &self.backend {
            Backend::Disk { dir, .. } => Some(dir),
            Backend::Memory(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tether_core::shelf::{ChunkRef, Entry as MEntry};

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("tether-chunks-{name}-{}", getrandom::u64().unwrap()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn blobs_are_sealed_bound_to_their_name_and_checked_on_read() {
        let dir = temp_dir("seal");
        let store = ChunkStore::open(&dir, &DbKey::for_test(3)).unwrap();
        let chunk = b"some file content that is secret".to_vec();
        let hash = chunk_hash(&chunk);
        store.put(Blob::Chunk, &hash, &chunk).unwrap();
        assert!(store.put(Blob::Chunk, &[9; 32], &chunk).is_err(), "bytes must match their name");
        assert_eq!(&**store.get(Blob::Chunk, &hash).unwrap(), &chunk);

        // No plain text on disk, and nothing left over.
        let path = dir.join("chunks").join(hex::encode(hash));
        let on_disk = fs::read(&path).unwrap();
        assert!(!on_disk.windows(6).any(|w| w == b"secret"));
        assert_eq!(fs::read_dir(dir.join("chunks")).unwrap().count(), 1);

        // A sealed blob copied under another name fails to open there and is removed.
        let other = b"other".to_vec();
        let other_hash = chunk_hash(&other);
        store.put(Blob::Chunk, &other_hash, &other).unwrap();
        fs::copy(&path, dir.join("chunks").join(hex::encode(other_hash))).unwrap();
        assert!(store.get(Blob::Chunk, &other_hash).is_none());
        assert!(!store.has(Blob::Chunk, &other_hash));

        // Reopened, with a stray file and a leftover temporary one.
        fs::write(dir.join("chunks").join("junk.tmp1234"), b"x").unwrap();
        drop(store);
        let store = ChunkStore::open(&dir, &DbKey::for_test(3)).unwrap();
        assert!(store.has(Blob::Chunk, &hash) && store.keys().len() == 1);
        assert!(!dir.join("chunks").join("junk.tmp1234").exists());

        // A different key cannot read it (the database key was reset).
        let wrong = ChunkStore::open(&dir, &DbKey::for_test(4)).unwrap();
        assert!(wrong.get(Blob::Chunk, &hash).is_none());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn manifests_must_decode_to_their_root() {
        let store = ChunkStore::memory();
        let bytes = b"chunk".to_vec();
        let m = Manifest {
            entries: vec![MEntry {
                path: String::new(),
                size: 5,
                chunks: vec![ChunkRef { hash: chunk_hash(&bytes), len: 5 }],
            }],
        };
        let root = m.root();
        assert!(store.put(Blob::Manifest, &[1; 32], &m.encode()).is_err());
        store.put(Blob::Manifest, &root, &m.encode()).unwrap();
        assert_eq!(Manifest::decode(&store.get(Blob::Manifest, &root).unwrap(), root).unwrap(), m);
        assert!(store.is_recent(Blob::Manifest, &root, Duration::from_secs(60)));
        store.remove(Blob::Manifest, &root);
        assert_eq!(store.bytes(), 0);
    }
}
