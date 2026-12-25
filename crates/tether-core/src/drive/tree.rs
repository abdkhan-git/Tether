//! A shared folder as a Merkle tree (docs/drive-design.md, "The tree").
//!
//! A directory is a [`Node`]: one page of entries sorted by name, or, for a
//! big directory, an index of pages split at content-defined boundaries (a
//! boundary falls after a name whose hash says so), so adding one name
//! changes one page, not every page after it. An entry names a file's
//! [`FileManifest`] or a child directory's node by hash, so two versions of a
//! tree differ only along the paths that changed.
//!
//! [`Replica`] is what a receiving device keeps: the nodes and manifests it
//! has fetched, each verified against the hash it was asked for. It says what
//! is still missing for a root ([`Replica::want`]); work and transfer stay
//! proportional to what changed, because a subtree it already holds in full
//! is never walked again.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::shelf::{safe_name, ChunkRef, CHUNK_MAX, MAX_CHUNKS, MAX_ITEM_BYTES};

pub type Hash = [u8; 32];

/// Most entries in one page.
pub const MAX_PAGE_ENTRIES: usize = 4_096;
/// Largest encoded page.
pub const MAX_PAGE_BYTES: usize = 1 << 20;
/// Most pages in one directory's index (so a directory holds at most
/// 4,096 x 4,096 entries; the share's own limit is lower).
pub const MAX_INDEX_PAGES: usize = 4_096;
/// Deepest path in a share.
pub const MAX_DEPTH: usize = 64;
/// Files up to this size travel inside their manifest.
pub const INLINE_MAX: usize = 4_096;
/// Average entries per page: a boundary falls after one name in this many.
pub const PAGE_TARGET: u32 = 512;
/// Largest encoded manifest of one file (MAX_CHUNKS chunk references).
pub const MAX_FILE_MANIFEST_BYTES: usize = 64 + MAX_CHUNKS * 40;

/// Entry flags (display only; what may be opened is decided by name, see
/// [`super::rules::is_program`]).
pub const READONLY: u8 = 1;
pub const HIDDEN: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Kind {
    File,
    Dir,
    /// A link or junction: listed, never followed, its target never told.
    Link,
}

/// One name in a directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub name: String,
    pub kind: Kind,
    /// A file's size; for a directory, the bytes beneath it (as its sharing
    /// device counted them; shown, never relied on); 0 for a link.
    pub size: u64,
    pub mtime_ms: u64,
    pub flags: u8,
    /// A file's manifest or a directory's node; zero for a link.
    pub hash: Hash,
}

/// What a file is made of. Files up to [`INLINE_MAX`] are inline (always, so
/// equal content has one manifest); bigger ones are chunks, as in Drop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileManifest {
    pub size: u64,
    pub inline: Option<Vec<u8>>,
    pub chunks: Vec<ChunkRef>,
}

/// A directory: one page, or the pages of a big one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Node {
    Page(Vec<Entry>),
    Index(Vec<Hash>),
}

/// Which of the two kinds of metadata a hash names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum BlobKind {
    Node,
    File,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TreeError {
    TooLarge,
    WrongHash,
    Malformed,
    OutOfLimits,
    /// Two entries with one name.
    Duplicate(String),
    /// A node or manifest that is needed is not held.
    Missing(Hash),
    TooDeep,
    /// The replica's byte budget is spent.
    Full,
}

fn domain_hash(domain: &str, bytes: &[u8]) -> Hash {
    let mut h = blake3::Hasher::new_derive_key(domain);
    h.update(bytes);
    *h.finalize().as_bytes()
}

const NODE_DOMAIN: &str = "tether/drive-node/v1";
const FILE_DOMAIN: &str = "tether/drive-file/v1";
const SPLIT_DOMAIN: &str = "tether/drive-split/v1";

fn decode_exact<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, TreeError> {
    match postcard::take_from_bytes(bytes) {
        Ok((v, [])) => Ok(v),
        _ => Err(TreeError::Malformed),
    }
}

impl FileManifest {
    /// The manifest of a small file, held inline.
    pub fn inline(bytes: Vec<u8>) -> Option<Self> {
        (bytes.len() <= INLINE_MAX).then(|| FileManifest {
            size: bytes.len() as u64,
            inline: Some(bytes),
            chunks: vec![],
        })
    }

    /// The manifest of a bigger file, as chunks.
    pub fn chunked(chunks: Vec<ChunkRef>) -> Self {
        let size = chunks.iter().map(|c| u64::from(c.len)).sum();
        FileManifest { size, inline: None, chunks }
    }

    pub fn encode(&self) -> Vec<u8> {
        postcard::to_stdvec(self).expect("manifests always serialise")
    }

    pub fn hash(&self) -> Hash {
        domain_hash(FILE_DOMAIN, &self.encode())
    }

    /// Consistent and canonical: inline exactly when small, sizes that add up.
    pub fn within_limits(&self) -> bool {
        match &self.inline {
            Some(bytes) => self.chunks.is_empty() && bytes.len() <= INLINE_MAX && self.size == bytes.len() as u64,
            None => {
                self.size > INLINE_MAX as u64
                    && self.size <= MAX_ITEM_BYTES
                    && self.chunks.len() <= MAX_CHUNKS
                    && self.chunks.iter().all(|c| c.len > 0 && c.len <= CHUNK_MAX)
                    && self.chunks.iter().map(|c| u64::from(c.len)).sum::<u64>() == self.size
            }
        }
    }

    pub fn decode(bytes: &[u8], hash: Hash) -> Result<Self, TreeError> {
        if bytes.len() > MAX_FILE_MANIFEST_BYTES {
            return Err(TreeError::TooLarge);
        }
        if domain_hash(FILE_DOMAIN, bytes) != hash {
            return Err(TreeError::WrongHash);
        }
        let m: FileManifest = decode_exact(bytes)?;
        if !m.within_limits() {
            return Err(TreeError::OutOfLimits);
        }
        Ok(m)
    }
}

fn entry_ok(e: &Entry) -> bool {
    !e.name.is_empty()
        && safe_name(&e.name) == e.name
        && match e.kind {
            Kind::Link => e.size == 0 && e.hash == [0; 32],
            Kind::File => e.size <= MAX_ITEM_BYTES,
            Kind::Dir => true,
        }
}

impl Node {
    pub fn encode(&self) -> Vec<u8> {
        postcard::to_stdvec(self).expect("nodes always serialise")
    }

    pub fn hash(&self) -> Hash {
        domain_hash(NODE_DOMAIN, &self.encode())
    }

    pub fn within_limits(&self) -> bool {
        match self {
            Node::Page(entries) => {
                entries.len() <= MAX_PAGE_ENTRIES
                    && entries.iter().all(entry_ok)
                    && entries.windows(2).all(|w| w[0].name < w[1].name)
            }
            // An index of one page would be that page itself.
            Node::Index(pages) => (2..=MAX_INDEX_PAGES).contains(&pages.len()),
        }
    }

    pub fn decode(bytes: &[u8], hash: Hash) -> Result<Self, TreeError> {
        if bytes.len() > MAX_PAGE_BYTES {
            return Err(TreeError::TooLarge);
        }
        if domain_hash(NODE_DOMAIN, bytes) != hash {
            return Err(TreeError::WrongHash);
        }
        let node: Node = decode_exact(bytes)?;
        if !node.within_limits() {
            return Err(TreeError::OutOfLimits);
        }
        Ok(node)
    }
}

/// Does a page boundary fall after this name? Depends on the name only, so
/// changing a file never moves boundaries, and adding or removing one name
/// moves at most the boundary it is.
fn boundary(name: &str) -> bool {
    let h = domain_hash(SPLIT_DOMAIN, name.as_bytes());
    u32::from_le_bytes([h[0], h[1], h[2], h[3]]) % PAGE_TARGET == 0
}

/// A directory built from its entries: its hash, and every node it is made
/// of (its pages, and its index if it has one) with their encoded bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Built {
    pub hash: Hash,
    pub nodes: Vec<(Hash, Vec<u8>)>,
}

/// Build one directory from its entries (in any order). Deterministic: the
/// same entries give the same hash on every device.
pub fn build_dir(mut entries: Vec<Entry>) -> Result<Built, TreeError> {
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    if let Some(w) = entries.windows(2).find(|w| w[0].name == w[1].name) {
        return Err(TreeError::Duplicate(w[0].name.clone()));
    }
    if !entries.iter().all(entry_ok) {
        return Err(TreeError::OutOfLimits);
    }
    let mut pages: Vec<Vec<Entry>> = vec![Vec::new()];
    let mut bytes = 8usize;
    for e in entries {
        let len = postcard::to_stdvec(&e).expect("entries serialise").len();
        let page = pages.last_mut().expect("never empty");
        if !page.is_empty() && (page.len() == MAX_PAGE_ENTRIES || bytes + len > MAX_PAGE_BYTES - 16) {
            pages.push(Vec::new());
            bytes = 8;
        }
        let cut = boundary(&e.name);
        pages.last_mut().expect("never empty").push(e);
        bytes += len;
        if cut {
            pages.push(Vec::new());
            bytes = 8;
        }
    }
    if pages.len() > 1 && pages.last().is_some_and(Vec::is_empty) {
        pages.pop();
    }
    if pages.len() > MAX_INDEX_PAGES {
        return Err(TreeError::TooLarge);
    }
    let mut nodes: Vec<(Hash, Vec<u8>)> = pages
        .into_iter()
        .map(|p| {
            let n = Node::Page(p);
            (n.hash(), n.encode())
        })
        .collect();
    if nodes.len() == 1 {
        return Ok(Built { hash: nodes[0].0, nodes });
    }
    let index = Node::Index(nodes.iter().map(|(h, _)| *h).collect());
    let hash = index.hash();
    nodes.push((hash, index.encode()));
    Ok(Built { hash, nodes })
}

/// What changed between two versions of a tree, at one path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// `/`-separated, relative to the share.
    pub path: String,
    pub old: Option<Entry>,
    pub new: Option<Entry>,
}

/// A receiving device's copy of one share's metadata: verified nodes and
/// manifests, and which of them head a subtree it holds in full.
#[derive(Debug, Clone, Default)]
pub struct Replica {
    nodes: BTreeMap<Hash, Node>,
    files: BTreeMap<Hash, FileManifest>,
    /// Nodes whose whole subtree is held (manifests are complete when held).
    complete: BTreeSet<Hash>,
    bytes: usize,
    budget: usize,
}

impl Replica {
    /// An empty replica that holds at most `budget` bytes of metadata.
    pub fn new(budget: usize) -> Self {
        Replica { budget, ..Replica::default() }
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn has(&self, kind: BlobKind, hash: &Hash) -> bool {
        match kind {
            BlobKind::Node => self.nodes.contains_key(hash),
            BlobKind::File => self.files.contains_key(hash),
        }
    }

    /// The encoded bytes of a held blob (to serve it on).
    pub fn bytes_of(&self, kind: BlobKind, hash: &Hash) -> Option<Vec<u8>> {
        match kind {
            BlobKind::Node => self.nodes.get(hash).map(Node::encode),
            BlobKind::File => self.files.get(hash).map(FileManifest::encode),
        }
    }

    pub fn file(&self, hash: &Hash) -> Option<&FileManifest> {
        self.files.get(hash)
    }

    /// Store a fetched blob after checking it against the hash it was asked
    /// for. True if it was new.
    pub fn insert(&mut self, kind: BlobKind, hash: Hash, bytes: &[u8]) -> Result<bool, TreeError> {
        if self.has(kind, &hash) {
            return Ok(false);
        }
        if self.bytes + bytes.len() > self.budget {
            return Err(TreeError::Full);
        }
        match kind {
            BlobKind::Node => {
                let node = Node::decode(bytes, hash)?;
                self.nodes.insert(hash, node);
            }
            BlobKind::File => {
                let m = FileManifest::decode(bytes, hash)?;
                self.files.insert(hash, m);
            }
        }
        self.bytes += bytes.len();
        Ok(true)
    }

    /// What must still be fetched for the tree at `root`, at most `limit`
    /// blobs: the missing nodes and manifests reachable through nodes that are
    /// held but not complete. Subtrees already complete are not walked.
    pub fn want(&self, root: Hash, limit: usize) -> Vec<(BlobKind, Hash)> {
        let mut want = Vec::new();
        let mut asked = BTreeSet::new();
        let mut stack = vec![(BlobKind::Node, root, 0usize)];
        while let Some((kind, hash, depth)) = stack.pop() {
            if want.len() >= limit {
                break;
            }
            match kind {
                BlobKind::File => {
                    if !self.files.contains_key(&hash) && asked.insert(hash) {
                        want.push((kind, hash));
                    }
                }
                BlobKind::Node => {
                    if self.complete.contains(&hash) || depth > MAX_DEPTH {
                        continue;
                    }
                    match self.nodes.get(&hash) {
                        None => {
                            if asked.insert(hash) {
                                want.push((kind, hash));
                            }
                        }
                        Some(Node::Index(pages)) => stack.extend(pages.iter().map(|p| (BlobKind::Node, *p, depth))),
                        Some(Node::Page(entries)) => {
                            for e in entries {
                                match e.kind {
                                    Kind::Dir => stack.push((BlobKind::Node, e.hash, depth + 1)),
                                    Kind::File => stack.push((BlobKind::File, e.hash, depth + 1)),
                                    Kind::Link => {}
                                }
                            }
                        }
                    }
                }
            }
        }
        want
    }

    /// Mark what is now complete under `root`; true if the whole tree is held.
    /// Walks only nodes that are not complete yet.
    pub fn settle(&mut self, root: Hash) -> bool {
        self.settle_node(root, 0)
    }

    fn settle_node(&mut self, hash: Hash, depth: usize) -> bool {
        if self.complete.contains(&hash) {
            return true;
        }
        if depth > MAX_DEPTH {
            return false; // never complete: an honest device never shares this deep
        }
        let children: Vec<(BlobKind, Hash, usize)> = match self.nodes.get(&hash) {
            None => return false,
            Some(Node::Index(pages)) => pages.iter().map(|p| (BlobKind::Node, *p, depth)).collect(),
            Some(Node::Page(entries)) => entries
                .iter()
                .filter_map(|e| match e.kind {
                    Kind::Dir => Some((BlobKind::Node, e.hash, depth + 1)),
                    Kind::File => Some((BlobKind::File, e.hash, depth + 1)),
                    Kind::Link => None,
                })
                .collect(),
        };
        let mut all = true;
        for (kind, child, d) in children {
            all &= match kind {
                BlobKind::File => self.files.contains_key(&child),
                BlobKind::Node => self.settle_node(child, d),
            };
        }
        if all {
            self.complete.insert(hash);
        }
        all
    }

    pub fn is_complete(&self, root: &Hash) -> bool {
        self.complete.contains(root)
    }

    /// Does every blob held still have the hash it is stored under? (For
    /// checks: [`Replica::insert`] never stores one that does not.)
    pub fn is_consistent(&self) -> bool {
        self.nodes.iter().all(|(h, n)| n.hash() == *h) && self.files.iter().all(|(h, f)| f.hash() == *h)
    }

    /// The entries of the directory whose node is `dir`, in name order.
    pub fn list(&self, dir: Hash) -> Result<Vec<Entry>, TreeError> {
        match self.nodes.get(&dir).ok_or(TreeError::Missing(dir))? {
            Node::Page(entries) => Ok(entries.clone()),
            Node::Index(pages) => {
                let mut all = Vec::new();
                for p in pages {
                    match self.nodes.get(p).ok_or(TreeError::Missing(*p))? {
                        Node::Page(entries) => all.extend(entries.iter().cloned()),
                        Node::Index(_) => return Err(TreeError::Malformed),
                    }
                }
                // Pages must be in order and not overlap.
                if !all.windows(2).all(|w| w[0].name < w[1].name) {
                    return Err(TreeError::Malformed);
                }
                Ok(all)
            }
        }
    }

    /// Every path in the tree at `root`, with its entry.
    pub fn walk(&self, root: Hash) -> Result<BTreeMap<String, Entry>, TreeError> {
        let mut out = BTreeMap::new();
        self.walk_into(root, "", 0, &mut out)?;
        Ok(out)
    }

    fn walk_into(
        &self,
        dir: Hash,
        prefix: &str,
        depth: usize,
        out: &mut BTreeMap<String, Entry>,
    ) -> Result<(), TreeError> {
        if depth >= MAX_DEPTH {
            return Err(TreeError::TooDeep);
        }
        for e in self.list(dir)? {
            let path = if prefix.is_empty() { e.name.clone() } else { format!("{prefix}/{}", e.name) };
            if e.kind == Kind::Dir {
                self.walk_into(e.hash, &path, depth + 1, out)?;
            }
            out.insert(path, e);
        }
        Ok(())
    }

    /// What changed from the tree at `old` (none: an empty tree) to the tree
    /// at `new`, both held in full. Only directories whose hashes differ are
    /// read, so the work follows the changes, not the size of the tree.
    pub fn diff(&self, old: Option<Hash>, new: Hash) -> Result<Vec<Change>, TreeError> {
        let mut out = Vec::new();
        self.diff_into(old, Some(new), "", 0, &mut out)?;
        Ok(out)
    }

    fn diff_into(
        &self,
        old: Option<Hash>,
        new: Option<Hash>,
        prefix: &str,
        depth: usize,
        out: &mut Vec<Change>,
    ) -> Result<(), TreeError> {
        if old == new {
            return Ok(());
        }
        if depth >= MAX_DEPTH {
            return Err(TreeError::TooDeep);
        }
        let list = |h: Option<Hash>| -> Result<BTreeMap<String, Entry>, TreeError> {
            Ok(match h {
                Some(h) => self.list(h)?.into_iter().map(|e| (e.name.clone(), e)).collect(),
                None => BTreeMap::new(),
            })
        };
        let (a, b) = (list(old)?, list(new)?);
        let names: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
        for name in names {
            let (o, n) = (a.get(name), b.get(name));
            if o == n {
                continue;
            }
            let path = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
            out.push(Change { path: path.clone(), old: o.cloned(), new: n.cloned() });
            let sub = |e: Option<&Entry>| e.filter(|e| e.kind == Kind::Dir).map(|e| e.hash);
            self.diff_into(sub(o), sub(n), &path, depth + 1, out)?;
        }
        Ok(())
    }

    /// Keep only what the trees at `roots` reach (the current head, and the
    /// heads kept for previous versions); drop the rest.
    pub fn retain(&mut self, roots: &[Hash]) {
        let mut keep_nodes = BTreeSet::new();
        let mut keep_files = BTreeSet::new();
        let mut stack: Vec<(Hash, usize)> = roots.iter().map(|r| (*r, 0)).collect();
        while let Some((hash, depth)) = stack.pop() {
            if depth > MAX_DEPTH || !keep_nodes.insert(hash) {
                continue;
            }
            match self.nodes.get(&hash) {
                None => {}
                Some(Node::Index(pages)) => stack.extend(pages.iter().map(|p| (*p, depth))),
                Some(Node::Page(entries)) => {
                    for e in entries {
                        match e.kind {
                            Kind::Dir => stack.push((e.hash, depth + 1)),
                            Kind::File => {
                                keep_files.insert(e.hash);
                            }
                            Kind::Link => {}
                        }
                    }
                }
            }
        }
        self.nodes.retain(|h, _| keep_nodes.contains(h));
        self.files.retain(|h, _| keep_files.contains(h));
        self.complete.retain(|h| keep_nodes.contains(h));
        self.bytes = self.nodes.values().map(|n| n.encode().len()).sum::<usize>()
            + self.files.values().map(|f| f.encode().len()).sum::<usize>();
    }
}

/// One blob of a tree: its kind, hash and bytes.
pub type Blob = (BlobKind, Hash, Vec<u8>);

/// A simple in-memory folder, for building trees in tests and the simulator:
/// paths (`/`-separated) to file contents. The daemon builds trees from the
/// disk instead, with the same [`build_dir`].
pub fn build_tree(files: &BTreeMap<String, Vec<u8>>) -> Result<(Hash, Vec<Blob>), TreeError> {
    #[derive(Default)]
    struct Dir {
        dirs: BTreeMap<String, Dir>,
        files: BTreeMap<String, Vec<u8>>,
    }
    let mut top = Dir::default();
    for (path, bytes) in files {
        let parts: Vec<&str> = path.split('/').collect();
        if parts.len() > MAX_DEPTH {
            return Err(TreeError::TooDeep);
        }
        let (name, dirs) = parts.split_last().ok_or(TreeError::Malformed)?;
        let mut d = &mut top;
        for p in dirs {
            d = d.dirs.entry(p.to_string()).or_default();
        }
        d.files.insert(name.to_string(), bytes.clone());
    }
    fn build(d: &Dir, blobs: &mut Vec<(BlobKind, Hash, Vec<u8>)>) -> Result<(Hash, u64), TreeError> {
        let mut entries = Vec::new();
        let mut total = 0u64;
        for (name, bytes) in &d.files {
            let m = file_manifest_for(bytes);
            let hash = m.hash();
            blobs.push((BlobKind::File, hash, m.encode()));
            total += m.size;
            entries.push(Entry { name: name.clone(), kind: Kind::File, size: m.size, mtime_ms: 0, flags: 0, hash });
        }
        for (name, sub) in &d.dirs {
            let (hash, size) = build(sub, blobs)?;
            total += size;
            entries.push(Entry { name: name.clone(), kind: Kind::Dir, size, mtime_ms: 0, flags: 0, hash });
        }
        let built = build_dir(entries)?;
        blobs.extend(built.nodes.into_iter().map(|(h, b)| (BlobKind::Node, h, b)));
        Ok((built.hash, total))
    }
    let mut blobs = Vec::new();
    let (root, _) = build(&top, &mut blobs)?;
    Ok((root, blobs))
}

/// A manifest for in-memory content: inline when small; otherwise chunks of
/// at most [`CHUNK_MAX`] named by their BLAKE3 hash (the daemon uses
/// content-defined chunks instead; the manifest format is the same).
pub fn file_manifest_for(bytes: &[u8]) -> FileManifest {
    if let Some(m) = FileManifest::inline(bytes.to_vec()) {
        return m;
    }
    FileManifest::chunked(
        bytes
            .chunks(CHUNK_MAX as usize)
            .map(|c| ChunkRef { hash: crate::shelf::chunk_hash(c), len: c.len() as u32 })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn entry(name: &str, kind: Kind, hash: Hash) -> Entry {
        Entry { name: name.into(), kind, size: 0, mtime_ms: 0, flags: 0, hash }
    }

    fn fill(r: &mut Replica, blobs: &[(BlobKind, Hash, Vec<u8>)]) {
        for (k, h, b) in blobs {
            r.insert(*k, *h, b).unwrap();
        }
    }

    #[test]
    fn a_tree_round_trips_and_names_its_content() {
        let mut files = BTreeMap::new();
        files.insert("a.txt".to_string(), b"hello".to_vec());
        files.insert("src/main.rs".to_string(), b"fn main() {}".to_vec());
        files.insert("src/deep/x/y.bin".to_string(), vec![7u8; 10_000]);
        let (root, blobs) = build_tree(&files).unwrap();
        let mut r = Replica::new(1 << 20);
        assert_eq!(r.want(root, 100), vec![(BlobKind::Node, root)]);
        fill(&mut r, &blobs);
        assert!(r.settle(root));
        assert!(r.want(root, 100).is_empty());
        let paths: Vec<String> = r.walk(root).unwrap().into_keys().collect();
        assert_eq!(paths, ["a.txt", "src", "src/deep", "src/deep/x", "src/deep/x/y.bin", "src/main.rs"]);
        let big = r.walk(root).unwrap()["src/deep/x/y.bin"].hash;
        assert_eq!(r.file(&big).unwrap().chunks.len(), 1, "10 KB is chunked, not inline");
        // The same content gives the same root on any device.
        assert_eq!(build_tree(&files).unwrap().0, root);
    }

    #[test]
    fn a_blob_is_stored_only_under_the_hash_it_has() {
        let mut files = BTreeMap::new();
        files.insert("a".to_string(), b"one".to_vec());
        files.insert("b".to_string(), b"two".to_vec());
        let (root, blobs) = build_tree(&files).unwrap();
        let (_, file_hash, file_bytes) = blobs.iter().find(|(k, _, _)| *k == BlobKind::File).unwrap().clone();
        let (_, _, root_bytes) = blobs.iter().find(|(_, h, _)| *h == root).unwrap().clone();
        let mut r = Replica::new(1 << 20);
        assert_eq!(r.insert(BlobKind::Node, root, &file_bytes), Err(TreeError::WrongHash));
        assert_eq!(r.insert(BlobKind::File, root, &root_bytes), Err(TreeError::WrongHash));
        let mut tampered = root_bytes.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert_eq!(r.insert(BlobKind::Node, root, &tampered), Err(TreeError::WrongHash));
        assert!(r.insert(BlobKind::File, file_hash, &file_bytes).unwrap());
        assert!(!r.insert(BlobKind::File, file_hash, &file_bytes).unwrap(), "a second copy is not new");
        let mut tiny = Replica::new(4);
        assert_eq!(tiny.insert(BlobKind::Node, root, &root_bytes), Err(TreeError::Full));
    }

    #[test]
    fn nodes_that_break_the_rules_are_refused_even_with_the_right_hash() {
        let bad_name = Node::Page(vec![entry("../x", Kind::File, [1; 32])]);
        let unsorted = Node::Page(vec![entry("b", Kind::File, [1; 32]), entry("a", Kind::File, [1; 32])]);
        let dup = Node::Page(vec![entry("a", Kind::File, [1; 32]), entry("a", Kind::Dir, [1; 32])]);
        let link_with_target = Node::Page(vec![entry("l", Kind::Link, [9; 32])]);
        let lonely_index = Node::Index(vec![[1; 32]]);
        for n in [bad_name, unsorted, dup, link_with_target, lonely_index] {
            assert_eq!(Node::decode(&n.encode(), n.hash()), Err(TreeError::OutOfLimits), "{n:?}");
        }
        let not_canonical = FileManifest { size: 3, inline: None, chunks: vec![ChunkRef { hash: [1; 32], len: 3 }] };
        let lying = FileManifest { size: 9, inline: Some(b"abc".to_vec()), chunks: vec![] };
        for m in [not_canonical, lying] {
            assert_eq!(FileManifest::decode(&m.encode(), m.hash()), Err(TreeError::OutOfLimits), "{m:?}");
        }
        assert!(matches!(
            build_dir(vec![entry("a", Kind::File, [1; 32]), entry("a", Kind::File, [2; 32])]),
            Err(TreeError::Duplicate(_))
        ));
    }

    #[test]
    fn a_big_directory_is_split_and_one_new_name_changes_one_page() {
        let names: Vec<String> = (0..20_000).map(|i| format!("file-{i:05}.js")).collect();
        let entries = |names: &[String]| names.iter().map(|n| entry(n, Kind::File, [3; 32])).collect::<Vec<_>>();
        let before = build_dir(entries(&names)).unwrap();
        let pages_before: BTreeSet<Hash> = before.nodes.iter().map(|(h, _)| *h).collect();
        assert!(before.nodes.len() > 10, "{} nodes", before.nodes.len());
        let mut more = names.clone();
        more.push("file-10000a.js".into());
        let after = build_dir(entries(&more)).unwrap();
        let new: Vec<&Hash> = after.nodes.iter().map(|(h, _)| h).filter(|h| !pages_before.contains(*h)).collect();
        // The changed page and the index (and one more if the new name is itself a boundary).
        assert!(new.len() <= 3, "{} new nodes out of {}", new.len(), after.nodes.len());
        let mut r = Replica::new(64 << 20);
        for (h, b) in &after.nodes {
            r.insert(BlobKind::Node, *h, b).unwrap();
        }
        assert_eq!(r.list(after.hash).unwrap().len(), 20_001);
        for (_, b) in &after.nodes {
            assert!(b.len() <= MAX_PAGE_BYTES);
        }
    }

    #[test]
    fn a_replica_fetches_only_what_changed() {
        let mut files: BTreeMap<String, Vec<u8>> =
            (0..300).map(|i| (format!("d{}/f{i}.txt", i % 10), format!("v1 {i}").into_bytes())).collect();
        let (v1, blobs1) = build_tree(&files).unwrap();
        let mut r = Replica::new(16 << 20);
        fill(&mut r, &blobs1);
        assert!(r.settle(v1));
        files.insert("d3/f3.txt".into(), b"changed".to_vec());
        let (v2, blobs2) = build_tree(&files).unwrap();
        let mut fetched = 0;
        loop {
            let want = r.want(v2, 64);
            if want.is_empty() {
                break;
            }
            for (k, h) in want {
                let (_, _, b) = blobs2.iter().find(|(kk, hh, _)| *kk == k && *hh == h).unwrap();
                r.insert(k, h, b).unwrap();
                fetched += 1;
            }
        }
        assert!(r.settle(v2));
        assert_eq!(fetched, 3, "the root, d3 and the changed file's manifest");
        let changes = r.diff(Some(v1), v2).unwrap();
        let paths: Vec<&str> = changes.iter().map(|c| c.path.as_str()).collect();
        assert_eq!(paths, ["d3", "d3/f3.txt"]);
        r.retain(&[v2]);
        assert!(r.is_complete(&v2));
        assert!(!r.has(BlobKind::Node, &v1), "the old root is gone");
    }

    /// Apply a diff to a listing.
    fn apply(mut listing: BTreeMap<String, Entry>, changes: &[Change]) -> BTreeMap<String, Entry> {
        for c in changes {
            match &c.new {
                Some(e) => listing.insert(c.path.clone(), e.clone()),
                None => listing.remove(&c.path),
            };
        }
        listing
    }

    fn tree_strategy() -> impl Strategy<Value = BTreeMap<String, Vec<u8>>> {
        let path = proptest::collection::vec(prop::sample::select(vec!["a", "b", "c", "d"]), 1..4)
            .prop_map(|parts| parts.join("/"));
        proptest::collection::btree_map(path, proptest::collection::vec(any::<u8>(), 0..8), 0..30)
    }

    /// A folder made of paths can have a file where another path needs a
    /// folder ("a" and "a/b"); keep the first one, as a real file system would.
    fn as_folder(raw: BTreeMap<String, Vec<u8>>) -> BTreeMap<String, Vec<u8>> {
        let mut out: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for (path, bytes) in raw {
            let clash = out.keys().any(|p| path.starts_with(&format!("{p}/")) || p.starts_with(&format!("{path}/")));
            if !clash {
                out.insert(path, bytes);
            }
        }
        out
    }

    proptest! {
        #[test]
        fn a_diff_carries_one_tree_into_the_other(a in tree_strategy(), b in tree_strategy()) {
            let (a, b) = (as_folder(a), as_folder(b));
            let (ra, blobs_a) = build_tree(&a).unwrap();
            let (rb, blobs_b) = build_tree(&b).unwrap();
            let mut r = Replica::new(16 << 20);
            fill(&mut r, &blobs_a);
            fill(&mut r, &blobs_b);
            prop_assert!(r.settle(ra) && r.settle(rb));
            let (la, lb) = (r.walk(ra).unwrap(), r.walk(rb).unwrap());
            prop_assert_eq!(apply(la.clone(), &r.diff(Some(ra), rb).unwrap()), lb.clone());
            prop_assert_eq!(apply(lb, &r.diff(Some(rb), ra).unwrap()), la.clone());
            prop_assert_eq!(apply(BTreeMap::new(), &r.diff(None, ra).unwrap()), la);
            prop_assert!(r.diff(Some(ra), ra).unwrap().is_empty());
        }

        #[test]
        fn a_replica_built_step_by_step_equals_one_built_at_once(a in tree_strategy(), b in tree_strategy(), limit in 1usize..5) {
            let (a, b) = (as_folder(a), as_folder(b));
            let (ra, blobs_a) = build_tree(&a).unwrap();
            let (rb, blobs_b) = build_tree(&b).unwrap();
            let all: BTreeMap<(BlobKind, Hash), Vec<u8>> =
                blobs_a.iter().chain(&blobs_b).map(|(k, h, by)| ((*k, *h), by.clone())).collect();
            let mut r = Replica::new(16 << 20);
            for root in [ra, rb] {
                let mut rounds = 0;
                loop {
                    let want = r.want(root, limit);
                    if want.is_empty() { break; }
                    for (k, h) in want { r.insert(k, h, &all[&(k, h)]).unwrap(); }
                    rounds += 1;
                    prop_assert!(rounds < 1_000);
                }
                prop_assert!(r.settle(root));
            }
            let mut fresh = Replica::new(16 << 20);
            fill(&mut fresh, &blobs_b);
            prop_assert!(fresh.settle(rb));
            prop_assert_eq!(r.walk(rb).unwrap(), fresh.walk(rb).unwrap());
        }
    }
}
