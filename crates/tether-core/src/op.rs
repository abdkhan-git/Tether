use serde::{Deserialize, Serialize};

use crate::{DeviceId, DeviceKey, Signature, Timestamp};

/// One immutable change, appended to its author's log and signed by its
/// author's device key.
///
/// `(device, seq)` names every operation uniquely, like a Kafka offset with
/// one partition per device. Applying the same operation twice is a no-op.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Op {
    pub device: DeviceId,
    pub seq: u64,
    pub ts: Timestamp,
    pub kind: OpKind,
    /// Signature by `device` over every field above (see [`Op::signed_bytes`]).
    pub sig: Signature,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OpKind {
    /// Text copied on `device`.
    ClipboardText(String),
    /// The author vouches for `device` joining the group (recorded at pairing).
    DeviceAdded { device: DeviceId, name: String },
    /// `device` is removed from the group. Its operations with a higher `seq`
    /// than `after_seq` are rejected by every device; earlier ones remain,
    /// because history is immutable.
    DeviceRevoked { device: DeviceId, after_seq: u64 },
    /// Pin or unpin a clipboard item. The latest pin for an item wins
    /// (by [`Op::order_key`], then `seq`), the same on every device.
    Pin { item: ItemRef, pinned: bool },
    /// Remove a clipboard item from history on every device. Final: no pin,
    /// earlier or later, brings it back.
    Delete { item: ItemRef },
    /// Give a member a display name on every device. The latest rename wins
    /// (by [`Op::order_key`], then `seq`). Names are display only, never trusted.
    Rename { device: DeviceId, name: String },
    /// Put a history item on one device's clipboard. Only `to` acts on it,
    /// and only while it is fresh (see [`send_is_fresh`]); it changes no
    /// shared state, so every other device just keeps it in the log.
    Send { item: ItemRef, to: DeviceId },
    /// A new note. Its name is this operation's `(device, seq)`.
    NoteCreate { title: String },
    /// Typing in a note: a batch of inserted runs and deleted characters
    /// (docs/notes-design.md). Character ids belong to this operation's seq.
    NoteEdit { note: NoteRef, edit: crate::notes::Edit },
    /// Put something on the shared shelf. The item is this operation's
    /// `(device, seq)`; its bytes are chunks described by the manifest whose
    /// hash is `root` (for text and links, `text` holds it and `root` is
    /// [`crate::shelf::text_root`]). Gone `ttl_ms` after it was added unless
    /// pinned; 0 means it stays.
    ShelfAdd {
        kind: crate::shelf::ShelfKind,
        name: String,
        size: u64,
        root: [u8; 32],
        text: Option<String>,
        ttl_ms: u64,
    },
    /// Take an item off the shelf on every device. Final, like a clipboard delete.
    ShelfRemove { item: crate::shelf::ShelfRef },
    /// Pin or unpin a shelf item: a pinned item does not expire. Latest wins.
    ShelfPin { item: crate::shelf::ShelfRef, pinned: bool },
    /// Change a note's title or notebook, pin or trash it. Each field: the
    /// latest wins. An empty notebook means none.
    NoteMeta {
        note: NoteRef,
        title: Option<String>,
        notebook: Option<String>,
        pinned: Option<bool>,
        trashed: Option<bool>,
    },
    /// Give (or take back) a power over **the author's own device**. There is
    /// no field naming the device it applies to: that is whoever signed it, so
    /// no device can grant anything on another. The latest per `(to, cap)` wins.
    Grant { to: DeviceId, cap: crate::compute::Capability, allowed: bool },
    /// Ask `worker` to run a job on a shelf item. The job is this operation's
    /// `(device, seq)`; its type follows from the preset. The worker refuses
    /// it if it has not started `ttl_ms` after it was asked for.
    JobSubmit { preset: crate::compute::Preset, input: crate::shelf::ShelfRef, worker: DeviceId, ttl_ms: u64 },
    /// Ask to stop a job. Counts only from the device that asked for the job.
    JobCancel { job: crate::compute::JobRef },
    /// How a job ended. Counts only from the job's worker; the first one wins.
    JobEnd { job: crate::compute::JobRef, outcome: crate::compute::Outcome },
    /// Name one of **the author's own** shared ports ("Vite"). Display only;
    /// who may reach the port is decided by grants alone. The latest per
    /// `(author, port)` wins. The label must already be clean
    /// ([`crate::bridge::clean_label`]); an empty one clears it.
    PortLabel { port: u16, label: String },
    /// Share one of **the author's own** folders (F12 Drive). The share is
    /// named by its author and `share`, a random id; `name` is the folder's
    /// own name only, never its path, and must already be safe
    /// ([`crate::drive::share_name_ok`]). A later `DriveShare` for the same
    /// share renames it. Who may read it is decided by grants alone.
    DriveShare { share: crate::drive::ShareId, name: String },
    /// Stop sharing one of the author's folders, for good: its id is never in
    /// force again, whatever comes after.
    DriveStop { share: crate::drive::ShareId },
    /// This device's screens and where it placed its neighbours (F2 Flow,
    /// [`crate::flow::desk`]); the latest per author counts. A crossing
    /// happens only along a link both devices' desks hold.
    Desk(crate::flow::Desk),
}

/// A note, named by the `(device, seq)` of the `NoteCreate` that made it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NoteRef {
    pub device: DeviceId,
    pub seq: u64,
}

impl NoteRef {
    /// The scratchpad: one note that every group has from the start, so two
    /// devices that first use it apart are writing in the same note. No
    /// operation can create it (sequence numbers start at 1), so its name
    /// cannot be taken.
    pub const SCRATCHPAD: NoteRef = NoteRef { device: DeviceId([0; 32]), seq: 0 };
}

/// How old a `Send` may be when it arrives and still be applied.
pub const SEND_FRESH_MS: u64 = 120_000;
/// How far in the future a `Send` may claim to be (clock skew allowance).
pub const SEND_FUTURE_MS: u64 = 30_000;

/// Should a `Send` stamped `sent_ms` be applied at local time `now_ms`? A send
/// that arrives late (the target was offline) is not applied: the item is in
/// history, and an old request should not overwrite the clipboard hours later.
pub fn send_is_fresh(sent_ms: u64, now_ms: u64) -> bool {
    sent_ms <= now_ms.saturating_add(SEND_FUTURE_MS) && now_ms.saturating_sub(sent_ms) <= SEND_FRESH_MS
}

/// A clipboard item, as a pin or delete names it: the operation that copied
/// it, and a hash of its text. A pin or delete takes effect only on an item
/// whose text matches the hash, so a device cannot aim one at a copy it has
/// not seen (such as another device's future copies).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ItemRef {
    pub device: DeviceId,
    pub seq: u64,
    pub hash: [u8; 32],
}

/// Domain-separated BLAKE3 hash of an item's text, for [`ItemRef::hash`].
pub fn item_hash(text: &str) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("tether/item/v1");
    h.update(text.as_bytes());
    *h.finalize().as_bytes()
}

/// Domain separation: a signature over an operation can never be confused
/// with a signature over anything else this key signs (such as a TLS handshake).
const OP_DOMAIN: &str = "tether/op/v1";

impl Op {
    /// Create and sign an operation.
    pub fn sign(key: &DeviceKey, seq: u64, ts: Timestamp, kind: OpKind) -> Self {
        let device = key.id();
        let sig = key.sign(&Self::signed_bytes(device, seq, ts, &kind));
        Self { device, seq, ts, kind, sig }
    }

    /// The exact bytes covered by the signature.
    pub fn signed_bytes(device: DeviceId, seq: u64, ts: Timestamp, kind: &OpKind) -> Vec<u8> {
        postcard::to_stdvec(&(OP_DOMAIN, device, seq, ts, kind)).expect("operations always serialise")
    }

    /// True when the signature is valid for the claimed author.
    pub fn signature_is_valid(&self) -> bool {
        self.device.verify(&Self::signed_bytes(self.device, self.seq, self.ts, &self.kind), &self.sig)
    }

    pub fn id(&self) -> (DeviceId, u64) {
        (self.device, self.seq)
    }

    /// Total order used for clipboard history and for resolving membership:
    /// HLC time, ties broken by device id. Every device computes the same
    /// order from the same set of operations.
    pub fn order_key(&self) -> (Timestamp, DeviceId) {
        (self.ts, self.device)
    }

    pub fn is_membership(&self) -> bool {
        matches!(self.kind, OpKind::DeviceAdded { .. } | OpKind::DeviceRevoked { .. })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn any_change_to_a_signed_operation_breaks_the_signature() {
        let key = DeviceKey::for_test(1);
        let op = Op::sign(&key, 1, Timestamp { wall_ms: 5, counter: 0 }, OpKind::ClipboardText("hi".into()));
        assert!(op.signature_is_valid());

        let mut changed = op.clone();
        changed.kind = OpKind::ClipboardText("rm -rf ~".into());
        assert!(!changed.signature_is_valid());

        let mut moved = op.clone();
        moved.seq = 2;
        assert!(!moved.signature_is_valid());

        let mut impostor = op;
        impostor.device = DeviceKey::for_test(2).id();
        assert!(!impostor.signature_is_valid());
    }
}
