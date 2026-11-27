//! Drop (F4): fetching an item's chunks from the devices that hold them.
//!
//! [`Fetch`] decides which chunk to ask which peer for, and judges every
//! answer. It does no I/O: the daemon sends the requests it hands out over
//! QUIC and feeds the answers back, and the simulator does the same through
//! links that lose, delay, reorder and forge messages. Design:
//! docs/drop-design.md ("Moving the bytes").
//!
//! What it guarantees, whatever the network does:
//!
//! - **Nothing unverified is stored.** An answer is accepted only if its bytes
//!   hash to the chunk asked for and have the length the manifest gives. A
//!   peer that sends a wrong chunk is dropped from the transfer for good.
//! - **Every chunk is accepted once.** A chunk already held (from this item or
//!   any other) is never asked for; a chunk is in flight to at most one peer
//!   at a time; every request has its own [`Ticket`], so a late answer (to a
//!   request made before the peer reconnected, or already answered) can never
//!   pass for the answer to a newer one.
//! - **Bounded.** At most `window` requests in flight per peer, so memory
//!   stays flat for any item size.
//! - **Resumable by construction.** A new `Fetch` over the same manifest asks
//!   only for the chunks the store still lacks.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::shelf::{chunk_hash, ChunkRef};

/// Requests in flight to one peer (docs/drop-design.md).
pub const WINDOW: usize = 16;
/// A peer whose requests fail this many times in a row (timeouts, broken
/// streams) is not asked again until it is added again.
pub const MAX_FAILURES: u32 = 3;

/// Names one request; its answer must carry it back.
pub type Ticket = u64;

/// One chunk to ask one peer for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request<P> {
    pub ticket: Ticket,
    pub peer: P,
    pub hash: [u8; 32],
    pub len: u32,
}

/// A peer's answer to a request for one chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer<'a> {
    /// The bytes it says are the chunk.
    Bytes(&'a [u8]),
    /// It does not hold the chunk (or will not serve it).
    NotHere,
    /// No usable answer: a timeout, a reset stream, a lost connection.
    Failed,
}

/// What to do with an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The bytes are the chunk: store them under this hash.
    Store([u8; 32]),
    /// Nothing to store (not here, failed, or an answer no longer awaited).
    Nothing,
    /// The peer sent bytes that are not the chunk; it is out of this transfer.
    Forged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Chunk {
    Missing,
    InFlight(Ticket),
    Have,
}

#[derive(Debug, Default)]
struct Peer {
    in_flight: usize,
    /// Chunks it said it does not hold.
    lacks: BTreeSet<[u8; 32]>,
    failures: u32,
}

/// One item's transfer. `P` names a peer (the daemon uses a device id).
#[derive(Debug)]
pub struct Fetch<P: Ord + Copy> {
    /// Each distinct chunk, in manifest order.
    order: Vec<[u8; 32]>,
    chunks: HashMap<[u8; 32], (u32, Chunk)>,
    /// Requests awaiting an answer.
    tickets: HashMap<Ticket, (P, [u8; 32])>,
    next_ticket: Ticket,
    peers: BTreeMap<P, Peer>,
    /// Peers caught forging: never asked again in this transfer.
    banned: BTreeSet<P>,
    window: usize,
    total_bytes: u64,
    have_bytes: u64,
}

impl<P: Ord + Copy> Fetch<P> {
    /// A transfer of `chunks` (a manifest's chunks, in order; repeats are
    /// fetched once). `held` says which the store already has.
    pub fn new<'a>(chunks: impl IntoIterator<Item = &'a ChunkRef>, held: impl Fn(&[u8; 32]) -> bool) -> Self {
        Self::with_window(chunks, held, WINDOW)
    }

    pub fn with_window<'a>(
        chunks: impl IntoIterator<Item = &'a ChunkRef>,
        held: impl Fn(&[u8; 32]) -> bool,
        window: usize,
    ) -> Self {
        let mut order = Vec::new();
        let mut map = HashMap::new();
        let (mut total_bytes, mut have_bytes) = (0u64, 0u64);
        for c in chunks {
            if map.contains_key(&c.hash) {
                continue;
            }
            let state = if held(&c.hash) { Chunk::Have } else { Chunk::Missing };
            total_bytes += u64::from(c.len);
            if state == Chunk::Have {
                have_bytes += u64::from(c.len);
            }
            order.push(c.hash);
            map.insert(c.hash, (c.len, state));
        }
        Self {
            order,
            chunks: map,
            tickets: HashMap::new(),
            next_ticket: 1,
            peers: BTreeMap::new(),
            banned: BTreeSet::new(),
            window: window.max(1),
            total_bytes,
            have_bytes,
        }
    }

    /// A peer that may hold chunks. Adding one again (it reconnected) forgets
    /// what it said it lacked, its failures and its unanswered requests; a
    /// forger stays out.
    pub fn add_peer(&mut self, peer: P) {
        if self.banned.contains(&peer) {
            return;
        }
        self.release(peer);
        self.peers.insert(peer, Peer::default());
    }

    /// A peer that went away: what was in flight to it is asked of others.
    pub fn remove_peer(&mut self, peer: P) {
        self.peers.remove(&peer);
        self.release(peer);
    }

    /// Forget every unanswered request to `peer`; its chunks are missing again.
    fn release(&mut self, peer: P) {
        let gone: Vec<Ticket> = self.tickets.iter().filter(|(_, (p, _))| *p == peer).map(|(t, _)| *t).collect();
        for t in gone {
            if let Some((_, hash)) = self.tickets.remove(&t) {
                if let Some((_, state)) = self.chunks.get_mut(&hash) {
                    *state = Chunk::Missing;
                }
            }
        }
        if let Some(p) = self.peers.get_mut(&peer) {
            p.in_flight = 0;
        }
    }

    /// Requests to send now. Every missing chunk goes to the least busy peer
    /// that has not said it lacks it, up to the window.
    pub fn next_requests(&mut self) -> Vec<Request<P>> {
        let mut out = Vec::new();
        for hash in &self.order {
            let Some((len, state)) = self.chunks.get_mut(hash) else { continue };
            if *state != Chunk::Missing {
                continue;
            }
            let usable = |p: &Peer| p.in_flight < self.window && p.failures < MAX_FAILURES;
            let best = self
                .peers
                .iter()
                .filter(|(_, p)| usable(p) && !p.lacks.contains(hash))
                .min_by_key(|(_, p)| p.in_flight)
                .map(|(id, _)| *id);
            let Some(peer) = best else {
                if !self.peers.values().any(usable) {
                    break; // every peer is busy: nothing more can go out now
                }
                continue; // no free peer has this one; later chunks may still go
            };
            let ticket = self.next_ticket;
            self.next_ticket += 1;
            *state = Chunk::InFlight(ticket);
            self.tickets.insert(ticket, (peer, *hash));
            if let Some(p) = self.peers.get_mut(&peer) {
                p.in_flight += 1;
            }
            out.push(Request { ticket, peer, hash: *hash, len: *len });
        }
        out
    }

    /// Judge the answer to request `ticket`.
    pub fn answer(&mut self, ticket: Ticket, answer: Answer<'_>) -> Verdict {
        // Unknown tickets were answered already, or released when their peer
        // went away or came back: nothing they say is used.
        let Some((peer, hash)) = self.tickets.remove(&ticket) else { return Verdict::Nothing };
        let Some((len, state)) = self.chunks.get_mut(&hash) else { return Verdict::Nothing };
        debug_assert_eq!(*state, Chunk::InFlight(ticket));
        let len = *len;
        let p = self.peers.get_mut(&peer);
        match answer {
            Answer::Bytes(bytes) if bytes.len() == len as usize && chunk_hash(bytes) == hash => {
                *state = Chunk::Have;
                self.have_bytes += u64::from(len);
                if let Some(p) = p {
                    p.in_flight = p.in_flight.saturating_sub(1);
                    p.failures = 0;
                }
                Verdict::Store(hash)
            }
            Answer::Bytes(_) => {
                *state = Chunk::Missing;
                self.peers.remove(&peer);
                self.banned.insert(peer);
                self.release(peer);
                Verdict::Forged
            }
            Answer::NotHere => {
                *state = Chunk::Missing;
                if let Some(p) = p {
                    p.in_flight = p.in_flight.saturating_sub(1);
                    p.lacks.insert(hash);
                    p.failures = 0;
                }
                Verdict::Nothing
            }
            Answer::Failed => {
                *state = Chunk::Missing;
                if let Some(p) = p {
                    p.in_flight = p.in_flight.saturating_sub(1);
                    p.failures += 1;
                }
                Verdict::Nothing
            }
        }
    }

    /// Every chunk is held.
    pub fn done(&self) -> bool {
        self.have_bytes == self.total_bytes && self.chunks.values().all(|(_, s)| *s == Chunk::Have)
    }

    /// Nothing is in flight and no peer can be asked for what is missing: wait
    /// for another peer (or give up).
    pub fn stalled(&self) -> bool {
        !self.done() && self.tickets.is_empty() && {
            let usable =
                |hash: &[u8; 32]| self.peers.values().any(|p| p.failures < MAX_FAILURES && !p.lacks.contains(hash));
            !self.chunks.iter().any(|(hash, (_, s))| *s == Chunk::Missing && usable(hash))
        }
    }

    pub fn in_flight(&self) -> usize {
        self.tickets.len()
    }

    /// Requests awaiting an answer from `peer`.
    pub fn in_flight_to(&self, peer: P) -> usize {
        self.tickets.values().filter(|(p, _)| *p == peer).count()
    }

    /// Bytes held and bytes in all, counting each distinct chunk once.
    pub fn progress(&self) -> (u64, u64) {
        (self.have_bytes, self.total_bytes)
    }

    /// Distinct chunks still missing.
    pub fn missing(&self) -> usize {
        self.chunks.values().filter(|(_, s)| *s != Chunk::Have).count()
    }

    /// This peer was caught forging during this transfer.
    pub fn is_banned(&self, peer: P) -> bool {
        self.banned.contains(&peer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn chunk(n: u8) -> (Vec<u8>, ChunkRef) {
        let bytes = vec![n; 10 + n as usize];
        let r = ChunkRef { hash: chunk_hash(&bytes), len: bytes.len() as u32 };
        (bytes, r)
    }

    fn bytes_for(chunks: &[(Vec<u8>, ChunkRef)], hash: [u8; 32]) -> &[u8] {
        &chunks.iter().find(|c| c.1.hash == hash).unwrap().0
    }

    #[test]
    fn fetches_what_is_missing_and_judges_answers() {
        let chunks: Vec<_> = (0..5).map(chunk).collect();
        let refs: Vec<ChunkRef> = chunks.iter().map(|c| c.1).collect();
        // Chunk 0 is already held; chunk 1 appears twice in the manifest.
        let mut manifest = refs.clone();
        manifest.push(refs[1]);
        let mut f: Fetch<u8> = Fetch::with_window(&manifest, |h| *h == refs[0].hash, 2);
        assert_eq!(f.missing(), 4);
        assert!(f.stalled(), "no peers yet");
        f.add_peer(1);
        f.add_peer(2);
        let reqs = f.next_requests();
        assert_eq!(reqs.len(), 4, "two peers with a window of two each");
        assert!(reqs.iter().all(|r| r.hash != refs[0].hash), "a held chunk is never asked for");
        assert!(f.next_requests().is_empty(), "nothing is asked twice while in flight");

        let r = reqs[0];
        let bytes = bytes_for(&chunks, r.hash);
        assert_eq!(f.answer(r.ticket, Answer::Bytes(bytes)), Verdict::Store(r.hash));
        assert_eq!(f.answer(r.ticket, Answer::Bytes(bytes)), Verdict::Nothing, "a repeated answer is ignored");
        assert_eq!(f.answer(999, Answer::Bytes(bytes)), Verdict::Nothing, "so is one never asked for");

        // A forged answer bans the peer and frees its other chunks.
        let r2 = reqs[1];
        assert_eq!(f.answer(r2.ticket, Answer::Bytes(b"not the chunk")), Verdict::Forged);
        assert!(f.is_banned(r2.peer));
        f.add_peer(r2.peer);
        assert!(f.next_requests().iter().all(|r| r.peer != r2.peer), "a forger stays out");
    }

    #[test]
    fn not_here_and_failures_move_on_to_other_peers() {
        let chunks: Vec<_> = (0..1).map(chunk).collect();
        let mut f: Fetch<u8> = Fetch::new(chunks.iter().map(|c| &c.1), |_| false);
        f.add_peer(1);
        let [r] = f.next_requests()[..] else { panic!() };
        assert_eq!(f.answer(r.ticket, Answer::NotHere), Verdict::Nothing);
        assert!(f.next_requests().is_empty() && f.stalled(), "peer 1 lacks it and there is no one else");
        f.add_peer(2);
        let [mut r] = f.next_requests()[..] else { panic!() };
        assert_eq!(r.peer, 2);
        for _ in 0..MAX_FAILURES - 1 {
            f.answer(r.ticket, Answer::Failed);
            let [again] = f.next_requests()[..] else { panic!("a failure is retried") };
            assert_eq!((again.peer, again.hash), (2, r.hash));
            r = again;
        }
        f.answer(r.ticket, Answer::Failed);
        assert!(f.stalled(), "peer 2 failed too often");
        f.add_peer(1); // reconnected: it may hold it now
        let [r] = f.next_requests()[..] else { panic!() };
        assert_eq!(f.answer(r.ticket, Answer::Bytes(&chunks[0].0)), Verdict::Store(r.hash));
        assert!(f.done() && !f.stalled());
        assert_eq!(f.progress(), (chunks[0].1.len as u64, chunks[0].1.len as u64));
    }

    #[test]
    fn a_late_answer_never_passes_for_a_newer_request() {
        let chunks: Vec<_> = (0..3).map(chunk).collect();
        let mut f: Fetch<u8> = Fetch::with_window(chunks.iter().map(|c| &c.1), |_| false, 3);
        f.add_peer(1);
        let old = f.next_requests();
        assert_eq!(old.len(), 3);
        // The peer reconnects before answering; the same chunks are asked again.
        f.add_peer(1);
        let new = f.next_requests();
        assert_eq!(new.len(), 3, "its old requests were released");
        for r in &old {
            assert_eq!(f.answer(r.ticket, Answer::Failed), Verdict::Nothing);
        }
        assert_eq!(f.in_flight(), 3, "old failures did not touch the new requests");
        assert!(f.next_requests().is_empty(), "and the window still holds");
        f.remove_peer(1);
        assert_eq!(f.in_flight(), 0);
        let r = new[0];
        assert_eq!(f.answer(r.ticket, Answer::Bytes(bytes_for(&chunks, r.hash))), Verdict::Nothing);
    }

    proptest! {
        /// Through any mix of answers, reconnections and late answers, a chunk
        /// is stored once and only when its bytes are right, no peer has more
        /// than the window in flight, and the transfer ends once every chunk
        /// is held.
        #[test]
        fn every_chunk_is_stored_once_and_only_if_right(
            n in 1usize..30,
            held_mask in any::<u32>(),
            steps in proptest::collection::vec((0u8..8, 0u8..8), 0..500),
        ) {
            let chunks: Vec<_> = (0..n as u8).map(chunk).collect();
            let held: BTreeSet<[u8; 32]> =
                chunks.iter().enumerate().filter(|(i, _)| held_mask >> i & 1 == 1).map(|(_, c)| c.1.hash).collect();
            let window = 3;
            let mut f: Fetch<u8> = Fetch::with_window(chunks.iter().map(|c| &c.1), |h| held.contains(h), window);
            for p in 0..4 { f.add_peer(p); }
            let mut stored: Vec<[u8; 32]> = Vec::new();
            let mut pending: Vec<Request<u8>> = Vec::new();
            for (pick, what) in steps {
                pending.extend(f.next_requests());
                for p in 0..4u8 {
                    prop_assert!(f.peers.get(&p).map_or(0, |x| x.in_flight) <= window);
                }
                if pending.is_empty() { break; }
                // Answers arrive in any order, some after a reconnection.
                let r = pending.remove(pick as usize % pending.len());
                if what == 7 { f.add_peer(r.peer); }
                let bytes = bytes_for(&chunks, r.hash);
                let answer = match what {
                    0 => Answer::NotHere,
                    1 => Answer::Failed,
                    2 if r.peer == 3 => Answer::Bytes(b"forged"),
                    _ => Answer::Bytes(bytes),
                };
                if let Verdict::Store(h) = f.answer(r.ticket, answer) {
                    prop_assert_eq!(h, r.hash);
                    prop_assert!(!held.contains(&h));
                    stored.push(h);
                }
                for p in 0..3 { if f.stalled() { f.add_peer(p); } }
            }
            let distinct: BTreeSet<_> = stored.iter().collect();
            prop_assert_eq!(distinct.len(), stored.len(), "a chunk was stored twice");
            prop_assert_eq!(f.missing(), n - held.len() - stored.len());
            prop_assert_eq!(f.done(), f.missing() == 0);
        }
    }
}
