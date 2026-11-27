//! Drop's chunk model (docs/drop-design.md, "Simulator invariants").
//!
//! One device fetches an item's chunks from peers that each hold some of
//! them, through `tether_core::fetch::Fetch`, the same code the daemon runs.
//! The network loses, delays and reorders answers; peers disconnect and come
//! back (their late answers still arrive); the fetching device crashes and
//! starts the transfer again from what its store holds; and an adversarial
//! member answers with forged bytes: wrong bytes, a truncated chunk, or a
//! real chunk sent for another.
//!
//! What must hold at the end of every run:
//! - every chunk of the item is in the store, and every stored chunk's bytes
//!   hash to its name (nothing forged is ever stored);
//! - each chunk was accepted once, and a chunk already held (before the
//!   transfer, or after a restart) was never asked for again;
//! - no peer ever had more than the window of requests in flight.

use std::collections::{BTreeMap, BTreeSet};

use tether_core::fetch::{Answer, Fetch, Ticket, Verdict};
use tether_core::shelf::{chunk_hash, ChunkRef};

use crate::Rng;

const WINDOW: usize = 4;
const MAX_STEPS: usize = 20_000;

/// What one transfer did.
#[derive(Debug, Default)]
pub struct Outcome {
    pub chunks: usize,
    pub accepted: usize,
    pub forged: usize,
    pub restarts: usize,
}

/// A request on the wire.
struct InFlight {
    /// Which run of the transfer asked (a restart starts a new one).
    run: u32,
    ticket: Ticket,
    peer: u8,
    hash: [u8; 32],
}

pub fn run(rng: &mut Rng) -> Result<Outcome, String> {
    let n = 1 + rng.below(48) as usize;
    // Chunks of different sizes; a few repeated, as identical content would be.
    let mut chunks: Vec<(Vec<u8>, ChunkRef)> = (0..n)
        .map(|i| {
            let mut bytes: Vec<u8> = (0..1 + rng.below(64)).map(|_| rng.below(256) as u8).collect();
            bytes.extend_from_slice(&(i as u32).to_le_bytes());
            let r = ChunkRef { hash: chunk_hash(&bytes), len: bytes.len() as u32 };
            (bytes, r)
        })
        .collect();
    for _ in 0..rng.below(3) {
        let c = chunks[rng.below(n as u64) as usize].clone();
        chunks.push(c);
    }
    let manifest: Vec<ChunkRef> = chunks.iter().map(|c| c.1).collect();
    let bytes_of: BTreeMap<[u8; 32], Vec<u8>> = chunks.iter().map(|(b, r)| (r.hash, b.clone())).collect();
    let distinct: Vec<[u8; 32]> = bytes_of.keys().copied().collect();

    // The fetcher already holds some (from another item, or a run cut short).
    let mut store: BTreeMap<[u8; 32], Vec<u8>> = BTreeMap::new();
    for h in &distinct {
        if rng.chance(0.2) {
            store.insert(*h, bytes_of[h].clone());
        }
    }
    let held_before: BTreeSet<[u8; 32]> = store.keys().copied().collect();

    // Honest peers 0..k hold random subsets that together cover everything;
    // peer k, if present, is an adversarial member.
    let k = 1 + rng.below(3) as u8;
    let mut holds: Vec<BTreeSet<[u8; 32]>> = (0..k).map(|_| BTreeSet::new()).collect();
    for h in &distinct {
        for p in holds.iter_mut() {
            if rng.chance(0.5) {
                p.insert(*h);
            }
        }
        let p = rng.below(u64::from(k)) as usize;
        holds[p].insert(*h);
    }
    let adversary = rng.chance(0.5).then_some(k);
    let peers: Vec<u8> = (0..k).chain(adversary).collect();

    let fault = 0.05 + rng.below(30) as f64 / 100.0;
    let mut out = Outcome { chunks: distinct.len(), ..Outcome::default() };
    let mut accepted: BTreeMap<[u8; 32], usize> = BTreeMap::new();
    let mut connected: BTreeSet<u8> = peers.iter().copied().collect();
    let mut run = 0u32;
    let mut queue: Vec<InFlight> = Vec::new();
    let new_fetch = |store: &BTreeMap<[u8; 32], Vec<u8>>, connected: &BTreeSet<u8>| {
        let mut f: Fetch<u8> = Fetch::with_window(&manifest, |h| store.contains_key(h), WINDOW);
        for p in connected {
            f.add_peer(*p);
        }
        f
    };
    let mut fetch = new_fetch(&store, &connected);

    for _ in 0..MAX_STEPS {
        if fetch.done() {
            break;
        }
        for r in fetch.next_requests() {
            if store.contains_key(&r.hash) {
                return Err("asked for a chunk the store already holds".into());
            }
            queue.push(InFlight { run, ticket: r.ticket, peer: r.peer, hash: r.hash });
        }
        if let Some(p) = peers.iter().find(|p| fetch.in_flight_to(**p) > WINDOW) {
            return Err(format!("{} requests in flight to one peer, window {WINDOW}", fetch.in_flight_to(*p)));
        }

        match rng.below(100) {
            // A peer drops off; its unanswered requests may still be answered late.
            0..=2 if connected.len() > 1 => {
                let p = *connected.iter().nth(rng.below(connected.len() as u64) as usize).unwrap();
                connected.remove(&p);
                fetch.remove_peer(p);
            }
            // A peer comes back (or reconnects while still connected).
            3..=5 => {
                let p = peers[rng.below(peers.len() as u64) as usize];
                connected.insert(p);
                fetch.add_peer(p);
            }
            // The fetching device crashes and starts again from its store.
            6 if rng.chance(0.3) => {
                out.restarts += 1;
                run += 1;
                fetch = new_fetch(&store, &connected);
            }
            _ => {}
        }

        if queue.is_empty() {
            if fetch.stalled() {
                // Nobody can help now: everyone reconnects (as after a network change).
                for p in &peers {
                    connected.insert(*p);
                    fetch.add_peer(*p);
                }
            }
            continue;
        }
        // Deliver an answer, in any order.
        let q = queue.swap_remove(rng.below(queue.len() as u64) as usize);
        if q.run != run {
            continue; // answers to a crashed run reach nobody
        }
        let forged_bytes;
        let answer = if rng.chance(fault) || !connected.contains(&q.peer) && rng.chance(0.5) {
            Answer::Failed // lost, or the connection broke: the request times out
        } else if Some(q.peer) == adversary {
            out.forged += 1;
            forged_bytes = match rng.below(3) {
                0 => bytes_of[&q.hash][..bytes_of[&q.hash].len() - 1].to_vec(),
                1 => bytes_of[&distinct[rng.below(distinct.len() as u64) as usize]].clone(),
                _ => {
                    let mut b = bytes_of[&q.hash].clone();
                    b[0] ^= 1;
                    b
                }
            };
            Answer::Bytes(&forged_bytes)
        } else if holds[q.peer as usize].contains(&q.hash) {
            Answer::Bytes(&bytes_of[&q.hash])
        } else {
            Answer::NotHere
        };
        if let Verdict::Store(hash) = fetch.answer(q.ticket, answer) {
            let Answer::Bytes(bytes) = answer else { return Err("stored without bytes".into()) };
            if hash != q.hash {
                return Err("an answer was stored under another chunk's name".into());
            }
            if store.contains_key(&hash) {
                return Err("accepted a chunk the store already holds".into());
            }
            store.insert(hash, bytes.to_vec());
            *accepted.entry(hash).or_default() += 1;
            out.accepted += 1;
        }
    }

    if !fetch.done() {
        return Err(format!("transfer did not finish: {} of {} chunks missing", fetch.missing(), distinct.len()));
    }
    for h in &distinct {
        match store.get(h) {
            None => return Err("a chunk is missing from the store".into()),
            Some(b) if chunk_hash(b) != *h => return Err("the store holds bytes that are not the chunk".into()),
            _ => {}
        }
    }
    if store.len() != distinct.len() {
        return Err("the store holds something that is not part of the item".into());
    }
    if let Some((_, times)) = accepted.iter().find(|(_, t)| **t != 1) {
        return Err(format!("a chunk was accepted {times} times"));
    }
    if accepted.keys().any(|h| held_before.contains(h)) {
        return Err("a chunk held before the transfer was fetched again".into());
    }
    if accepted.len() + held_before.len() != distinct.len() {
        return Err("accepted and held chunks do not add up to the item".into());
    }
    Ok(out)
}
