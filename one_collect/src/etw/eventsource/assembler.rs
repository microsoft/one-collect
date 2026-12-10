// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Reassembly of EventSource in-band manifest chunks.
//!
//! The manifest envelope has no emission identifier, and real-time sessions
//! can deliver per-CPU buffers out of order, so chunks are ordered by the
//! ETW timestamps of the events that carry them.  One thread writes an
//! emission's chunks in order, starting with chunk 0, and starts the next
//! emission only after finishing the previous one (EventSource's
//! `EventTooBig` retry, which halves the chunk size and restarts at chunk 0,
//! is a new emission).  Each stream assembles the newest emission it has
//! seen:
//!
//! - A chunk written before the partial manifest's emission (before its
//!   chunk 0 or a lower-numbered chunk it holds, or before its chunks when
//!   the header differs) is stale and discarded; it never disturbs the
//!   partial.
//! - A chunk from a newer emission (a later chunk 0, a later chunk with a
//!   different header, a later copy of a chunk already held, or a chunk
//!   written after a higher-numbered chunk held) replaces the partial.
//!   Chunks the partial holds that were written after the newer emission's
//!   chunk 0 carry over.
//! - Chunks that arrive before chunk 0 are buffered; when chunk 0 arrives,
//!   buffered chunks written before it are discarded.
//!
//! A partial manifest completes when every slot holds a chunk, so an
//! emission that loses chunks or is superseded doesn't complete on its own;
//! EventSource re-sends its manifest when a session enables it and on
//! capture-state requests.
//!
//! The envelope doesn't identify the emission, so ordering can't detect a
//! splice of two emissions with the same header: if the last chunks of one
//! and the first chunks of the next are lost or delivered late, the
//! remaining chunks fill every slot in timestamp order and complete.  An
//! EventSource sends the same bytes in every emission, and an equal chunk
//! count means an equal chunk size, so splicing two of its emissions
//! reproduces its manifest exactly.  A splice of two different manifests
//! (which needs a reused process and thread ID and the same chunk count) is
//! usually malformed, and a rejected manifest leaves the process's binding
//! unchanged.  If the newer emission's first chunks were only delayed, that
//! emission can't complete, since the splice took its last chunks.
//!
//! Memory and lifetime are bounded by per-manifest, global, idle-time and
//! absolute-age limits, which also cover chunks waiting for chunk 0.
use std::collections::{BTreeMap, HashMap};
use std::ops::Bound::{Excluded, Unbounded};
use std::time::{Duration, Instant};

use super::envelope::{self, EnvelopeError, ManifestEnvelope};
use super::XxBuildHasher;
use crate::Guid;

/// Maximum size of one reassembled manifest.
pub(crate) const MAX_MANIFEST_BYTES: usize = 8 * 1024 * 1024;
/// Maximum `TotalChunks` accepted (bounds the chunks one partial holds).
pub(crate) const MAX_TOTAL_CHUNKS: u16 = 8192;
/// Maximum number of concurrently assembling manifests (all streams).
pub(crate) const MAX_PARTIALS: usize = 32;
/// Maximum bytes buffered across all partial manifests.
pub(crate) const MAX_PARTIAL_BYTES_TOTAL: usize = 32 * 1024 * 1024;
/// A partial is dropped if no chunk arrives for this long.
pub(crate) const PARTIAL_IDLE_TTL: Duration = Duration::from_secs(10);
/// A partial is dropped this long after its chunk 0, regardless of activity.
pub(crate) const PARTIAL_MAX_AGE: Duration = Duration::from_secs(60);

/// Identity of a manifest emission stream: EventSource writes all chunks of
/// one emission from a single thread.
#[derive(Copy, Clone, PartialEq, Eq, Hash)]
pub(crate) struct StreamKey {
    pub(crate) provider: Guid,
    pub(crate) pid: u32,
    pub(crate) tid: u32,
}

/// Why a chunk was rejected.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Reject {
    Envelope(EnvelopeError),
    /// The chunk belongs to an earlier emission than the stream's partial
    /// manifest.
    Stale,
    /// `TotalChunks` or accumulated bytes exceed the limits.
    TooLarge,
}

pub(crate) enum ChunkOutcome {
    /// Chunk stored; more chunks are needed.
    Pending,
    /// All chunks received: the concatenated manifest bytes and the ETW
    /// timestamp of the emission's chunk 0.
    Complete { manifest: Vec<u8>, emitted_at: i64 },
    Rejected(Reject),
}

/// Result of [`Assembler::add_chunk`].
pub(crate) struct AddResult {
    pub(crate) outcome: ChunkOutcome,
    /// Partial manifests abandoned while handling this chunk (superseded,
    /// rejected, expired, or evicted).
    pub(crate) dropped: u64,
    /// Chunks discarded because they belong to an emission older than the
    /// one being assembled, including this one when the outcome is
    /// [`Reject::Stale`].
    pub(crate) stale: u64,
}

/// One received chunk and the ETW timestamp of the event that carried it.
struct Chunk {
    timestamp: i64,
    bytes: Box<[u8]>,
}

/// Where a chunk goes relative to its stream's partial manifest.
enum Placement {
    /// Into the partial (or a new one if the stream has none).
    Insert,
    /// Chunk 0 of the partial's emission: discard buffered chunks written
    /// before it, then insert it.
    Adopt,
    /// The chunk belongs to an earlier emission than the partial's.
    Stale,
    /// The chunk belongs to a newer emission: replace the partial, carrying
    /// over its chunks written at or after `carry_from` (same header only).
    Supersede { carry_from: Option<i64> },
}

struct Partial {
    header: ManifestEnvelope,
    /// Chunks held, by chunk number.  Their timestamps never decrease as the
    /// chunk number rises: [`Partial::place`] treats a chunk that would break
    /// that order as stale or as the start of a newer emission.
    chunks: BTreeMap<u16, Chunk>,
    bytes: usize,
    started_at: Instant,
    last_update: Instant,
}

impl Partial {
    fn new(header: ManifestEnvelope, now: Instant) -> Self {
        Self {
            header,
            chunks: BTreeMap::new(),
            bytes: 0,
            started_at: now,
            last_update: now,
        }
    }

    /// ETW timestamp of chunk 0, once it has arrived.
    fn anchor(&self) -> Option<i64> {
        self.chunks.get(&0).map(|c| c.timestamp)
    }

    /// ETW timestamp of the most recently written chunk held, which is the
    /// highest-numbered one.
    fn newest(&self) -> i64 {
        self.chunks.last_key_value().map_or(i64::MIN, |(_, c)| c.timestamp)
    }

    /// The held chunks nearest to chunk `number` below and above it.
    fn neighbors(&self, number: u16) -> (Option<&Chunk>, Option<&Chunk>) {
        let below = self.chunks.range(..number).next_back().map(|(_, c)| c);
        let above = self.chunks.range((Excluded(number), Unbounded)).next().map(|(_, c)| c);
        (below, above)
    }

    /// Places a chunk with header `env` written at `timestamp`.
    fn place(&self, env: &ManifestEnvelope, timestamp: i64) -> Placement {
        // Chunks of one emission share a header, so a different header is a
        // different emission: newer only if written after every chunk held.
        if !self.header.same_header(env) {
            return if timestamp < self.newest() {
                Placement::Stale
            } else {
                Placement::Supersede { carry_from: None }
            };
        }

        if env.chunk_number == 0 {
            return match self.anchor() {
                None => Placement::Adopt,
                Some(anchor) if timestamp < anchor => Placement::Stale,
                Some(_) => Placement::Supersede { carry_from: Some(timestamp) },
            };
        }

        // One thread writes an emission's chunks in order, so a chunk written
        // before a lower-numbered chunk held is from an older emission, and
        // one written after a higher-numbered chunk held is from a newer one.
        // Held chunks are in timestamp order, so only the nearest one on each
        // side needs checking.
        let (below, above) = self.neighbors(env.chunk_number);
        if below.is_some_and(|c| timestamp < c.timestamp) {
            return Placement::Stale;
        }

        match self.chunks.get(&env.chunk_number) {
            None if above.is_some_and(|c| c.timestamp < timestamp) => {
                Placement::Supersede { carry_from: Some(timestamp) }
            }
            None => Placement::Insert,
            // A later copy of a chunk already held comes from a newer
            // emission; every chunk of the partial's emission predates it.
            Some(held) if timestamp > held.timestamp => {
                Placement::Supersede { carry_from: Some(timestamp) }
            }
            Some(_) => Placement::Stale,
        }
    }

    fn insert(&mut self, number: u16, chunk: Chunk, now: Instant) {
        debug_assert!(
            {
                let (below, above) = self.neighbors(number);
                below.is_none_or(|c| c.timestamp <= chunk.timestamp)
                    && above.is_none_or(|c| chunk.timestamp <= c.timestamp)
            },
            "chunk {number} is out of timestamp order"
        );
        self.bytes += chunk.bytes.len();
        self.last_update = now;
        let replaced = self.chunks.insert(number, chunk);
        debug_assert!(replaced.is_none(), "chunk {number} was already held");
    }

    /// Drops chunks written before `timestamp`.  Returns how many chunks and
    /// bytes were dropped.
    fn discard_older_than(&mut self, timestamp: i64) -> (u64, usize) {
        let mut count = 0;
        let mut bytes = 0;
        // Timestamps follow chunk order, so the older chunks come first.
        while let Some(oldest) = self.chunks.first_entry() {
            if oldest.get().timestamp >= timestamp {
                break;
            }
            bytes += oldest.remove().bytes.len();
            count += 1;
        }
        self.bytes -= bytes;
        (count, bytes)
    }

    /// Replaces this partial with one for the newer emission of a chunk with
    /// header `env`, carrying over the chunks written at or after
    /// `carry_from` except the one that chunk replaces.  Returns the new
    /// partial and how many chunks were dropped.
    fn supersede(mut self, env: ManifestEnvelope, carry_from: Option<i64>, now: Instant) -> (Self, u64) {
        let held = self.chunks.len();
        let mut fresh = Partial::new(env, now);
        if let Some(from) = carry_from {
            self.discard_older_than(from);
            if let Some(replaced) = self.chunks.remove(&env.chunk_number) {
                self.bytes -= replaced.bytes.len();
            }
            fresh.chunks = self.chunks;
            fresh.bytes = self.bytes;
        }
        let dropped = (held - fresh.chunks.len()) as u64;
        (fresh, dropped)
    }

    fn is_complete(&self) -> bool {
        self.chunks.len() == usize::from(self.header.total_chunks)
    }

    fn into_manifest(self) -> Vec<u8> {
        let mut manifest = Vec::with_capacity(self.bytes);
        for chunk in self.chunks.into_values() {
            manifest.extend_from_slice(&chunk.bytes);
        }
        manifest
    }

    fn is_stale(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.last_update) > PARTIAL_IDLE_TTL
            || now.saturating_duration_since(self.started_at) > PARTIAL_MAX_AGE
    }
}

#[derive(Default)]
pub(crate) struct Assembler {
    partials: HashMap<StreamKey, Partial, XxBuildHasher>,
    total_bytes: usize,
}

impl Assembler {
    pub(crate) fn is_empty(&self) -> bool {
        self.partials.is_empty()
    }

    /// Feeds one manifest event payload (envelope + chunk bytes) carried by
    /// an event with ETW timestamp `timestamp`.
    pub(crate) fn add_chunk(
        &mut self,
        key: StreamKey,
        user_data: &[u8],
        timestamp: i64,
        now: Instant,
    ) -> AddResult {
        let mut dropped = self.sweep(now);
        let mut stale = 0;

        let (env, data) = match envelope::parse(user_data) {
            Ok(parsed) => parsed,
            Err(e) => return self.reject(&key, timestamp, dropped, stale, Reject::Envelope(e)),
        };

        if env.total_chunks > MAX_TOTAL_CHUNKS || data.len() > MAX_MANIFEST_BYTES {
            return self.reject(&key, timestamp, dropped, stale, Reject::TooLarge);
        }

        let placement = match self.partials.get(&key) {
            Some(partial) => partial.place(&env, timestamp),
            None => Placement::Insert,
        };

        match placement {
            Placement::Insert => {}
            Placement::Stale => {
                let outcome = ChunkOutcome::Rejected(Reject::Stale);
                return AddResult { outcome, dropped, stale: stale + 1 };
            }
            Placement::Adopt => {
                let partial = self.partials.get_mut(&key).expect("partial present");
                let (count, bytes) = partial.discard_older_than(timestamp);
                stale += count;
                self.total_bytes -= bytes;
                // Every buffered chunk was from an older emission, so chunk 0
                // starts a new partial.
                if partial.chunks.is_empty() {
                    *partial = Partial::new(env, now);
                    dropped += 1;
                }
            }
            Placement::Supersede { carry_from } => {
                let old = self.partials.remove(&key).expect("partial present");
                self.total_bytes -= old.bytes;
                dropped += 1;

                let (fresh, discarded) = old.supersede(env, carry_from, now);
                stale += discarded;
                if env.total_chunks > 1 {
                    self.total_bytes += fresh.bytes;
                    self.partials.insert(key, fresh);
                }
            }
        }

        if env.total_chunks == 1 {
            let outcome = ChunkOutcome::Complete { manifest: data.to_vec(), emitted_at: timestamp };
            return AddResult { outcome, dropped, stale };
        }

        let partial = self.partials.entry(key).or_insert_with(|| Partial::new(env, now));

        if partial.bytes + data.len() > MAX_MANIFEST_BYTES {
            return self.reject(&key, timestamp, dropped, stale, Reject::TooLarge);
        }

        partial.insert(env.chunk_number, Chunk { timestamp, bytes: data.into() }, now);
        self.total_bytes += data.len();

        if partial.is_complete() {
            let partial = self.partials.remove(&key).expect("partial present");
            self.total_bytes -= partial.bytes;
            let emitted_at = partial.anchor().expect("complete partial has chunk 0");
            let outcome = ChunkOutcome::Complete { manifest: partial.into_manifest(), emitted_at };
            return AddResult { outcome, dropped, stale };
        }

        dropped += self.enforce_caps(&key);
        AddResult { outcome: ChunkOutcome::Pending, dropped, stale }
    }

    /// Rejects a chunk written at `timestamp` and abandons `key`'s partial
    /// manifest, unless the chunk was written before the partial's chunk 0:
    /// it then belongs to an older emission and leaves the partial alone.
    fn reject(&mut self, key: &StreamKey, timestamp: i64, dropped: u64, stale: u64, reason: Reject) -> AddResult {
        let older = self.partials.get(key)
            .and_then(Partial::anchor)
            .is_some_and(|anchor| timestamp < anchor);
        let dropped = dropped + u64::from(!older && self.remove(key));
        AddResult { outcome: ChunkOutcome::Rejected(reason), dropped, stale }
    }
    /// Drops partials that exceeded the idle TTL or absolute max age.
    /// Returns the number dropped.
    pub(crate) fn sweep(&mut self, now: Instant) -> u64 {
        if self.partials.is_empty() {
            return 0;
        }

        let before = self.partials.len();
        let mut freed = 0usize;
        self.partials.retain(|_, p| {
            let stale = p.is_stale(now);
            if stale {
                freed += p.bytes;
            }
            !stale
        });
        self.total_bytes -= freed;

        (before - self.partials.len()) as u64
    }

    fn remove(&mut self, key: &StreamKey) -> bool {
        match self.partials.remove(key) {
            Some(p) => {
                self.total_bytes -= p.bytes;
                true
            }
            None => false,
        }
    }

    /// Evicts the least-recently-updated partials (never `keep`) until the
    /// global count and byte limits hold.  Returns the number evicted.
    fn enforce_caps(&mut self, keep: &StreamKey) -> u64 {
        let mut evicted = 0;

        while self.partials.len() > MAX_PARTIALS || self.total_bytes > MAX_PARTIAL_BYTES_TOTAL {
            let oldest = self.partials
                .iter()
                .filter(|(k, _)| *k != keep)
                .min_by_key(|(_, p)| p.last_update)
                .map(|(k, _)| *k);

            match oldest {
                Some(k) => {
                    self.remove(&k);
                    evicted += 1;
                }
                None => break,
            }
        }

        evicted
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.partials.len()
    }

    #[cfg(test)]
    pub(crate) fn total_bytes(&self) -> usize {
        self.total_bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::envelope::build_chunk;

    fn key(pid: u32, tid: u32) -> StreamKey {
        StreamKey { provider: Guid::from_u128(0xABCD), pid, tid }
    }

    /// Adds a chunk written at ETW timestamp 0.
    fn add(a: &mut Assembler, key: StreamKey, data: &[u8], now: Instant) -> AddResult {
        a.add_chunk(key, data, 0, now)
    }

    fn complete(r: AddResult) -> Vec<u8> {
        match r.outcome {
            ChunkOutcome::Complete { manifest, .. } => manifest,
            ChunkOutcome::Pending => panic!("expected Complete, got Pending"),
            ChunkOutcome::Rejected(why) => panic!("expected Complete, got {why:?}"),
        }
    }

    fn pending(r: AddResult) {
        assert!(matches!(r.outcome, ChunkOutcome::Pending), "expected Pending");
    }

    fn rejected(r: AddResult) -> Reject {
        match r.outcome {
            ChunkOutcome::Rejected(why) => why,
            _ => panic!("expected Rejected"),
        }
    }

    #[test]
    fn single_chunk_completes_immediately() {
        let mut a = Assembler::default();
        let now = Instant::now();
        assert_eq!(complete(add(&mut a, key(1, 1), &build_chunk(1, 0, b"abc"), now)), b"abc");
        assert!(a.is_empty());
    }

    #[test]
    fn chunks_complete_in_any_order() {
        let now = Instant::now();

        let mut a = Assembler::default();
        pending(add(&mut a, key(1, 1), &build_chunk(3, 0, b"aa"), now));
        pending(add(&mut a, key(1, 1), &build_chunk(3, 1, b"bb"), now));
        assert_eq!(complete(add(&mut a, key(1, 1), &build_chunk(3, 2, b"cc"), now)), b"aabbcc");
        assert_eq!(a.total_bytes(), 0);

        let mut a = Assembler::default();
        pending(add(&mut a, key(1, 1), &build_chunk(3, 0, b"aa"), now));
        pending(add(&mut a, key(1, 1), &build_chunk(3, 2, b"cc"), now));
        assert_eq!(complete(add(&mut a, key(1, 1), &build_chunk(3, 1, b"bb"), now)), b"aabbcc");

        // Chunks delivered before chunk 0 are buffered and adopted.
        let mut a = Assembler::default();
        pending(add(&mut a, key(1, 1), &build_chunk(3, 2, b"cc"), now));
        pending(add(&mut a, key(1, 1), &build_chunk(3, 1, b"bb"), now));
        let r = add(&mut a, key(1, 1), &build_chunk(3, 0, b"aa"), now);
        assert_eq!((r.dropped, r.stale), (0, 0));
        assert_eq!(complete(r), b"aabbcc");
        assert_eq!(a.total_bytes(), 0);
    }

    #[test]
    fn largest_manifest_completes_with_gaps_filled_later() {
        let now = Instant::now();
        let mut a = Assembler::default();
        let mut add_n = |n: u16| {
            a.add_chunk(key(1, 1), &build_chunk(MAX_TOTAL_CHUNKS, n, &n.to_le_bytes()), i64::from(n), now)
        };

        // Even-numbered chunks arrive first, then the odd ones fill the gaps.
        for n in (0..MAX_TOTAL_CHUNKS).step_by(2) {
            pending(add_n(n));
        }
        for n in (1..MAX_TOTAL_CHUNKS - 1).step_by(2) {
            pending(add_n(n));
        }
        let manifest = complete(add_n(MAX_TOTAL_CHUNKS - 1));

        let expected: Vec<u8> = (0..MAX_TOTAL_CHUNKS).flat_map(u16::to_le_bytes).collect();
        assert_eq!(manifest, expected);
        assert_eq!(a.total_bytes(), 0);
    }

    #[test]
    fn chunks_older_than_chunk_zero_are_discarded() {
        let start = Instant::now();
        let now = start + Duration::from_secs(1);
        let mut a = Assembler::default();

        // Chunk 1 of an earlier emission (its chunk 0 was lost) is buffered,
        // then dropped when the next emission's chunk 0 shows it is older.
        // Nothing of the old partial is left, so chunk 0 starts a new one.
        pending(a.add_chunk(key(1, 1), &build_chunk(2, 1, b"old"), 5, start));
        let r = a.add_chunk(key(1, 1), &build_chunk(2, 0, b"aa"), 10, now);
        assert_eq!((r.dropped, r.stale), (1, 1));
        pending(r);
        assert_eq!(a.total_bytes(), 2);
        assert_eq!(a.partials[&key(1, 1)].started_at, now);

        // A late chunk from the earlier emission is rejected without
        // abandoning the partial.
        let r = a.add_chunk(key(1, 1), &build_chunk(2, 1, b"old"), 6, now);
        assert_eq!((r.dropped, r.stale), (0, 1));
        assert_eq!(rejected(r), Reject::Stale);

        assert_eq!(complete(a.add_chunk(key(1, 1), &build_chunk(2, 1, b"bb"), 11, now)), b"aabb");
    }

    #[test]
    fn completion_reports_the_chunk_zero_timestamp() {
        let now = Instant::now();
        let mut a = Assembler::default();
        let emitted = |r: AddResult| match r.outcome {
            ChunkOutcome::Complete { emitted_at, .. } => emitted_at,
            _ => panic!("expected Complete"),
        };

        assert_eq!(emitted(a.add_chunk(key(1, 1), &build_chunk(1, 0, b"a"), 7, now)), 7);
        pending(a.add_chunk(key(1, 1), &build_chunk(2, 1, b"b"), 21, now));
        assert_eq!(emitted(a.add_chunk(key(1, 1), &build_chunk(2, 0, b"a"), 20, now)), 20);
    }

    #[test]
    fn older_chunk_zero_does_not_replace_a_newer_emission() {
        let now = Instant::now();

        // An anchored partial keeps its emission when a late, older chunk 0
        // arrives.
        let mut a = Assembler::default();
        pending(a.add_chunk(key(1, 1), &build_chunk(3, 0, b"aa"), 10, now));
        pending(a.add_chunk(key(1, 1), &build_chunk(3, 1, b"bb"), 11, now));
        let r = a.add_chunk(key(1, 1), &build_chunk(3, 0, b"old"), 5, now);
        assert_eq!((r.dropped, r.stale), (0, 1));
        assert_eq!(rejected(r), Reject::Stale);
        assert_eq!(complete(a.add_chunk(key(1, 1), &build_chunk(3, 2, b"cc"), 12, now)), b"aabbcc");

        // So does a partial buffering chunks of a newer emission with a
        // different header.
        let mut a = Assembler::default();
        pending(a.add_chunk(key(1, 1), &build_chunk(2, 1, b"bb"), 21, now));
        assert_eq!(rejected(a.add_chunk(key(1, 1), &build_chunk(3, 0, b"old"), 10, now)), Reject::Stale);
        assert_eq!(complete(a.add_chunk(key(1, 1), &build_chunk(2, 0, b"aa"), 20, now)), b"aabb");
    }

    #[test]
    fn newer_chunk_zero_keeps_its_own_early_chunks() {
        let now = Instant::now();
        let mut a = Assembler::default();

        // Emission A (chunk 0 at 10) is incomplete when chunk 1 of emission B
        // arrives ahead of B's chunk 0.
        pending(a.add_chunk(key(1, 1), &build_chunk(3, 0, b"A0"), 10, now));
        pending(a.add_chunk(key(1, 1), &build_chunk(3, 1, b"B1"), 21, now));

        let r = a.add_chunk(key(1, 1), &build_chunk(3, 0, b"B0"), 20, now);
        assert_eq!((r.dropped, r.stale), (1, 1), "A is abandoned, B1 carries over");
        pending(r);
        assert_eq!(complete(a.add_chunk(key(1, 1), &build_chunk(3, 2, b"B2"), 22, now)), b"B0B1B2");
        assert_eq!(a.total_bytes(), 0);
    }

    #[test]
    fn chunks_out_of_write_order_are_from_different_emissions() {
        let now = Instant::now();

        // Emission A's chunks 0 and 2 (written at 10 and 12), then chunk 1 of
        // emission B (21).  Chunk 1 was written after chunk 2, so B is newer
        // and replaces A instead of completing a mixed manifest.
        let mut a = Assembler::default();
        pending(a.add_chunk(key(1, 1), &build_chunk(3, 0, b"A0"), 10, now));
        pending(a.add_chunk(key(1, 1), &build_chunk(3, 2, b"A2"), 12, now));
        let r = a.add_chunk(key(1, 1), &build_chunk(3, 1, b"B1"), 21, now);
        assert_eq!((r.dropped, r.stale), (1, 2));
        pending(r);
        pending(a.add_chunk(key(1, 1), &build_chunk(3, 0, b"B0"), 20, now));
        assert_eq!(complete(a.add_chunk(key(1, 1), &build_chunk(3, 2, b"B2"), 22, now)), b"B0B1B2");

        // In the other arrival order, A's chunk 2 was written before the
        // chunk 1 held, so it's stale.
        let mut a = Assembler::default();
        pending(a.add_chunk(key(1, 1), &build_chunk(3, 0, b"A0"), 10, now));
        pending(a.add_chunk(key(1, 1), &build_chunk(3, 1, b"B1"), 21, now));
        let r = a.add_chunk(key(1, 1), &build_chunk(3, 2, b"A2"), 12, now);
        assert_eq!((r.dropped, r.stale), (0, 1));
        assert_eq!(rejected(r), Reject::Stale);
        pending(a.add_chunk(key(1, 1), &build_chunk(3, 0, b"B0"), 20, now));
        assert_eq!(complete(a.add_chunk(key(1, 1), &build_chunk(3, 2, b"B2"), 22, now)), b"B0B1B2");
        assert_eq!(a.total_bytes(), 0);
    }

    #[test]
    fn interleaved_streams_are_independent() {
        let mut a = Assembler::default();
        let now = Instant::now();
        let other_provider = StreamKey { provider: Guid::from_u128(0x1234), pid: 1, tid: 1 };

        pending(add(&mut a, key(1, 1), &build_chunk(2, 0, b"A0"), now));
        pending(add(&mut a, key(1, 2), &build_chunk(2, 0, b"B0"), now));
        pending(add(&mut a, other_provider, &build_chunk(2, 0, b"C0"), now));

        assert_eq!(complete(add(&mut a, key(1, 2), &build_chunk(2, 1, b"B1"), now)), b"B0B1");
        assert_eq!(complete(add(&mut a, other_provider, &build_chunk(2, 1, b"C1"), now)), b"C0C1");
        assert_eq!(complete(add(&mut a, key(1, 1), &build_chunk(2, 1, b"A1"), now)), b"A0A1");
    }

    #[test]
    fn chunk_zero_restarts_with_new_total() {
        // Simulates EventSource's EventTooBig retry: chunk 0 with 2 chunks,
        // then a restart with smaller chunks (3 total).
        let mut a = Assembler::default();
        let now = Instant::now();
        pending(add(&mut a, key(1, 1), &build_chunk(2, 0, b"xxxx"), now));

        let r = add(&mut a, key(1, 1), &build_chunk(3, 0, b"ab"), now);
        assert_eq!(r.dropped, 1, "restart abandons the previous partial");
        pending(r);

        pending(add(&mut a, key(1, 1), &build_chunk(3, 1, b"cd"), now));
        assert_eq!(complete(add(&mut a, key(1, 1), &build_chunk(3, 2, b"ef"), now)), b"abcdef");

        // A second chunk 0 with the same header also restarts.
        pending(add(&mut a, key(1, 1), &build_chunk(2, 0, b"x"), now));
        let r = add(&mut a, key(1, 1), &build_chunk(2, 0, b"a"), now);
        assert_eq!(r.dropped, 1);
        pending(r);
        assert_eq!(complete(add(&mut a, key(1, 1), &build_chunk(2, 1, b"b"), now)), b"ab");
    }

    #[test]
    fn duplicates_and_header_changes_follow_timestamps() {
        let now = Instant::now();

        // A copy of a held chunk that isn't newer is stale; the partial stays.
        let mut a = Assembler::default();
        pending(a.add_chunk(key(1, 1), &build_chunk(3, 0, b"aa"), 10, now));
        pending(a.add_chunk(key(1, 1), &build_chunk(3, 1, b"bb"), 11, now));
        let r = a.add_chunk(key(1, 1), &build_chunk(3, 1, b"bb"), 11, now);
        assert_eq!((r.dropped, r.stale), (0, 1));
        assert_eq!(rejected(r), Reject::Stale);
        assert_eq!(complete(a.add_chunk(key(1, 1), &build_chunk(3, 2, b"cc"), 12, now)), b"aabbcc");

        // A later copy starts the newer emission; the older one is abandoned.
        let mut a = Assembler::default();
        pending(a.add_chunk(key(1, 1), &build_chunk(3, 0, b"A0"), 10, now));
        pending(a.add_chunk(key(1, 1), &build_chunk(3, 1, b"A1"), 11, now));
        let r = a.add_chunk(key(1, 1), &build_chunk(3, 1, b"B1"), 21, now);
        assert_eq!((r.dropped, r.stale), (1, 2));
        pending(r);
        pending(a.add_chunk(key(1, 1), &build_chunk(3, 0, b"B0"), 20, now));
        assert_eq!(complete(a.add_chunk(key(1, 1), &build_chunk(3, 2, b"B2"), 22, now)), b"B0B1B2");

        // A later chunk with a different header also starts a newer emission.
        let mut a = Assembler::default();
        pending(a.add_chunk(key(1, 1), &build_chunk(3, 0, b"A0"), 10, now));
        let r = a.add_chunk(key(1, 1), &build_chunk(2, 1, b"B1"), 21, now);
        assert_eq!((r.dropped, r.stale), (1, 1));
        pending(r);
        assert_eq!(complete(a.add_chunk(key(1, 1), &build_chunk(2, 0, b"B0"), 20, now)), b"B0B1");
    }

    #[test]
    fn stale_chunk_with_another_header_keeps_the_newer_partial() {
        let now = Instant::now();
        let mut a = Assembler::default();

        // Emission B (2 chunks, chunk 0 at 20) is in progress when a late
        // chunk of emission A (3 chunks, written at 10) arrives.
        pending(a.add_chunk(key(1, 1), &build_chunk(2, 0, b"B0"), 20, now));
        let r = a.add_chunk(key(1, 1), &build_chunk(3, 1, b"A1"), 10, now);
        assert_eq!((r.dropped, r.stale), (0, 1));
        assert_eq!(rejected(r), Reject::Stale);
        assert_eq!(complete(a.add_chunk(key(1, 1), &build_chunk(2, 1, b"B1"), 21, now)), b"B0B1");
    }

    #[test]
    fn superseding_a_partial_counts_it_as_dropped() {
        let now = Instant::now();
        let mut a = Assembler::default();

        // A buffered chunk of an older emission with another header, then the
        // newer emission's chunk 0.
        pending(a.add_chunk(key(1, 1), &build_chunk(3, 2, b"A2"), 5, now));
        let r = a.add_chunk(key(1, 1), &build_chunk(2, 0, b"B0"), 10, now);
        assert_eq!((r.dropped, r.stale), (1, 1));
        pending(r);
        assert_eq!(a.total_bytes(), 2);
    }

    #[test]
    fn invalid_envelope_drops_stream_partial() {
        let mut a = Assembler::default();
        let now = Instant::now();
        pending(add(&mut a, key(1, 1), &build_chunk(3, 0, b"aa"), now));

        let mut bad = build_chunk(3, 1, b"bb");
        bad[3] = 0;
        let r = add(&mut a, key(1, 1), &bad, now);
        assert_eq!(r.dropped, 1);
        assert_eq!(rejected(r), Reject::Envelope(EnvelopeError::BadMagic));
        assert!(a.is_empty());
    }

    #[test]
    fn rejected_chunk_written_before_chunk_zero_keeps_the_partial() {
        let now = Instant::now();
        let mut a = Assembler::default();
        pending(a.add_chunk(key(1, 1), &build_chunk(2, 0, b"aa"), 10, now));

        // Both were written before chunk 0, so they're from an older emission.
        let mut bad = build_chunk(2, 1, b"bb");
        bad[3] = 0;
        let r = a.add_chunk(key(1, 1), &bad, 5, now);
        assert_eq!(r.dropped, 0);
        assert_eq!(rejected(r), Reject::Envelope(EnvelopeError::BadMagic));
        let r = a.add_chunk(key(1, 1), &build_chunk(MAX_TOTAL_CHUNKS + 1, 1, b"x"), 5, now);
        assert_eq!(r.dropped, 0);
        assert_eq!(rejected(r), Reject::TooLarge);

        assert_eq!(complete(a.add_chunk(key(1, 1), &build_chunk(2, 1, b"bb"), 11, now)), b"aabb");
    }

    #[test]
    fn size_limits_are_enforced() {
        let mut a = Assembler::default();
        let now = Instant::now();
        assert_eq!(
            rejected(add(&mut a, key(1, 1), &build_chunk(MAX_TOTAL_CHUNKS + 1, 0, b"a"), now)),
            Reject::TooLarge
        );

        let half = vec![b'x'; MAX_MANIFEST_BYTES / 2 + 1];
        pending(add(&mut a, key(1, 1), &build_chunk(3, 0, &half), now));
        assert_eq!(rejected(add(&mut a, key(1, 1), &build_chunk(3, 1, &half), now)), Reject::TooLarge);
        assert!(a.is_empty());
        assert_eq!(a.total_bytes(), 0);
    }

    #[test]
    fn idle_ttl_and_max_age_expire_partials() {
        let start = Instant::now();

        let mut a = Assembler::default();
        pending(add(&mut a, key(1, 1), &build_chunk(3, 0, b"aa"), start));
        assert_eq!(a.sweep(start + PARTIAL_IDLE_TTL), 0);
        assert_eq!(a.sweep(start + PARTIAL_IDLE_TTL + Duration::from_millis(1)), 1);
        assert_eq!(a.total_bytes(), 0);

        // Chunks waiting for chunk 0 expire the same way.
        pending(add(&mut a, key(1, 1), &build_chunk(3, 2, b"cc"), start));
        assert_eq!(a.sweep(start + PARTIAL_IDLE_TTL + Duration::from_millis(1)), 1);
        assert!(a.is_empty());

        // A trickling stream stays within the idle TTL but hits the max age;
        // the chunk that arrives after it starts a new partial.
        let mut a = Assembler::default();
        pending(add(&mut a, key(1, 1), &build_chunk(MAX_TOTAL_CHUNKS, 0, b"a"), start));
        let mut t = start;
        let mut n = 1;
        while t.saturating_duration_since(start) <= PARTIAL_MAX_AGE {
            t += Duration::from_secs(5);
            let r = add(&mut a, key(1, 1), &build_chunk(MAX_TOTAL_CHUNKS, n, b"a"), t);
            n += 1;
            let expired = t.saturating_duration_since(start) > PARTIAL_MAX_AGE;
            assert_eq!(r.dropped, u64::from(expired));
            pending(r);
        }
        assert_eq!(a.len(), 1);
        assert_eq!(a.total_bytes(), 1);
    }

    #[test]
    fn global_partial_cap_evicts_oldest() {
        let start = Instant::now();
        let mut a = Assembler::default();

        for i in 0..MAX_PARTIALS as u32 {
            let r = add(&mut a, key(i, 0), &build_chunk(2, 0, b"a"), start + Duration::from_millis(i as u64));
            assert_eq!(r.dropped, 0);
        }

        let later = start + Duration::from_secs(1);
        let r = add(&mut a, key(999, 0), &build_chunk(2, 0, b"a"), later);
        assert_eq!(r.dropped, 1);
        assert_eq!(a.len(), MAX_PARTIALS);

        // The oldest (pid 0) was evicted with its chunk 0, so its next chunk
        // waits for a chunk 0 that won't come.
        pending(add(&mut a, key(0, 0), &build_chunk(2, 1, b"b"), later));
        // The newest survives.
        assert_eq!(complete(add(&mut a, key(999, 0), &build_chunk(2, 1, b"b"), later)), b"ab");
    }
}