// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Reassembly of EventSource in-band manifest chunks.
//!
//! The manifest envelope has no emission identifier, so chunk 0 anchors an
//! emission.  A chunk 0 that doesn't fit the stream's partial manifest (a
//! second chunk 0, or a new `TotalChunks` as in the sender's `EventTooBig`
//! retry, which halves the chunk size and restarts at chunk 0) starts a new
//! one, keeping any of its chunks that arrived ahead of it; a chunk 0 written
//! before the partial's own emission is discarded instead.  Real-time
//! sessions can deliver per-CPU buffers out of order, so chunks may arrive in
//! any order: chunks seen before chunk 0 are buffered and adopted when it
//! arrives, unless their ETW timestamp shows they were written before it
//! (they belong to an earlier emission).  A chunk written before an already
//! received chunk 0 is discarded the same way.
//!
//! Memory and lifetime are bounded by per-manifest, global, idle-time and
//! absolute-age limits, which also cover chunks waiting for chunk 0.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use super::envelope::{self, EnvelopeError, ManifestEnvelope};
use super::XxBuildHasher;
use crate::Guid;

/// Maximum size of one reassembled manifest.
pub(crate) const MAX_MANIFEST_BYTES: usize = 8 * 1024 * 1024;
/// Maximum `TotalChunks` accepted (bounds the per-partial slot vector).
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
    /// The chunk predates its stream's chunk 0, so it belongs to an earlier
    /// emission.
    Stale,
    /// Chunk header disagrees with the stream's partial manifest.
    HeaderMismatch,
    /// The chunk's slot was already filled.
    Duplicate,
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
    /// Partial manifests abandoned while handling this chunk (restarted,
    /// rejected, expired, or evicted).
    pub(crate) dropped: u64,
    /// Chunks discarded because they predate their stream's chunk 0,
    /// including this one when the outcome is [`Reject::Stale`].
    pub(crate) stale: u64,
}

/// One received chunk and the ETW timestamp of the event that carried it.
struct Chunk {
    timestamp: i64,
    bytes: Box<[u8]>,
}

struct Partial {
    header: ManifestEnvelope,
    chunks: Vec<Option<Chunk>>,
    received: u16,
    bytes: usize,
    started_at: Instant,
    last_update: Instant,
}

impl Partial {
    fn new(header: ManifestEnvelope, now: Instant) -> Self {
        Self {
            header,
            chunks: (0..header.total_chunks).map(|_| None).collect(),
            received: 0,
            bytes: 0,
            started_at: now,
            last_update: now,
        }
    }

    /// ETW timestamp of chunk 0, once it has arrived.
    fn anchor(&self) -> Option<i64> {
        self.chunks[0].as_ref().map(|c| c.timestamp)
    }

    /// Whether a chunk 0 with header `env` written at `timestamp` belongs to
    /// an earlier emission than this partial: its own chunk 0 was written
    /// later, or it holds chunks of a different emission written later.
    fn is_newer_than(&self, env: &ManifestEnvelope, timestamp: i64) -> bool {
        match self.anchor() {
            Some(anchor) => anchor > timestamp,
            None => !self.header.same_header(env)
                && self.chunks.iter().flatten().any(|c| c.timestamp >= timestamp),
        }
    }

    fn insert(&mut self, slot: usize, chunk: Chunk, now: Instant) {
        self.bytes += chunk.bytes.len();
        self.received += 1;
        self.last_update = now;
        self.chunks[slot] = Some(chunk);
    }

    /// Drops chunks written before `timestamp`.  Returns how many chunks and
    /// bytes were dropped.
    fn discard_older_than(&mut self, timestamp: i64) -> (u64, usize) {
        let mut count = 0u16;
        let mut bytes = 0;
        for slot in &mut self.chunks {
            if slot.as_ref().is_some_and(|c| c.timestamp < timestamp) {
                bytes += slot.take().map_or(0, |c| c.bytes.len());
                count += 1;
            }
        }
        self.received -= count;
        self.bytes -= bytes;
        (u64::from(count), bytes)
    }

    fn is_complete(&self) -> bool {
        self.received == self.header.total_chunks
    }

    fn into_manifest(self) -> Vec<u8> {
        let mut manifest = Vec::with_capacity(self.bytes);
        for chunk in self.chunks.into_iter().flatten() {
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
            Err(e) => return self.reject(&key, dropped, stale, Reject::Envelope(e)),
        };

        if env.total_chunks > MAX_TOTAL_CHUNKS || data.len() > MAX_MANIFEST_BYTES {
            return self.reject(&key, dropped, stale, Reject::TooLarge);
        }

        let mut carried = Vec::new();
        if env.chunk_number == 0 {
            if let Some(partial) = self.partials.get(&key) {
                if partial.is_newer_than(&env, timestamp) {
                    let outcome = ChunkOutcome::Rejected(Reject::Stale);
                    return AddResult { outcome, dropped, stale: stale + 1 };
                }

                // A chunk 0 that doesn't fit the stream's partial (a second
                // chunk 0, or a new header such as the EventTooBig retry's)
                // starts a new emission.  Chunks of the new emission that
                // arrived ahead of it carry over.
                if partial.anchor().is_some() || !partial.header.same_header(&env) {
                    let old = self.partials.remove(&key).expect("partial present");
                    self.total_bytes -= old.bytes;
                    let anchored = old.anchor().is_some();
                    let same_header = old.header.same_header(&env);
                    for (slot, chunk) in old.chunks.into_iter().enumerate().skip(1) {
                        let Some(chunk) = chunk else { continue };
                        if same_header && chunk.timestamp >= timestamp {
                            carried.push((slot, chunk));
                        } else if !anchored {
                            stale += 1;
                        }
                    }
                    if anchored {
                        dropped += 1;
                    }
                }
            }
        }

        if env.total_chunks == 1 {
            let outcome = ChunkOutcome::Complete { manifest: data.to_vec(), emitted_at: timestamp };
            return AddResult { outcome, dropped, stale };
        }

        let partial = self.partials.entry(key).or_insert_with(|| Partial::new(env, now));
        for (slot, chunk) in carried {
            self.total_bytes += chunk.bytes.len();
            partial.insert(slot, chunk, now);
        }

        if !partial.header.same_header(&env) {
            return self.reject(&key, dropped, stale, Reject::HeaderMismatch);
        }

        if env.chunk_number == 0 {
            // Chunks buffered before chunk 0 but written before it belong to
            // an earlier emission.
            let (count, bytes) = partial.discard_older_than(timestamp);
            stale += count;
            self.total_bytes -= bytes;
        } else if partial.anchor().is_some_and(|anchor| timestamp < anchor) {
            let outcome = ChunkOutcome::Rejected(Reject::Stale);
            return AddResult { outcome, dropped, stale: stale + 1 };
        }

        let slot = usize::from(env.chunk_number);
        if partial.chunks[slot].is_some() {
            return self.reject(&key, dropped, stale, Reject::Duplicate);
        }

        if partial.bytes + data.len() > MAX_MANIFEST_BYTES {
            return self.reject(&key, dropped, stale, Reject::TooLarge);
        }

        partial.insert(slot, Chunk { timestamp, bytes: data.into() }, now);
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

    /// Abandons `key`'s partial manifest, if any, and rejects the chunk.
    fn reject(&mut self, key: &StreamKey, dropped: u64, stale: u64, reason: Reject) -> AddResult {
        let dropped = dropped + u64::from(self.remove(key));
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
    fn chunks_older_than_chunk_zero_are_discarded() {
        let now = Instant::now();
        let mut a = Assembler::default();

        // Chunk 1 of an earlier emission (its chunk 0 was lost) is buffered,
        // then dropped when the next emission's chunk 0 shows it is older.
        pending(a.add_chunk(key(1, 1), &build_chunk(2, 1, b"old"), 5, now));
        let r = a.add_chunk(key(1, 1), &build_chunk(2, 0, b"aa"), 10, now);
        assert_eq!(r.stale, 1);
        pending(r);
        assert_eq!(a.total_bytes(), 2);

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
        assert_eq!((r.dropped, r.stale), (1, 0), "A is abandoned, B1 carries over");
        pending(r);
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
    fn duplicate_and_mismatched_chunks_drop_partial() {
        let now = Instant::now();

        let mut a = Assembler::default();
        pending(add(&mut a, key(1, 1), &build_chunk(3, 0, b"aa"), now));
        pending(add(&mut a, key(1, 1), &build_chunk(3, 1, b"bb"), now));
        let r = add(&mut a, key(1, 1), &build_chunk(3, 1, b"bb"), now);
        assert_eq!(r.dropped, 1);
        assert_eq!(rejected(r), Reject::Duplicate);
        assert!(a.is_empty());

        // Two buffered copies of a chunk can't be attributed to one emission.
        let mut a = Assembler::default();
        pending(add(&mut a, key(1, 1), &build_chunk(3, 2, b"cc"), now));
        assert_eq!(rejected(add(&mut a, key(1, 1), &build_chunk(3, 2, b"cc"), now)), Reject::Duplicate);
        assert!(a.is_empty());

        let mut a = Assembler::default();
        pending(add(&mut a, key(1, 1), &build_chunk(3, 0, b"aa"), now));
        assert_eq!(rejected(add(&mut a, key(1, 1), &build_chunk(4, 1, b"bb"), now)), Reject::HeaderMismatch);
        assert!(a.is_empty());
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