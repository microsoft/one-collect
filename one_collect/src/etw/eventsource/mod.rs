// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! .NET `EventSource` in-band manifest support for [`TdhDecoder`].
//!
//! Default-mode (manifest) EventSource providers do not register their
//! manifest with the OS; instead they emit it in-band as chunked events
//! (`Id 0xFFFE`, `Opcode 0xFE`, `Task 0xFFFE`) whenever an ETW session enables
//! them, on capture-state requests, and on dispose.  This module:
//!
//! 1. reassembles those chunks per emitting `(provider, pid, tid)` stream
//!    ([`assembler`]),
//! 2. parses the completed XML ([`manifest`]), and
//! 3. stores the result so later payload events can be decoded
//!    ([`InbandManifestStore`]).
//!
//! ## Per-process binding
//!
//! Different processes can run different builds of the same EventSource
//! (same GUID, different layouts), and any process can write manifest chunks
//! under any provider GUID.  A manifest is therefore bound to the
//! `(provider GUID, process ID)` that sent it and used only for that
//! process's events.  A process's binding moves only to a manifest whose
//! chunk 0 was written later than the bound one's, so a disposed
//! EventSource's final re-send can't replace its successor's manifest even
//! if ETW delivers it last.  Events written before the bound manifest's
//! earliest known emission after the latest known emission of a different,
//! valid manifest (the one it replaced, or an older one that ETW delivered
//! late) aren't decoded with it, since another EventSource may have written
//! them; a process's first manifest applies to all of its events until such
//! a manifest is known.  A binding remembers only its manifest's most recent
//! emissions, so if the one needed has been forgotten, a later one is used,
//! leaving more of the process's events to registered TDH.  Manifests are
//! interned by content, so identical manifests (the common case) share one
//! [`ManifestId`] and one set of cached schemas.
//!
//! [`TdhDecoder`]: crate::etw::tdh::TdhDecoder

pub(crate) mod assembler;
pub(crate) mod envelope;
pub(crate) mod manifest;

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};
use std::time::Instant;

use tracing::{debug, trace, warn};
use twox_hash::XxHash64;

use crate::Guid;
use crate::etw::tdh::InbandManifestStats;
use assembler::{Assembler, ChunkOutcome, Reject, StreamKey};
use manifest::{EventDef, ProviderManifest};

pub(crate) type XxBuildHasher = BuildHasherDefault<XxHash64>;

/// `EVENT_DESCRIPTOR.Id` of an EventSource manifest chunk event.
pub(crate) const MANIFEST_EVENT_ID: u16 = 0xFFFE;
/// `EVENT_DESCRIPTOR.Opcode` of an EventSource manifest chunk event.
pub(crate) const MANIFEST_EVENT_OPCODE: u8 = 0xFE;
/// `EVENT_DESCRIPTOR.Task` of an EventSource manifest chunk event.
pub(crate) const MANIFEST_EVENT_TASK: u16 = 0xFFFE;

/// Maximum number of `(provider, pid)` bindings (LRU-evicted).
pub(crate) const MAX_PROCESS_BINDINGS: usize = 4096;
/// Maximum number of distinct manifest contents retained.
pub(crate) const MAX_DISTINCT_MANIFESTS: usize = 256;
/// Maximum total raw bytes of retained manifests.
pub(crate) const MAX_STORED_MANIFEST_BYTES: usize = 64 * 1024 * 1024;
/// Most recent emissions of its manifest that a binding remembers.
pub(crate) const MAX_EMISSION_HISTORY: usize = 8;

/// Returns `true` for the reserved descriptor of an EventSource manifest
/// chunk event.
pub(crate) fn is_manifest_descriptor(id: u16, opcode: u8, task: u16) -> bool {
    id == MANIFEST_EVENT_ID && opcode == MANIFEST_EVENT_OPCODE && task == MANIFEST_EVENT_TASK
}

/// Identifier of one distinct, interned manifest content.  Never reused.
pub(crate) type ManifestId = u32;

struct Interned {
    guid: Guid,
    hash: u64,
    manifest: ProviderManifest,
    bytes: Box<[u8]>,
    /// Number of `(provider, pid)` bindings referencing this manifest.
    refcount: u32,
}

struct Binding {
    manifest: ManifestId,
    last_used: u64,
    /// ETW timestamps of the most recent known emissions of `manifest` from
    /// this process, ascending (at most [`MAX_EMISSION_HISTORY`]).  A
    /// manifest emitted before the last of them never replaces the binding,
    /// even if it finishes assembling later.
    emissions: Vec<i64>,
    /// ETW timestamp of the latest known emission of a different, valid
    /// manifest from this process: the one `manifest` replaced, or an older
    /// one that ETW delivered late.
    conflict_at: Option<i64>,
    /// ETW timestamp from which `manifest` applies: its earliest known
    /// emission after `conflict_at`, or `i64::MIN` without a conflict.  If
    /// that emission is no longer in `emissions`, a later one is used, which
    /// only leaves more of the process's events to registered TDH.
    effective_at: i64,
}

impl Binding {
    fn new(manifest: ManifestId, last_used: u64, emitted_at: i64, conflict_at: Option<i64>) -> Self {
        Self {
            manifest,
            last_used,
            emissions: vec![emitted_at],
            conflict_at,
            effective_at: if conflict_at.is_some() { emitted_at } else { i64::MIN },
        }
    }

    /// ETW timestamp of the newest known emission of `manifest`.
    fn emitted_at(&self) -> i64 {
        *self.emissions.last().expect("a binding has an emission")
    }

    /// Records an emission of `manifest` written at `at`.
    fn record_emission(&mut self, at: i64) {
        if self.conflict_at.is_some_and(|conflict| conflict < at) && at < self.effective_at {
            self.effective_at = at;
        }

        let Err(index) = self.emissions.binary_search(&at) else {
            return;
        };
        if self.emissions.len() < MAX_EMISSION_HISTORY {
            self.emissions.insert(index, at);
        } else if index > 0 {
            self.emissions.remove(0);
            self.emissions.insert(index - 1, at);
        }
    }

    /// Records an emission of a different, valid manifest written at `at`,
    /// before the newest emission of `manifest`.
    fn record_conflict(&mut self, at: i64) {
        if self.conflict_at.is_some_and(|conflict| at <= conflict) {
            return;
        }
        self.conflict_at = Some(at);

        let next = self.emissions
            .iter()
            .copied()
            .find(|&emission| emission > at)
            .expect("the newest emission follows the conflict");
        self.effective_at = self.effective_at.max(next);
    }
}

#[derive(Default)]
pub(crate) struct InbandManifestStore {
    assembler: Assembler,
    manifests: HashMap<ManifestId, Interned, XxBuildHasher>,
    by_hash: HashMap<(Guid, u64), Vec<ManifestId>, XxBuildHasher>,
    by_process: HashMap<(Guid, u32), Binding, XxBuildHasher>,
    next_id: ManifestId,
    tick: u64,
    stored_bytes: usize,
    stats: InbandManifestStats,
    /// Manifests freed since the last [`Self::take_freed`]; the decoder must
    /// purge their cached schemas.
    freed: Vec<ManifestId>,
    /// Providers already warned about, to rate-limit `warn!` output.
    warned: std::collections::HashSet<Guid, XxBuildHasher>,
}

impl InbandManifestStore {
    #[cfg(test)]
    pub(crate) fn stats(&self) -> InbandManifestStats {
        self.stats
    }

    /// `true` while any partial manifest is being assembled.
    pub(crate) fn has_partials(&self) -> bool {
        !self.assembler.is_empty()
    }

    /// Feeds one manifest chunk event, written at ETW `timestamp`; installs
    /// the manifest when complete.
    pub(crate) fn ingest_chunk(
        &mut self,
        provider: Guid,
        pid: u32,
        tid: u32,
        user_data: &[u8],
        timestamp: i64,
        now: Instant,
    ) {
        self.stats.chunks += 1;

        let key = StreamKey { provider, pid, tid };
        let result = self.assembler.add_chunk(key, user_data, timestamp, now);
        self.stats.partials_dropped += result.dropped;
        self.stats.stale_chunks += result.stale;

        match result.outcome {
            ChunkOutcome::Pending => {
                trace!(pid, tid, "EventSource manifest chunk accepted");
            }
            ChunkOutcome::Complete { manifest, emitted_at } => {
                self.stats.manifests_completed += 1;
                debug!(pid, tid, bytes = manifest.len(), "EventSource manifest reassembled");
                self.install(provider, pid, manifest, emitted_at);
            }
            ChunkOutcome::Rejected(Reject::Stale) => {
                debug!(pid, tid, "EventSource manifest chunk from an earlier emission discarded");
            }
            ChunkOutcome::Rejected(Reject::Envelope(error)) => {
                self.stats.envelope_errors += 1;
                self.warn_once(provider, || warn!(pid, tid, ?error, "invalid EventSource manifest envelope"));
            }
            ChunkOutcome::Rejected(Reject::TooLarge) => {
                self.stats.oversized_chunks += 1;
                self.warn_once(provider, || warn!(pid, tid, "EventSource manifest exceeds the size limits"));
            }
        }
    }

    /// Drops expired partial manifests.
    pub(crate) fn sweep(&mut self, now: Instant) {
        self.stats.partials_dropped += self.assembler.sweep(now);
    }

    /// Returns the manifest the emitting process sent, if that manifest
    /// defines `(id, version)`.  Events from other processes never use it,
    /// and neither do events written at `timestamp`s before the process
    /// switched to it from a different manifest (an EventSource replaced by
    /// one with another layout): those were written with the old layout.
    pub(crate) fn resolve(
        &mut self,
        provider: Guid,
        pid: u32,
        id: u16,
        version: u8,
        timestamp: i64,
    ) -> Option<ManifestId> {
        if self.by_process.is_empty() {
            return None;
        }

        let binding = self.by_process.get_mut(&(provider, pid))?;
        if timestamp < binding.effective_at {
            return None;
        }
        self.tick += 1;
        binding.last_used = self.tick;
        let manifest = binding.manifest;

        self.manifests
            .get(&manifest)
            .filter(|m| m.manifest.events.contains_key(&(id, version)))
            .map(|_| manifest)
    }

    /// Returns the provider name and definition of `(id, version)` in
    /// `manifest`.
    pub(crate) fn event(
        &self,
        manifest: ManifestId,
        id: u16,
        version: u8,
    ) -> Option<(&str, &EventDef)> {
        let interned = self.manifests.get(&manifest)?;
        let event = interned.manifest.events.get(&(id, version))?;
        Some((interned.manifest.name.as_str(), event))
    }

    /// Takes the IDs of manifests freed since the last call.
    pub(crate) fn take_freed(&mut self) -> Vec<ManifestId> {
        std::mem::take(&mut self.freed)
    }

    fn install(&mut self, provider: Guid, pid: u32, bytes: Vec<u8>, emitted_at: i64) {
        // An emission older than the process's bound one finished late
        // (ETW delivered its chunks after the newer emission's).
        if let Some(binding) = self.by_process
            .get(&(provider, pid))
            .filter(|b| b.emitted_at() > emitted_at)
        {
            // A document that isn't a valid manifest for this provider shows
            // nothing about which layout was in use.
            let differs = self.manifests.get(&binding.manifest).is_some_and(|m| *m.bytes != *bytes);
            if differs && self.parse_manifest(provider, pid, &bytes).is_none() {
                return;
            }

            let binding = self.by_process.get_mut(&(provider, pid)).expect("binding checked above");
            if differs {
                binding.record_conflict(emitted_at);
            } else {
                binding.record_emission(emitted_at);
            }
            self.stats.stale_manifests += 1;
            debug!(pid, "older EventSource manifest emission ignored");
            return;
        }

        let mut hasher = XxHash64::with_seed(0);
        hasher.write(&bytes);
        let hash = hasher.finish();
        self.install_hashed(provider, pid, bytes, hash, emitted_at);
    }

    /// Interns `bytes` (by hash, confirmed by byte equality) and binds the
    /// emitting process to it.  Split from [`Self::install`] so tests can
    /// force hash collisions.
    fn install_hashed(&mut self, provider: Guid, pid: u32, bytes: Vec<u8>, hash: u64, emitted_at: i64) {
        let existing = self.by_hash
            .get(&(provider, hash))
            .and_then(|ids| ids.iter().copied().find(|id| {
                self.manifests.get(id).is_some_and(|m| *m.bytes == *bytes)
            }));

        let id = match existing {
            Some(id) => {
                debug!(pid, manifest = id, "identical EventSource manifest re-sent");
                id
            }
            None => {
                let Some(manifest) = self.parse_manifest(provider, pid, &bytes) else {
                    return;
                };

                let id = self.next_id;
                self.next_id = self.next_id.wrapping_add(1);
                self.stats.manifests_interned += 1;
                self.stored_bytes += bytes.len();
                debug!(
                    pid,
                    manifest = id,
                    provider_name = %manifest.name,
                    events = manifest.events.len(),
                    "EventSource manifest interned"
                );

                self.by_hash.entry((provider, hash)).or_default().push(id);
                self.manifests.insert(id, Interned {
                    guid: provider,
                    hash,
                    manifest,
                    bytes: bytes.into_boxed_slice(),
                    refcount: 0,
                });
                id
            }
        };

        self.bind((provider, pid), id, emitted_at);
        self.enforce_caps((provider, pid));
    }

    /// Parses `bytes` as `provider`'s manifest, counting and warning about a
    /// rejection.
    fn parse_manifest(&mut self, provider: Guid, pid: u32, bytes: &[u8]) -> Option<ProviderManifest> {
        match manifest::parse(bytes, &provider) {
            Ok(manifest) => Some(manifest),
            Err(error) => {
                self.stats.xml_errors += 1;
                self.warn_once(provider, || warn!(pid, %error, "EventSource manifest rejected"));
                None
            }
        }
    }

    fn bind(&mut self, key: (Guid, u32), id: ManifestId, emitted_at: i64) {
        self.tick += 1;
        let tick = self.tick;

        let previous = match self.by_process.get_mut(&key) {
            Some(binding) if binding.manifest == id => {
                binding.last_used = tick;
                binding.record_emission(emitted_at);
                return;
            }
            Some(binding) => {
                let old = binding.manifest;
                *binding = Binding::new(id, tick, emitted_at, Some(binding.emitted_at()));
                Some(old)
            }
            None => {
                self.by_process.insert(key, Binding::new(id, tick, emitted_at, None));
                None
            }
        };

        if let Some(m) = self.manifests.get_mut(&id) {
            m.refcount += 1;
        }
        if let Some(old) = previous {
            debug!(pid = key.1, old, new = id, "EventSource process rebound to new manifest");
            self.release(old, false);
        }
    }

    /// Drops one binding's reference to `id`, freeing the manifest when no
    /// binding references it.
    fn release(&mut self, id: ManifestId, evicting: bool) {
        let Some(m) = self.manifests.get_mut(&id) else { return };
        m.refcount = m.refcount.saturating_sub(1);
        if m.refcount == 0 {
            self.free(id, evicting);
        }
    }

    fn free(&mut self, id: ManifestId, evicting: bool) {
        let Some(m) = self.manifests.remove(&id) else { return };
        self.stored_bytes -= m.bytes.len();

        if let Some(ids) = self.by_hash.get_mut(&(m.guid, m.hash)) {
            ids.retain(|x| *x != id);
            if ids.is_empty() {
                self.by_hash.remove(&(m.guid, m.hash));
            }
        }

        if evicting {
            self.stats.manifests_evicted += 1;
        }
        self.freed.push(id);
    }

    /// Restores the store limits after `keep` was bound.  The binding cap
    /// evicts least-recently-used bindings.  The distinct-manifest and byte
    /// caps evict the least-recently-used manifest other than `keep`'s,
    /// together with all of its bindings, so each eviction frees a manifest.
    fn enforce_caps(&mut self, keep: (Guid, u32)) {
        while self.by_process.len() > MAX_PROCESS_BINDINGS {
            let victim = self.by_process
                .iter()
                .filter(|(k, _)| **k != keep)
                .min_by_key(|(_, b)| b.last_used)
                .map(|(k, b)| (*k, b.manifest));

            let Some((key, manifest)) = victim else { break };
            self.by_process.remove(&key);
            self.stats.bindings_evicted += 1;
            self.warn_capacity(key);
            self.release(manifest, true);
        }

        let kept = self.by_process.get(&keep).map(|b| b.manifest);
        while self.manifests.len() > MAX_DISTINCT_MANIFESTS
            || self.stored_bytes > MAX_STORED_MANIFEST_BYTES {
            // A manifest is as recent as its most recently used binding.
            let mut recency: HashMap<ManifestId, u64, XxBuildHasher> = HashMap::default();
            for binding in self.by_process.values() {
                if Some(binding.manifest) != kept {
                    let used = recency.entry(binding.manifest).or_default();
                    *used = (*used).max(binding.last_used);
                }
            }

            let Some(victim) = recency.into_iter().min_by_key(|&(_, used)| used).map(|(id, _)| id)
            else { break };

            let mut evicted = None;
            self.by_process.retain(|key, binding| {
                let keep_binding = binding.manifest != victim;
                if !keep_binding {
                    evicted = Some(*key);
                    self.stats.bindings_evicted += 1;
                }
                keep_binding
            });
            if let Some(key) = evicted {
                self.warn_capacity(key);
            }
            self.free(victim, true);
        }
    }

    fn warn_capacity(&mut self, evicted: (Guid, u32)) {
        self.warn_once(evicted.0, || warn!(
            pid = evicted.1,
            "EventSource manifest store at capacity; evicting least-recently-used manifests"
        ));
    }

    fn warn_once(&mut self, provider: Guid, log: impl FnOnce()) {
        const MAX_WARNED: usize = 1024;
        if self.warned.len() < MAX_WARNED && self.warned.insert(provider) {
            log();
        }
    }

    #[cfg(test)]
    fn binding_count(&self) -> usize {
        self.by_process.len()
    }

    #[cfg(test)]
    fn manifest_count(&self) -> usize {
        self.manifests.len()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use envelope::build_chunk;
    use manifest::{TEST_MANIFEST, TEST_PROVIDER};

    fn install_single_chunk(store: &mut InbandManifestStore, provider: Guid, pid: u32, xml: &str) {
        store.ingest_chunk(provider, pid, 1, &build_chunk(1, 0, xml.as_bytes()), 0, Instant::now());
    }

    fn resolve_id(store: &mut InbandManifestStore, provider: Guid, pid: u32, id: u16, version: u8) -> Option<ManifestId> {
        store.resolve(provider, pid, id, version, i64::MAX)
    }

    /// A minimal manifest for `TEST_PROVIDER` where event 1 has `field` only.
    fn variant_manifest(field: &str) -> String {
        format!(r#"<events><provider name="OneCollect-Test-InbandManifest" guid="{{369e340b-d54c-5d95-1211-b7a318f16882}}">
<events><event value="1" symbol="AllScalars" template="T"/></events>
<templates><template tid="T"><data name="{field}" inType="win:Int64"/></template></templates>
</provider></events>"#)
    }

    fn field_name(store: &InbandManifestStore, id: ManifestId) -> String {
        store.event(id, 1, 0).unwrap().1.fields[0].name.clone()
    }

    #[test]
    fn descriptor_detection() {
        assert!(is_manifest_descriptor(0xFFFE, 0xFE, 0xFFFE));
        assert!(!is_manifest_descriptor(0xFFFE, 0xFE, 0));
        assert!(!is_manifest_descriptor(0xFFFE, 0, 0xFFFE));
        assert!(!is_manifest_descriptor(1, 0xFE, 0xFFFE));
    }

    #[test]
    fn multi_chunk_install_and_resolve() {
        let mut store = InbandManifestStore::default();
        let bytes = TEST_MANIFEST.as_bytes();
        let (a, b) = bytes.split_at(bytes.len() / 3);
        let (b, c) = b.split_at(b.len() / 2);
        let now = Instant::now();

        store.ingest_chunk(TEST_PROVIDER, 10, 1, &build_chunk(3, 0, a), 0, now);
        store.ingest_chunk(TEST_PROVIDER, 10, 1, &build_chunk(3, 2, c), 0, now);
        assert!(resolve_id(&mut store, TEST_PROVIDER, 10, 1, 0).is_none(), "not complete yet");
        store.ingest_chunk(TEST_PROVIDER, 10, 1, &build_chunk(3, 1, b), 0, now);

        let id = resolve_id(&mut store, TEST_PROVIDER, 10, 1, 0).expect("resolved");
        let (provider_name, def) = store.event(id, 1, 0).unwrap();
        assert_eq!(provider_name, "OneCollect-Test-InbandManifest");
        assert_eq!(def.name, "AllScalars");

        // Undefined (id, version) does not resolve.
        assert!(resolve_id(&mut store, TEST_PROVIDER, 10, 8, 0).is_none());
        assert!(resolve_id(&mut store, TEST_PROVIDER, 10, 8, 2).is_some());

        let stats = store.stats();
        assert_eq!(stats.chunks, 3);
        assert_eq!(stats.manifests_completed, 1);
        assert_eq!(stats.manifests_interned, 1);
        assert!(!store.has_partials());
    }

    #[test]
    fn identical_manifests_share_id_and_resend_is_stable() {
        let mut store = InbandManifestStore::default();
        install_single_chunk(&mut store, TEST_PROVIDER, 1, TEST_MANIFEST);
        install_single_chunk(&mut store, TEST_PROVIDER, 2, TEST_MANIFEST);
        install_single_chunk(&mut store, TEST_PROVIDER, 1, TEST_MANIFEST);

        let a = resolve_id(&mut store, TEST_PROVIDER, 1, 1, 0).unwrap();
        let b = resolve_id(&mut store, TEST_PROVIDER, 2, 1, 0).unwrap();
        assert_eq!(a, b);
        assert_eq!(store.stats().manifests_interned, 1);
        assert_eq!(store.manifest_count(), 1);
        assert!(store.take_freed().is_empty());
    }

    #[test]
    fn processes_with_different_manifests_use_their_own() {
        let mut store = InbandManifestStore::default();
        install_single_chunk(&mut store, TEST_PROVIDER, 1, &variant_manifest("old"));
        install_single_chunk(&mut store, TEST_PROVIDER, 2, &variant_manifest("new"));

        let a = resolve_id(&mut store, TEST_PROVIDER, 1, 1, 0).unwrap();
        let b = resolve_id(&mut store, TEST_PROVIDER, 2, 1, 0).unwrap();
        assert_ne!(a, b);
        assert_eq!(field_name(&store, a), "old");
        assert_eq!(field_name(&store, b), "new");

        // An unbound process must not guess between conflicting manifests.
        assert!(resolve_id(&mut store, TEST_PROVIDER, 3, 1, 0).is_none());
    }

    #[test]
    fn unbound_process_never_uses_another_processes_manifest() {
        let mut store = InbandManifestStore::default();
        install_single_chunk(&mut store, TEST_PROVIDER, 1, &variant_manifest("same"));
        install_single_chunk(&mut store, TEST_PROVIDER, 2, &variant_manifest("same"));

        assert!(resolve_id(&mut store, TEST_PROVIDER, 1, 1, 0).is_some());
        // Even when every process that sent a manifest agrees on it.
        assert!(resolve_id(&mut store, TEST_PROVIDER, 99, 1, 0).is_none());
        assert!(resolve_id(&mut store, Guid::from_u128(7), 1, 1, 0).is_none());
    }

    #[test]
    fn rebinding_frees_unreferenced_manifest() {
        let mut store = InbandManifestStore::default();
        install_single_chunk(&mut store, TEST_PROVIDER, 1, &variant_manifest("v1"));
        let v1 = resolve_id(&mut store, TEST_PROVIDER, 1, 1, 0).unwrap();

        // Same PID (e.g. PID reuse / new build) sends a different manifest.
        install_single_chunk(&mut store, TEST_PROVIDER, 1, &variant_manifest("v2"));
        let v2 = resolve_id(&mut store, TEST_PROVIDER, 1, 1, 0).unwrap();

        assert_ne!(v1, v2);
        assert_eq!(field_name(&store, v2), "v2");
        assert_eq!(store.take_freed(), vec![v1]);
        assert!(store.event(v1, 1, 0).is_none());
        assert_eq!(store.manifest_count(), 1);
        assert_eq!(store.stats().manifests_evicted, 0, "rebinding is not an eviction");
    }

    #[test]
    fn hash_collision_is_resolved_by_byte_comparison() {
        let mut store = InbandManifestStore::default();
        store.install_hashed(TEST_PROVIDER, 1, variant_manifest("a").into_bytes(), 42, 0);
        store.install_hashed(TEST_PROVIDER, 2, variant_manifest("b").into_bytes(), 42, 0);

        let a = resolve_id(&mut store, TEST_PROVIDER, 1, 1, 0).unwrap();
        let b = resolve_id(&mut store, TEST_PROVIDER, 2, 1, 0).unwrap();
        assert_ne!(a, b, "same hash but different bytes must not be merged");
        assert_eq!(field_name(&store, b), "b");
        assert_eq!(store.stats().manifests_interned, 2);
    }

    #[test]
    fn rejected_manifests_keep_existing_binding() {
        let mut store = InbandManifestStore::default();
        install_single_chunk(&mut store, TEST_PROVIDER, 1, &variant_manifest("good"));
        install_single_chunk(&mut store, TEST_PROVIDER, 1, "<events><provider");
        install_single_chunk(&mut store, TEST_PROVIDER, 1, &variant_manifest("x").replace("369e340b", "469e340b"));
        // Its only event references a missing template.
        install_single_chunk(&mut store, TEST_PROVIDER, 1, &variant_manifest("x").replace(r#"template="T""#, r#"template="Missing""#));

        let id = resolve_id(&mut store, TEST_PROVIDER, 1, 1, 0).unwrap();
        assert_eq!(field_name(&store, id), "good");
        assert_eq!(store.stats().xml_errors, 3);
    }

    #[test]
    fn envelope_errors_and_stale_chunks_are_counted() {
        let mut store = InbandManifestStore::default();
        let now = Instant::now();
        store.ingest_chunk(TEST_PROVIDER, 1, 1, &[0u8; 4], 0, now);
        // Chunk 1 of an earlier emission, then the next emission's chunk 0.
        store.ingest_chunk(TEST_PROVIDER, 1, 1, &build_chunk(2, 1, b"x"), 5, now);
        store.ingest_chunk(TEST_PROVIDER, 1, 1, &build_chunk(2, 0, b"y"), 10, now);

        let stats = store.stats();
        assert_eq!(stats.chunks, 3);
        assert_eq!(stats.envelope_errors, 1);
        assert_eq!(stats.stale_chunks, 1);
        assert!(store.has_partials());
        assert!(resolve_id(&mut store, TEST_PROVIDER, 1, 1, 0).is_none());
    }

    #[test]
    fn oversized_first_chunk_is_counted() {
        let mut store = InbandManifestStore::default();
        let chunk = build_chunk(assembler::MAX_TOTAL_CHUNKS + 1, 0, b"x");
        store.ingest_chunk(TEST_PROVIDER, 1, 1, &chunk, 0, Instant::now());

        let stats = store.stats();
        assert_eq!((stats.chunks, stats.oversized_chunks, stats.partials_dropped), (1, 1, 0));
        assert!(!store.has_partials());
    }

    #[test]
    fn older_manifest_completing_late_does_not_replace_a_newer_binding() {
        let mut store = InbandManifestStore::default();
        let emit = |store: &mut InbandManifestStore, xml: &str, at: i64| {
            store.ingest_chunk(TEST_PROVIDER, 1, 1, &build_chunk(1, 0, xml.as_bytes()), at, Instant::now());
        };

        // The replacement EventSource's manifest (written at 20) completes
        // before the disposed one's final re-send (written at 10).
        emit(&mut store, &variant_manifest("new"), 20);
        emit(&mut store, &variant_manifest("old"), 10);
        let id = resolve_id(&mut store, TEST_PROVIDER, 1, 1, 0).unwrap();
        assert_eq!(field_name(&store, id), "new");
        assert_eq!(store.stats().stale_manifests, 1);
        assert_eq!(store.stats().manifests_interned, 1, "the older manifest isn't stored");

        // An identical re-send advances the binding's emission time, so an
        // emission between the two still can't replace it.
        emit(&mut store, &variant_manifest("new"), 30);
        emit(&mut store, &variant_manifest("old"), 25);
        let id = resolve_id(&mut store, TEST_PROVIDER, 1, 1, 0).unwrap();
        assert_eq!(field_name(&store, id), "new");
        assert_eq!(store.stats().stale_manifests, 2);

        // A newer emission does replace it.
        emit(&mut store, &variant_manifest("newer"), 40);
        let id = resolve_id(&mut store, TEST_PROVIDER, 1, 1, 0).unwrap();
        assert_eq!(field_name(&store, id), "newer");
    }

    #[test]
    fn events_written_before_a_replacement_manifest_do_not_use_it() {
        let mut store = InbandManifestStore::default();
        let emit = |store: &mut InbandManifestStore, xml: &str, at: i64| {
            store.ingest_chunk(TEST_PROVIDER, 1, 1, &build_chunk(1, 0, xml.as_bytes()), at, Instant::now());
        };
        let resolve_at = |store: &mut InbandManifestStore, at: i64| store.resolve(TEST_PROVIDER, 1, 1, 0, at);

        // The process's first manifest applies to all of its events.
        emit(&mut store, &variant_manifest("old"), 10);
        let old = resolve_at(&mut store, 5).expect("first manifest applies to earlier events");

        // A replacement EventSource with another layout: events written
        // before its manifest belong to the old instance.
        emit(&mut store, &variant_manifest("new"), 20);
        assert_eq!(resolve_at(&mut store, 15), None);
        let new = resolve_at(&mut store, 25).unwrap();
        assert_ne!(old, new);

        // An identical re-send doesn't move the boundary.
        emit(&mut store, &variant_manifest("new"), 30);
        assert_eq!(resolve_at(&mut store, 25), Some(new));
        assert_eq!(resolve_at(&mut store, 15), None);

        // Neither does a late, different manifest written before the
        // replacement.
        emit(&mut store, &variant_manifest("older"), 15);
        assert_eq!(resolve_at(&mut store, 25), Some(new));
    }

    #[test]
    fn late_older_manifest_limits_the_first_binding_to_later_events() {
        let mut store = InbandManifestStore::default();
        let emit = |store: &mut InbandManifestStore, xml: &str, at: i64| {
            store.ingest_chunk(TEST_PROVIDER, 1, 1, &build_chunk(1, 0, xml.as_bytes()), at, Instant::now());
        };
        let resolve_at = |store: &mut InbandManifestStore, at: i64| store.resolve(TEST_PROVIDER, 1, 1, 0, at);

        // B (written at 20) completes first and is re-sent at 30.  As the
        // process's first manifest, it applies to earlier events.
        emit(&mut store, &variant_manifest("new"), 20);
        emit(&mut store, &variant_manifest("new"), 30);
        let new = resolve_at(&mut store, 15).expect("first manifest applies to earlier events");

        // A late, older emission of the same manifest changes nothing.
        emit(&mut store, &variant_manifest("new"), 5);
        assert_eq!(resolve_at(&mut store, 15), Some(new));

        // A different manifest written at 10: events written before B's
        // emission at 20 may have used its layout.
        emit(&mut store, &variant_manifest("old"), 10);
        assert_eq!(resolve_at(&mut store, 15), None);
        assert_eq!(resolve_at(&mut store, 20), Some(new));

        // One written at 25, between B's emissions: B applies from 30.
        emit(&mut store, &variant_manifest("other"), 25);
        assert_eq!(resolve_at(&mut store, 27), None);
        assert_eq!(resolve_at(&mut store, 30), Some(new));

        assert_eq!(store.stats().stale_manifests, 3);
        assert_eq!(store.stats().manifests_interned, 1, "older manifests aren't stored");
    }

    #[test]
    fn late_older_manifest_must_be_valid_to_move_the_cutoff() {
        let mut store = InbandManifestStore::default();
        let emit = |store: &mut InbandManifestStore, xml: &str, at: i64| {
            store.ingest_chunk(TEST_PROVIDER, 1, 1, &build_chunk(1, 0, xml.as_bytes()), at, Instant::now());
        };
        let resolve_at = |store: &mut InbandManifestStore, at: i64| store.resolve(TEST_PROVIDER, 1, 1, 0, at);

        emit(&mut store, &variant_manifest("new"), 20);
        let new = resolve_at(&mut store, 15).expect("first manifest applies to earlier events");

        // Older documents that aren't valid manifests for this provider:
        // malformed, another provider's, and one with no resolvable events.
        emit(&mut store, "<events><provider", 10);
        emit(&mut store, &variant_manifest("x").replace("369e340b", "469e340b"), 10);
        emit(&mut store, &variant_manifest("x").replace(r#"template="T""#, r#"template="Missing""#), 10);
        assert_eq!(resolve_at(&mut store, 15), Some(new));
        assert_eq!(store.stats().xml_errors, 3);
        assert_eq!(store.stats().stale_manifests, 0);

        // A valid one moves it.
        emit(&mut store, &variant_manifest("old"), 10);
        assert_eq!(resolve_at(&mut store, 15), None);
        assert_eq!(resolve_at(&mut store, 20), Some(new));
        assert_eq!(store.stats().stale_manifests, 1);
    }

    #[test]
    fn late_conflict_uses_the_earliest_resend_after_it() {
        let mut store = InbandManifestStore::default();
        let emit = |store: &mut InbandManifestStore, xml: &str, at: i64| {
            store.ingest_chunk(TEST_PROVIDER, 1, 1, &build_chunk(1, 0, xml.as_bytes()), at, Instant::now());
        };
        let resolve_at = |store: &mut InbandManifestStore, at: i64| store.resolve(TEST_PROVIDER, 1, 1, 0, at);

        // Bound at 20 and re-sent at 30 and 40, then a different manifest
        // written at 25 arrives late.  The re-send at 30 shows the bound
        // layout was in use again from then on.
        emit(&mut store, &variant_manifest("new"), 20);
        emit(&mut store, &variant_manifest("new"), 30);
        emit(&mut store, &variant_manifest("new"), 40);
        emit(&mut store, &variant_manifest("old"), 25);
        let new = resolve_at(&mut store, 30).expect("applies from the re-send at 30");
        assert_eq!(resolve_at(&mut store, 29), None);

        // A re-send written at 27 that arrives even later moves it earlier.
        emit(&mut store, &variant_manifest("new"), 27);
        assert_eq!(resolve_at(&mut store, 27), Some(new));
        assert_eq!(resolve_at(&mut store, 26), None);
    }

    #[test]
    fn forgotten_resends_leave_a_later_cutoff() {
        let mut store = InbandManifestStore::default();
        let emit = |store: &mut InbandManifestStore, xml: &str, at: i64| {
            store.ingest_chunk(TEST_PROVIDER, 1, 1, &build_chunk(1, 0, xml.as_bytes()), at, Instant::now());
        };
        let resolve_at = |store: &mut InbandManifestStore, at: i64| store.resolve(TEST_PROVIDER, 1, 1, 0, at);

        // Emitted at 10, 20, 30, ...: the binding forgets the first two.
        let count = MAX_EMISSION_HISTORY as i64 + 2;
        for at in (1..=count).map(|i| i * 10) {
            emit(&mut store, &variant_manifest("new"), at);
        }

        // The re-send at 20 followed a conflict at 15, but it's forgotten, so
        // the manifest applies from the one at 30.
        emit(&mut store, &variant_manifest("old"), 15);
        assert_eq!(resolve_at(&mut store, 25), None);
        assert!(resolve_at(&mut store, 30).is_some());
    }

    #[test]
    fn binding_cap_evicts_least_recently_used() {
        let mut store = InbandManifestStore::default();
        let xml = variant_manifest("shared");
        for pid in 0..MAX_PROCESS_BINDINGS as u32 {
            install_single_chunk(&mut store, TEST_PROVIDER, pid, &xml);
        }
        // Touch pid 0 so pid 1 becomes the LRU binding.
        assert!(resolve_id(&mut store, TEST_PROVIDER, 0, 1, 0).is_some());

        install_single_chunk(&mut store, TEST_PROVIDER, 100_000, &xml);
        assert_eq!(store.binding_count(), MAX_PROCESS_BINDINGS);
        assert_eq!(store.stats().bindings_evicted, 1);
        assert!(store.by_process.contains_key(&(TEST_PROVIDER, 0)));
        assert!(!store.by_process.contains_key(&(TEST_PROVIDER, 1)));
        // The shared manifest is still referenced, so nothing was freed.
        assert!(store.take_freed().is_empty());
    }

    #[test]
    fn distinct_manifest_cap_evicts_and_frees() {
        let mut store = InbandManifestStore::default();
        for pid in 0..=MAX_DISTINCT_MANIFESTS as u32 {
            install_single_chunk(&mut store, TEST_PROVIDER, pid, &variant_manifest(&format!("f{pid}")));
        }

        assert_eq!(store.manifest_count(), MAX_DISTINCT_MANIFESTS);
        assert_eq!(store.stats().manifests_evicted, 1);
        assert_eq!(store.take_freed().len(), 1);
        // The oldest process (pid 0) lost its binding.
        assert!(!store.by_process.contains_key(&(TEST_PROVIDER, 0)));
    }

    #[test]
    fn distinct_manifest_cap_evicts_a_whole_manifest() {
        let mut store = InbandManifestStore::default();
        // The least recently used manifest is shared by ten processes.
        for pid in 0..10 {
            install_single_chunk(&mut store, TEST_PROVIDER, pid, &variant_manifest("shared"));
        }
        for i in 1..MAX_DISTINCT_MANIFESTS as u32 {
            install_single_chunk(&mut store, TEST_PROVIDER, 100 + i, &variant_manifest(&format!("f{i}")));
        }
        assert_eq!(store.manifest_count(), MAX_DISTINCT_MANIFESTS);
        assert!(store.take_freed().is_empty());

        install_single_chunk(&mut store, TEST_PROVIDER, 100_000, &variant_manifest("newest"));

        // One admission frees the shared manifest with all ten bindings and
        // leaves every other binding in place.
        assert_eq!(store.manifest_count(), MAX_DISTINCT_MANIFESTS);
        assert_eq!(store.take_freed().len(), 1);
        let stats = store.stats();
        assert_eq!((stats.manifests_evicted, stats.bindings_evicted), (1, 10));
        assert_eq!(store.binding_count(), MAX_DISTINCT_MANIFESTS);
        assert!((0..10).all(|pid| resolve_id(&mut store, TEST_PROVIDER, pid, 1, 0).is_none()));
        assert!(resolve_id(&mut store, TEST_PROVIDER, 101, 1, 0).is_some());
    }
}
