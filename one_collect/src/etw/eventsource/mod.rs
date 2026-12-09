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
//! process's events.  Its first manifest applies to all of its events until
//! a different layout is observed (PID reuse or a replacement EventSource).
//! The newest observed emission determines the active layout. A validated
//! older conflict is not installed, but establishes a lower timestamp bound
//! for using the active layout; earlier records fall back to TDH.
//! Manifests are interned by content, so identical manifests
//! (the common case) share one [`ManifestId`] and one set of cached schemas.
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
    /// Earliest retained emission of the active layout after any known conflict.
    bound_at: i64,
    /// Latest observed emission of the active layout, including re-sends.
    latest_emission: i64,
    /// Whether a different valid layout has been observed. Events before
    /// `bound_at` then cannot safely use this layout; without a conflict,
    /// a process's first manifest applies to all of its events.
    pid_reused: bool,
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
    /// and neither do events predating its boundary after a different valid
    /// layout has been observed (PID reuse or a replacement EventSource).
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
        if binding.pid_reused && timestamp < binding.bound_at {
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
        let mut hasher = XxHash64::with_seed(0);
        hasher.write(&bytes);
        let hash = hasher.finish();
        self.install_hashed(provider, pid, bytes, hash, emitted_at);
    }

    /// Interns `bytes` (by hash, confirmed by byte equality) and binds the
    /// emitting process to it.  Split from [`Self::install`] so tests can
    /// force hash collisions.
    fn install_hashed(&mut self, provider: Guid, pid: u32, bytes: Vec<u8>, hash: u64, emitted_at: i64) {
        let late = self.by_process.get(&(provider, pid)).is_some_and(|binding| {
            emitted_at < binding.latest_emission
                && self.manifests.get(&binding.manifest).is_some_and(|m| *m.bytes != *bytes)
        });
        if late {
            if self.parse_manifest(provider, pid, &bytes).is_none() {
                return;
            }
            if let Some(binding) = self.by_process.get_mut(&(provider, pid)) {
                binding.pid_reused = true;
                if emitted_at >= binding.bound_at {
                    // The conflict lies between active-layout emissions.
                    // Only the latest one is known to follow the conflict.
                    binding.bound_at = binding.latest_emission;
                }
            }
            self.stats.stale_manifests += 1;
            debug!(pid, "late EventSource manifest emission dropped");
            return;
        }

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
            // A re-send of the bound manifest.
            Some(binding) if binding.manifest == id => {
                binding.last_used = tick;
                binding.latest_emission = binding.latest_emission.max(emitted_at);
                return;
            }
            // A different manifest emitted later: the PID was reused.
            Some(binding) => {
                let old = binding.manifest;
                *binding = Binding {
                    manifest: id,
                    last_used: tick,
                    bound_at: emitted_at,
                    latest_emission: emitted_at,
                    pid_reused: true,
                };
                Some(old)
            }
            None => {
                self.by_process.insert(key, Binding {
                    manifest: id,
                    last_used: tick,
                    bound_at: emitted_at,
                    latest_emission: emitted_at,
                    pid_reused: false,
                });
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

        // The PID is reused by a process with a different build.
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
        let resolve_at = |store: &mut InbandManifestStore, at: i64| store.resolve(TEST_PROVIDER, 1, 1, 0, at);

        // The older layout completes after the newer one. Its validated
        // emission proves earlier events must not use the newer layout.
        emit(&mut store, &variant_manifest("new"), 20);
        emit(&mut store, &variant_manifest("old"), 10);
        assert_eq!(resolve_at(&mut store, 5), None);
        assert_eq!(resolve_at(&mut store, 15), None);
        let new = resolve_at(&mut store, 20).unwrap();
        assert_eq!(field_name(&store, new), "new");
        assert_eq!(store.stats().stale_manifests, 1);
        assert_eq!(store.stats().manifests_interned, 1, "the late manifest isn't retained");

        // Re-sends must not erase the conflict boundary.
        emit(&mut store, &variant_manifest("new"), 5);
        emit(&mut store, &variant_manifest("new"), 30);
        assert_eq!(resolve_at(&mut store, 5), None);
        assert_eq!(resolve_at(&mut store, 20), Some(new));
        assert_eq!(store.stats().stale_manifests, 1);
    }

    #[test]
    fn invalid_late_manifests_do_not_restrict_eligibility() {
        let mut store = InbandManifestStore::default();
        store.install(TEST_PROVIDER, 1, variant_manifest("new").into_bytes(), 20);
        let id = store.resolve(TEST_PROVIDER, 1, 1, 0, 5).unwrap();
        for xml in [
            "<events><provider".to_string(),
            variant_manifest("wrong_provider").replace("369e340b", "469e340b"),
        ] {
            store.install(TEST_PROVIDER, 1, xml.into_bytes(), 10);
            assert_eq!(store.resolve(TEST_PROVIDER, 1, 1, 0, 5), Some(id));
        }
        assert_eq!(store.stats().xml_errors, 2);
        assert_eq!(store.stats().stale_manifests, 0);
    }

    #[test]
    fn latest_resend_prevents_late_conflict_from_replacing_active_layout() {
        let mut store = InbandManifestStore::default();
        store.install(TEST_PROVIDER, 1, variant_manifest("active").into_bytes(), 10);
        let active = store.resolve(TEST_PROVIDER, 1, 1, 0, 5).unwrap();
        store.install(TEST_PROVIDER, 1, variant_manifest("active").into_bytes(), 30);
        store.install(TEST_PROVIDER, 1, variant_manifest("active").into_bytes(), 5);
        store.install(TEST_PROVIDER, 1, variant_manifest("intervening").into_bytes(), 20);

        assert_eq!(store.resolve(TEST_PROVIDER, 1, 1, 0, 15), None);
        assert_eq!(store.resolve(TEST_PROVIDER, 1, 1, 0, 25), None);
        assert_eq!(store.resolve(TEST_PROVIDER, 1, 1, 0, 30), Some(active));
        assert_eq!(store.resolve(TEST_PROVIDER, 1, 1, 0, 35), Some(active));
        assert_eq!(store.stats().stale_manifests, 1);
        assert_eq!(store.manifest_count(), 1);

        store.install(TEST_PROVIDER, 1, variant_manifest("next").into_bytes(), 40);
        let next = store.resolve(TEST_PROVIDER, 1, 1, 0, 40).unwrap();
        assert_eq!(field_name(&store, next), "next");
        assert_eq!(store.resolve(TEST_PROVIDER, 1, 1, 0, 35), None);
    }

    #[test]
    fn a_later_different_manifest_means_pid_reuse() {
        let mut store = InbandManifestStore::default();
        let emit = |store: &mut InbandManifestStore, xml: &str, at: i64| {
            store.ingest_chunk(TEST_PROVIDER, 1, 1, &build_chunk(1, 0, xml.as_bytes()), at, Instant::now());
        };
        let resolve_at = |store: &mut InbandManifestStore, at: i64| store.resolve(TEST_PROVIDER, 1, 1, 0, at);

        // The process's first manifest applies to all of its events.
        emit(&mut store, &variant_manifest("old"), 10);
        let old = resolve_at(&mut store, 5).expect("first manifest applies to earlier events");

        // A different manifest written later: the PID was reused, and the
        // previous process wrote the events before it.
        emit(&mut store, &variant_manifest("new"), 20);
        assert_eq!(resolve_at(&mut store, 15), None);
        let new = resolve_at(&mut store, 25).unwrap();
        assert_ne!(old, new);

        // Neither a re-send nor a late, different manifest written before the
        // new one moves the boundary.
        emit(&mut store, &variant_manifest("new"), 30);
        emit(&mut store, &variant_manifest("older"), 15);
        assert_eq!(resolve_at(&mut store, 15), None);
        assert_eq!(resolve_at(&mut store, 25), Some(new));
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
