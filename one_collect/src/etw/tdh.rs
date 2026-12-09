// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! # TDH-Based Dynamic Event Decoder
//!
//! This module provides [`TdhDecoder`], a runtime schema decoder for
//! TraceLogging, TraceLoggingDynamic, and manifest-based ETW events.  It
//! uses the Windows Trace Data Helper (TDH) APIs to discover event schemas
//! on the fly and converts them into the standard [`EventFormat`] /
//! [`EventData`] representation used throughout one_collect.
//!
//! ## Design
//!
//! The decoder caches the [`EventFormat`] directly.  TraceLogging schemas
//! are keyed by their raw inline schema bytes; OS-registered manifest schemas
//! by their `(Provider GUID, Id, Version)` identity; in-band EventSource
//! schemas by `(ManifestId, Id, Version)`, where `ManifestId` identifies one
//! distinct manifest content.  All keyspaces are split by pointer width and
//! index into one shared arena of decoded schemas (append-only, except that
//! slots of freed in-band manifests are recycled).  Because the format uses
//! the framework's standard `LocationType`
//! conventions (`StaticString`, `StaticUTF16String`, etc. with `size = 0`
//! for variable-length fields), the cached `EventFormat` is schema-stable:
//! it doesn't depend on any particular event's payload bytes.  A cache hit
//! collapses to a hashmap probe + `EventData::new`, effectively zero
//! per-event overhead.
//!
//! Source selection is transparent and happens per event in
//! [`TdhDecoder::decode`]:
//!
//! 1. An event carrying an inline SCHEMA_TL item takes the TraceLogging
//!    path, even when its provider also emitted an in-band manifest (an
//!    `EventSource` may write some events via TraceLogging).
//! 2. Classic (MOF/WBEM) events are rejected as `Unsupported`.
//! 3. An EventSource in-band manifest chunk (`Id 0xFFFE`, `Opcode 0xFE`,
//!    `Task 0xFFFE`) is consumed as schema metadata and reported as
//!    [`TdhDecodeError::InbandManifest`]; it never reaches TDH. CLR provider
//!    chunks are ignored so CLR events use the OS-registered manifest.
//! 4. An event defined by the in-band manifest its own process sent is
//!    decoded from that manifest.
//! 5. Anything else takes the OS-registered manifest path.
//!
//! TraceLogging and OS-registered manifests share `TdhGetEventInformation`
//! as their schema source, so their byte-level decoding is source-agnostic.
//! On a schema miss, TDH writes into the decoder's retained buffer if it
//! fits; only an empty or undersized buffer needs a second TDH call.
//!
//! Variable-length field resolution (scanning for null terminators, reading
//! length prefixes) is handled lazily by the framework's existing
//! `try_get_field_data_closure` skip-chain machinery in `event/mod.rs`.
//! Only fields the consumer actually reads incur scanning cost.
//!
//! ## Scope
//!
//! - **Supported**: TraceLogging, TraceLoggingDynamic, OS-registered
//!   manifest, and .NET `EventSource` in-band manifest events; basic scalar
//!   and string property types, EventSource `byte[]` (u32-length-prefixed
//!   blobs), 32-bit and 64-bit event payloads.  Nested struct fields are
//!   flattened with dot-notation names for TraceLogging and OS-registered
//!   manifests, but not for in-band manifests (see below).
//!
//! - **Not supported**: classic (MOF/WBEM) and WPP events (fast-rejected /
//!   returned as `Unsupported`).
//!
//! - **Not yet supported** (future work): map / enum value resolution,
//!   array-typed properties, and properties whose length or count is given
//!   by another property (except the EventSource `byte[]` length in in-band
//!   manifests).
//!
//! Unsupported arrays (including struct arrays) and `<struct>` fields in
//! in-band manifests, along with every field after them, are represented by
//! zero-sized [`LocationType::Static`] slots that expose no data. Fields
//! preceding them remain readable, including strings and flattened struct
//! members. Trailing field names and types are retained, but their byte
//! locations cannot be resolved. This policy also applies to arrays with zero
//! or one element.
//!
//! ## OS-registered manifests
//!
//! The OS-registered manifest path resolves schemas through
//! `TdhGetEventInformation`, which consults manifests registered with the OS
//! (`HKLM\...\WINEVT\Publishers`, the `wevtutil im` model, e.g.
//! `Microsoft-Windows-Kernel-*`).  The provider's manifest must be registered
//! on the *decoding* machine; if it isn't, `decode()` returns
//! [`TdhDecodeError::NotFound`].  Negative results are not cached, so a
//! manifest registered after the decoder starts is picked up on the next
//! matching event.
//!
//! ## EventSource in-band manifests
//!
//! .NET `EventSource` providers in their default (manifest) mode do not
//! register their manifest with the OS; they emit it in-band as chunked
//! events whenever a session enables them.  The decoder reassembles the
//! chunks per emitting thread, parses the XML, and binds the manifest to the
//! emitting process, so processes running different builds of the same
//! `EventSource` each decode with their own layout (see the `eventsource`
//! module).  Events that arrive before their manifest is complete fall
//! through to the OS-registered path (normally `NotFound`).  A manifest is
//! used only for the process that sent it, where it takes precedence over an
//! OS-registered manifest; any process can write manifest chunks under any
//! provider GUID, so events from other processes take the OS-registered path.
//! Ingestion problems never fail the stream; they are logged and counted
//! internally.
//!
//! Enum fields narrower than 32 bits are read as 4 bytes, the layout
//! `EventSource`'s `WriteEvent` overloads produce.  A provider that writes
//! one at its declared width through `WriteEventCore` is decoded incorrectly
//! from that field on, because the manifest doesn't record how an event was
//! written. The CLR provider writes narrow enums at their declared width,
//! so its in-band manifest is ignored in favor of its OS-registered manifest.

use super::abi::{EVENT_HEADER_EXT_TYPE_PROV_TRAITS, EVENT_RECORD, EventRecordExt};
use super::eventsource::{self, InbandManifestStore, ManifestId};
use super::eventsource::manifest::FieldDef;
use crate::Guid;
use crate::event::{EventData, EventField, EventFormat, LocationType};

use std::collections::{HashMap, HashSet};
use std::hash::BuildHasherDefault;
use std::sync::Arc;
use std::time::Instant;
use tracing::{debug, trace, warn};
use twox_hash::XxHash64;

// ── windows-sys imports for TDH ─────────────────────────────────────

use windows_sys::Win32::System::Diagnostics::Etw::{
    TRACE_EVENT_INFO,
    EVENT_PROPERTY_INFO,
    TdhGetEventInformation,
    EVENT_HEADER_EXT_TYPE_EVENT_SCHEMA_TL,

    // Decoding-source discrimination (TraceLogging vs. manifest/WPP).
    DECODING_SOURCE,
    DecodingSourceTlg,
    DecodingSourceXMLFile,

    TDH_INTYPE_UNICODESTRING,
    TDH_INTYPE_ANSISTRING,
    TDH_INTYPE_INT8,
    TDH_INTYPE_UINT8,
    TDH_INTYPE_INT16,
    TDH_INTYPE_UINT16,
    TDH_INTYPE_INT32,
    TDH_INTYPE_UINT32,
    TDH_INTYPE_INT64,
    TDH_INTYPE_UINT64,
    TDH_INTYPE_FLOAT,
    TDH_INTYPE_DOUBLE,
    TDH_INTYPE_BOOLEAN,
    TDH_INTYPE_BINARY,
    TDH_INTYPE_GUID,
    TDH_INTYPE_POINTER,
    TDH_INTYPE_FILETIME,
    TDH_INTYPE_SYSTEMTIME,
    TDH_INTYPE_SID,
    TDH_INTYPE_HEXINT32,
    TDH_INTYPE_HEXINT64,
    // Manifest-range counted strings (mc.exe emits these for
    // `CountedUnicodeString` / `CountedAnsiString`, since 2018).
    TDH_INTYPE_MANIFEST_COUNTEDSTRING,
    TDH_INTYPE_MANIFEST_COUNTEDANSISTRING,
    // WBEM/WMI-range counted strings (same on-wire format, different
    // numeric constant).
    TDH_INTYPE_COUNTEDSTRING,
    TDH_INTYPE_COUNTEDANSISTRING,
    TDH_INTYPE_REVERSEDCOUNTEDSTRING,
    TDH_INTYPE_REVERSEDCOUNTEDANSISTRING,
    TDH_INTYPE_NONNULLTERMINATEDSTRING,
    TDH_INTYPE_NONNULLTERMINATEDANSISTRING,

    // PROPERTY_FLAGS enum values used in EVENT_PROPERTY_INFO::Flags.
    PropertyStruct,
    PropertyParamLength,
    PropertyParamCount,
    PropertyParamFixedCount,
};

use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_NOT_FOUND};

/// `EVENT_HEADER_FLAG_32_BIT_HEADER` from the Windows SDK.
const EVENT_HEADER_FLAG_32_BIT_HEADER: u16 = 0x0020;

/// `EVENT_HEADER_FLAG_CLASSIC_HEADER` from the Windows SDK.
///
/// Set for classic (MOF/WBEM) events, whose identity is an event-class
/// GUID + Opcode rather than the `(Provider, Id, Version)` tuple used for
/// manifest events.  Such events must never take the manifest path: their
/// `EVENT_DESCRIPTOR.Id` is commonly `0`, so multiple distinct classic
/// events from one provider would collapse onto the same `ManifestEventKey`.
const EVENT_HEADER_FLAG_CLASSIC_HEADER: u16 = 0x0100;

const CLR_PROVIDER_GUID: Guid = Guid::from_u128(0xe13c0d23_ccbc_4e12_931b_d9cc2eee27e4);

// Aliases for PROPERTY_FLAGS constants (i32 in windows-sys) to keep
// call-site flag checks concise.
const PROPERTY_STRUCT: i32       = PropertyStruct;
const PROPERTY_PARAM_LENGTH: i32 = PropertyParamLength;
const PROPERTY_PARAM_COUNT: i32  = PropertyParamCount;
const PROPERTY_PARAM_FIXED_COUNT: i32 = PropertyParamFixedCount;

// EVENT_HEADER_EXT_TYPE_EVENT_SCHEMA_TL is imported from windows-sys
// (u32 = 11).  Usage sites cast to u16 where the ExtType field requires it.

// ── Error type ──────────────────────────────────────────────────────

/// Errors that can occur during TDH-based schema decoding.
#[derive(Debug)]
#[non_exhaustive]
pub enum TdhDecodeError {
    /// No decodable schema was found for the event.
    ///
    /// For TraceLogging this means no inline
    /// `EVENT_HEADER_EXT_TYPE_EVENT_SCHEMA_TL` extended-data item was
    /// present.  For manifest events this also covers "manifest not
    /// registered on this machine" (`TdhGetEventInformation` returns
    /// `ERROR_NOT_FOUND`), including EventSource events that arrive before
    /// their in-band manifest has been fully received.
    NotFound,
    /// The event's schema source is recognised but not supported by this
    /// decoder (e.g. classic (MOF/WBEM) events, which are fast-rejected
    /// before the manifest path, or WPP and WBEM decoding sources reached
    /// via the manifest dispatch path).
    Unsupported,
    /// A Win32 error code was returned by `TdhGetEventInformation`.
    Win32(u32),
    /// The `TRACE_EVENT_INFO` returned by TDH is structurally invalid.
    Malformed(&'static str),
    /// The event is an EventSource in-band manifest chunk (`Id 0xFFFE`,
    /// `Opcode 0xFE`, `Task 0xFFFE`).  It was consumed as schema metadata
    /// and has no payload to decode.
    ///
    /// Returned for every such event, whether or not the chunk was
    /// accepted, so consumers can drop all manifest metadata with one rule.
    /// CLR provider chunks are ignored. Ingestion problems are logged and
    /// counted internally. Diagnostic consumers still hold the raw
    /// `EVENT_RECORD` and may forward it.
    InbandManifest,
}

impl std::fmt::Display for TdhDecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => write!(f, "no decodable schema found for event"),
            Self::Unsupported => write!(f, "event schema source is not supported"),
            Self::Win32(code) => write!(f, "TdhGetEventInformation failed with Win32 error {code}"),
            Self::Malformed(msg) => write!(f, "malformed TRACE_EVENT_INFO: {msg}"),
            Self::InbandManifest => write!(f, "EventSource in-band manifest event (schema metadata, no payload)"),
        }
    }
}

impl std::error::Error for TdhDecodeError {}

// ── Public metadata types ───────────────────────────────────────────

/// Which schema source decoded an event.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SchemaSourceKind {
    /// Inline TraceLogging / TraceLoggingDynamic schema (SCHEMA_TL).
    TraceLogging,
    /// Manifest registered with the OS, resolved via `TdhGetEventInformation`.
    RegisteredManifest,
    /// .NET `EventSource` manifest received in-band in the event stream.
    InbandManifest,
}

/// Cumulative counters for EventSource in-band manifest ingestion.
///
/// All counters only ever increase.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct InbandManifestStats {
    /// Manifest chunk events seen (accepted or not).
    pub chunks: u64,
    /// Manifests fully reassembled from chunks.
    pub manifests_completed: u64,
    /// Distinct manifest contents parsed and stored (identical re-sends are
    /// not re-parsed and do not count).
    pub manifests_interned: u64,
    /// Chunks with an invalid envelope (bad magic, format, version, range).
    pub envelope_errors: u64,
    /// Reassembled manifests rejected as malformed XML, non-UTF-8, over a
    /// limit, not matching the emitting provider GUID, or declaring events
    /// none of which resolve.
    pub xml_errors: u64,
    /// Chunks discarded because they belong to an emission older than the
    /// one their stream is assembling: written before its chunk 0 or another
    /// lower-numbered chunk, or held by a partial that a newer emission
    /// replaced.
    pub stale_chunks: u64,
    /// Chunks rejected because their manifest would exceed the size or
    /// chunk-count limits.
    pub oversized_chunks: u64,
    /// Complete manifests dropped because their process had already bound a
    /// different one emitted later (ETW delivered the older emission last).
    pub stale_manifests: u64,
    /// Partial manifests abandoned: replaced by a newer emission, rejected,
    /// expired, or evicted.  Chunks still waiting for chunk 0 when their
    /// partial expires count here.
    pub partials_dropped: u64,
    /// `(provider, process)` bindings evicted because the store was full.
    pub bindings_evicted: u64,
    /// Stored manifests freed because the store was full.
    pub manifests_evicted: u64,
}

// ── Cached schema ───────────────────────────────────────────────────

/// Cached schema: the event name, optional manifest provider name, and the
/// `EventFormat` that the framework's `try_get_field_data_closure` can
/// resolve lazily.
#[derive(Clone)]
struct CachedSchema {
    /// The event name (TraceLogging event name, manifest task name, or
    /// EventSource event `symbol`).
    event_name: String,
    /// Provider name from the schema source, when available: TDH metadata
    /// for OS-registered manifests, or the in-band manifest's
    /// `<provider name>` for EventSource. TraceLogging provider names are
    /// borrowed from each event's traits.
    provider_name: Option<String>,
    /// Schema-stable `EventFormat`: field offsets are absolute for
    /// fixed-size fields, and the framework's skip chain handles
    /// variable-length fields lazily via `size = 0`.  Shared by in-band
    /// events that use the same template.
    format: Arc<EventFormat>,
    /// Monotonic ID assigned at insertion time.
    schema_id: SchemaId,
    /// Which schema source produced this schema.
    source: SchemaSourceKind,
}

/// Hash builder using XxHash64, matching the rest of the ETW module.
type XxBuildHasher = BuildHasherDefault<XxHash64>;

/// Identity of a manifest-based event's schema.
///
/// Manifest events do not carry their layout inline; instead the OS holds a
/// registered manifest that pins the `(Provider GUID, Id, Version)` tuple to
/// a fixed layout.  That tuple is therefore the natural cache key, mirroring
/// how TraceLogging keys on its inline schema bytes.
///
/// Note: the derived `Hash` delegates to [`Guid`]'s `Hash` impl, which hashes
/// only the first three GUID fields (`data1`/`data2`/`data3`), not the
/// trailing `data4` bytes.  Equality is still full (derived `Eq` compares all
/// fields), so correctness is unaffected, but two provider GUIDs differing
/// only in their last 8 bytes share a hash bucket.  Provider GUIDs vary in
/// their leading fields in practice, so this is benign; it is called out here
/// so a future change to `Guid`'s `Hash` isn't made without weighing this key.
#[derive(Copy, Clone, PartialEq, Eq, Hash)]
struct ManifestEventKey {
    /// Provider GUID from `EVENT_HEADER.ProviderId`.
    provider: Guid,
    /// Event ID from `EVENT_DESCRIPTOR.Id`.
    id: u16,
    /// Manifest version from `EVENT_DESCRIPTOR.Version`.  A layout change
    /// bumps this, yielding a distinct key.
    version: u8,
}

/// Identity of an in-band EventSource event's schema.
///
/// `manifest` identifies one distinct manifest content (see the
/// `eventsource` module), so processes sending identical manifests share
/// cache entries, while differing builds of the same provider never alias.
#[derive(Copy, Clone, PartialEq, Eq, Hash)]
struct InbandEventKey {
    manifest: ManifestId,
    id: u16,
    version: u8,
}

/// Schema cache: one `Vec` arena of decoded schemas shared by all schema
/// sources, indexed by per-source, per-pointer-width maps.
///
/// TraceLogging is keyed by its raw inline schema bytes; OS-registered
/// manifest events by their `(Provider, Id, Version)` [`ManifestEventKey`];
/// in-band EventSource events by [`InbandEventKey`].  The sources use
/// different key *types*, so they need separate maps (a `HashMap` is
/// monomorphic in its key), but the decoded [`CachedSchema`] is source-
/// agnostic, so storage stays unified in one arena.
///
/// TraceLogging and OS-manifest slots are never removed, so their indices
/// stay valid for the life of the cache.  In-band slots are released when
/// their manifest is freed from the in-band store ([`Self::remove_inband`])
/// and recycled through `free`; their map entries are removed at the same
/// time, so no live map entry ever points at a recycled slot.
///
/// Storing a `Copy` index (rather than the schema inline in the map) lets the
/// hot path hash the key exactly once: the index is copied out, ending the
/// map borrow, and the schema is then read from `schemas`.
struct SchemaCache {
    /// Decoded schemas, indexed by the maps below.  `None` only for recycled
    /// in-band slots awaiting reuse.
    schemas: Vec<Option<CachedSchema>>,
    /// Indices of released (`None`) slots available for reuse.
    free: Vec<usize>,
    /// TraceLogging schema bytes → arena index (64-bit / 32-bit payloads).
    tl_64: HashMap<Vec<u8>, usize, XxBuildHasher>,
    tl_32: HashMap<Vec<u8>, usize, XxBuildHasher>,
    /// Manifest `(Provider, Id, Version)` → arena index (64/32-bit payloads).
    manifest_64: HashMap<ManifestEventKey, usize, XxBuildHasher>,
    manifest_32: HashMap<ManifestEventKey, usize, XxBuildHasher>,
    /// In-band `(ManifestId, Id, Version)` → arena index (64/32-bit payloads).
    inband_64: HashMap<InbandEventKey, usize, XxBuildHasher>,
    inband_32: HashMap<InbandEventKey, usize, XxBuildHasher>,
    /// Compiled formats of in-band templates, keyed by `(ManifestId,
    /// template, is_32bit)`.  Events that share a template share one format,
    /// so compiled formats stay proportional to the manifest's size.
    inband_formats: HashMap<(ManifestId, Option<u32>, bool), Arc<EventFormat>, XxBuildHasher>,
    /// Manifest keys whose decoding source is permanently unsupported
    /// (WPP / WBEM reached via the manifest dispatch path).  Caching these
    /// avoids a `TdhGetEventInformation` round trip on every subsequent event
    /// from a chatty unsupported provider.  Pointer-width independent: the
    /// decoding source is a property of the provider's registration, not the
    /// payload width.  Only *permanent* negatives live here; `NotFound` is
    /// never cached, since a manifest can register after the decoder starts.
    manifest_unsupported: HashSet<ManifestEventKey, XxBuildHasher>,
}

impl SchemaCache {
    fn new() -> Self {
        Self {
            schemas: Vec::new(),
            free: Vec::new(),
            tl_64: HashMap::with_hasher(XxBuildHasher::default()),
            tl_32: HashMap::with_hasher(XxBuildHasher::default()),
            manifest_64: HashMap::with_hasher(XxBuildHasher::default()),
            manifest_32: HashMap::with_hasher(XxBuildHasher::default()),
            inband_64: HashMap::with_hasher(XxBuildHasher::default()),
            inband_32: HashMap::with_hasher(XxBuildHasher::default()),
            inband_formats: HashMap::with_hasher(XxBuildHasher::default()),
            manifest_unsupported: HashSet::with_hasher(XxBuildHasher::default()),
        }
    }

    /// Releases every cached schema and compiled format built from in-band
    /// manifest `manifest` (both pointer widths), making their slots
    /// available for reuse.
    fn remove_inband(&mut self, manifest: ManifestId) {
        for map in [&mut self.inband_64, &mut self.inband_32] {
            map.retain(|key, idx| {
                if key.manifest != manifest {
                    return true;
                }
                self.schemas[*idx] = None;
                self.free.push(*idx);
                false
            });
        }
        self.inband_formats.retain(|(m, _, _), _| *m != manifest);
    }

    /// Returns the compiled format of an in-band template, building it on
    /// first use.
    fn inband_format(
        &mut self,
        manifest: ManifestId,
        template: Option<u32>,
        fields: &[FieldDef],
        is_32bit: bool,
    ) -> Arc<EventFormat> {
        let format = self.inband_formats
            .entry((manifest, template, is_32bit))
            .or_insert_with(|| Arc::new(eventsource::manifest::build_format(fields, is_32bit)));
        Arc::clone(format)
    }

    /// Returns the index of a cached schema, or `None` on a miss.
    ///
    /// The source match is kept inside the cache so callers do not need to
    /// select a source-specific map.  Manifest negative-cache policy stays
    /// separate because TraceLogging has no equivalent permanent-negative
    /// state.
    fn index_of(
        &self,
        source: &SchemaSource<'_>,
        is_32bit: bool,
    ) -> Option<usize> {
        match source {
            SchemaSource::TraceLogging(key) => {
                let map = if is_32bit { &self.tl_32 } else { &self.tl_64 };
                map.get(*key).copied()
            }
            SchemaSource::Manifest(key) => {
                let map = if is_32bit { &self.manifest_32 } else { &self.manifest_64 };
                map.get(key).copied()
            }
            SchemaSource::Inband(key) => {
                let map = if is_32bit { &self.inband_32 } else { &self.inband_64 };
                map.get(key).copied()
            }
        }
    }

    /// Returns `true` if `key` has been recorded as permanently unsupported.
    fn is_manifest_unsupported(&self, key: &ManifestEventKey) -> bool {
        self.manifest_unsupported.contains(key)
    }

    /// Records `key` as permanently unsupported (WPP / WBEM decoding source).
    fn mark_manifest_unsupported(&mut self, key: ManifestEventKey) {
        self.manifest_unsupported.insert(key);
    }

    /// Maps a schema source to a schema index and returns it.  Intended for
    /// the cache miss path, where the source is not yet present.
    ///
    /// The schema is only stored when the key is actually vacant, so a
    /// (contract-violating) duplicate key returns the existing index without
    /// orphaning a freshly built schema.  The key is hashed once via a single
    /// `entry` lookup.  A vacant key takes a recycled slot if one is free.
    fn insert(
        &mut self,
        source: SchemaSource<'_>,
        is_32bit: bool,
        schema: CachedSchema,
    ) -> usize {
        use std::collections::hash_map::Entry;

        // Picks a slot only once the key is known to be vacant.
        fn store(
            schemas: &mut Vec<Option<CachedSchema>>,
            free: &mut Vec<usize>,
            schema: CachedSchema,
        ) -> usize {
            match free.pop() {
                Some(idx) => {
                    schemas[idx] = Some(schema);
                    idx
                }
                None => {
                    schemas.push(Some(schema));
                    schemas.len() - 1
                }
            }
        }

        let schemas = &mut self.schemas;
        let free = &mut self.free;
        match source {
            SchemaSource::TraceLogging(key) => {
                let map = if is_32bit { &mut self.tl_32 } else { &mut self.tl_64 };
                match map.entry(key.to_vec()) {
                    // Already present: return the existing index and drop `schema`.
                    Entry::Occupied(e) => *e.get(),
                    Entry::Vacant(e) => *e.insert(store(schemas, free, schema)),
                }
            }
            SchemaSource::Manifest(key) => {
                let map = if is_32bit { &mut self.manifest_32 } else { &mut self.manifest_64 };
                match map.entry(key) {
                    Entry::Occupied(e) => *e.get(),
                    Entry::Vacant(e) => *e.insert(store(schemas, free, schema)),
                }
            }
            SchemaSource::Inband(key) => {
                let map = if is_32bit { &mut self.inband_32 } else { &mut self.inband_64 };
                match map.entry(key) {
                    Entry::Occupied(e) => *e.get(),
                    Entry::Vacant(e) => *e.insert(store(schemas, free, schema)),
                }
            }
        }
    }

    /// Reads a cached schema by its index.
    ///
    /// `idx` always comes from an `index_of` or `insert` call.  Slots are
    /// only released together with every map entry that points at them
    /// ([`Self::remove_inband`]), so a live index never dangles.
    fn get(&self, idx: usize) -> &CachedSchema {
        self.schemas[idx].as_ref().expect("cache index refers to a live schema slot")
    }
}

// ── TdhDecoder ──────────────────────────────────────────────────────

/// Result of a successful [`TdhDecoder::decode`] call.
///
/// Contains the decoded [`EventData`], the resolved event and provider names,
/// and a monotonic [`SchemaId`] that exporters can use as a cheap
/// lookup key for format registration.
#[non_exhaustive]
pub struct TdhDecodedEvent<'a> {
    /// The decoded event data.
    pub event_data: EventData<'a>,
    /// The resolved event name, or `None` if the schema has no name.
    ///
    /// For TraceLogging this is the event name (the primary identity, as
    /// the event ID is often 0); for OS-registered manifest events it is the
    /// task name; for EventSource in-band manifest events it is the event's
    /// `symbol` (the EventSource method name, e.g. `RequestStart`), falling
    /// back to the task name.  Consumers can use this for OTEL log record
    /// naming without a second cache probe.
    ///
    /// Note: for OS-registered manifest events this is the Task name, which
    /// is not unique per event (multiple events can share a Task, e.g.
    /// Start/Stop/Info under one Task all report the same name).
    /// Identity-sensitive consumers (dedup, routing, record identity) should
    /// use `schema_id` (or the event's `Id`/`Opcode`) rather than treating
    /// the name as unique.
    pub event_name: Option<&'a str>,
    /// Best-effort provider name from the event's provider traits, falling
    /// back to `TRACE_EVENT_INFO.ProviderNameOffset` for OS-registered
    /// manifest events or the manifest's `<provider name>` for EventSource
    /// in-band manifest events.
    ///
    /// Missing, empty, or malformed metadata yields `None`. TraceLogging
    /// provider names are borrowed directly from the current event without
    /// allocation.
    pub provider_name: Option<&'a str>,
    /// Monotonic identifier for this event's schema.
    ///
    /// Each distinct schema (identified by its inline TraceLogging bytes, its
    /// OS manifest `(Provider, Id, Version)` tuple, or its in-band manifest
    /// content and `(Id, Version)`, split by pointer width) gets a unique
    /// `SchemaId` on first insertion into the cache.  The same ID is returned
    /// on every subsequent cache hit.  Exporters can use this as a cheap
    /// lookup key to avoid re-registering the `EventFormat`:
    ///
    /// ```ignore
    /// let event = decoder.decode(record)?;
    /// let id = *my_map.entry(event.schema_id)
    ///     .or_insert_with(|| exporter.register(event.event_data.format()));
    /// ```
    ///
    /// Registering must copy the format (as `ExportRecordType::from_event`
    /// does): the decoder frees an in-band manifest's schemas once no process
    /// uses it or its caps evict it, so an exporter that writes metadata
    /// later, such as when serializing a file, can't rely on the decoder
    /// still holding it.  A `SchemaId` is never reused, so a registered ID
    /// keeps describing the same layout.
    pub schema_id: SchemaId,
    /// Which schema source decoded this event.
    pub source: SchemaSourceKind,
}

/// Opaque monotonic identifier for a cached TDH schema.
///
/// Assigned once on cache insertion and returned with every decoded event
/// that matches the same schema.  Suitable as a `HashMap` key for
/// exporter-side format registration.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct SchemaId(u64);

/// The schema source of an event, paired with the cache key used to look it
/// up and (on a miss) insert it.
///
/// Classifying the source up front lets [`TdhDecoder::decode`] own the entire
/// cache interaction — lookup, miss dispatch, and insert — in one place, so
/// the `decode_*` helpers are reached only when a *real* decode is required.
enum SchemaSource<'a> {
    /// Inline TraceLogging schema, keyed by its raw schema bytes.
    TraceLogging(&'a [u8]),
    /// Manifest event, keyed by its `(Provider, Id, Version)` identity.
    Manifest(ManifestEventKey),
    /// EventSource in-band manifest event, keyed by manifest content + `(Id, Version)`.
    Inband(InbandEventKey),
}

/// How many `decode()` calls pass between amortized sweeps of expired
/// partial in-band manifests.
const INBAND_SWEEP_INTERVAL: u64 = 4096;

/// Runtime decoder for TraceLogging, TraceLoggingDynamic, OS-registered
/// manifest, and .NET `EventSource` in-band manifest ETW events.
///
/// Caches the `EventFormat` directly per schema.  Cache hits are a
/// hashmap probe + `EventData::new` with no per-event allocation.
pub struct TdhDecoder {
    cache: SchemaCache,
    /// Reusable aligned buffer for `TdhGetEventInformation` results.
    tei_buf: AlignedTeiBuf,
    /// Monotonic counter for assigning unique `SchemaId`s.
    next_schema_id: u64,
    /// EventSource in-band manifest assembly and storage.
    inband: InbandManifestStore,
    /// `decode()` call counter driving the amortized partial-manifest sweep.
    decode_calls: u64,
}

impl TdhDecoder {
    /// Creates a new decoder with an empty schema cache.
    pub fn new() -> Self {
        Self {
            cache: SchemaCache::new(),
            tei_buf: AlignedTeiBuf::new(),
            next_schema_id: 0,
            inband: InbandManifestStore::default(),
            decode_calls: 0,
        }
    }

    /// Returns cumulative EventSource in-band manifest ingestion counters.
    #[cfg(test)]
    fn inband_manifest_stats(&self) -> InbandManifestStats {
        self.inband.stats()
    }

    /// Decodes an `EVENT_RECORD` into a [`TdhDecodedEvent`].
    ///
    /// The schema source is selected per event (see the module docs):
    /// an inline `EVENT_HEADER_EXT_TYPE_EVENT_SCHEMA_TL` item selects the
    /// TraceLogging path; an EventSource manifest-chunk event is consumed and
    /// reported as [`TdhDecodeError::InbandManifest`]; an event defined by the
    /// in-band EventSource manifest its own process sent is decoded from that
    /// manifest; anything else is resolved as an OS-registered manifest event
    /// through its `(Provider, Id, Version)` identity.
    ///
    /// All cache interaction is centralized here: the source is classified,
    /// the cache is probed, and only on a miss is a `decode_*` helper called
    /// to perform a real decode.  The freshly built schema is then assigned a
    /// `SchemaId` and inserted — so the helpers never touch the positive
    /// cache themselves.
    ///
    /// The returned [`TdhDecodedEvent`] contains the decoded
    /// [`EventData`], the resolved event and provider names, and a monotonic
    /// [`SchemaId`] that exporters can use as a cheap lookup key for
    /// format registration.
    pub fn decode<'a>(
        &'a mut self,
        record: &'a EVENT_RECORD,
    ) -> Result<TdhDecodedEvent<'a>, TdhDecodeError> {
        let is_32bit = (record.EventHeader.Flags & EVENT_HEADER_FLAG_32_BIT_HEADER) != 0;

        self.decode_calls = self.decode_calls.wrapping_add(1);
        if self.decode_calls.is_multiple_of(INBAND_SWEEP_INTERVAL) && self.inband.has_partials() {
            self.inband.sweep(Instant::now());
        }

        // Classify the schema source and compute its cache key.  The source
        // borrows only `record`, never `self`, so the mutable `self` borrows
        // below are unconstrained.
        //
        // Classic (MOF/WBEM) events are rejected here rather than in the
        // manifest path: their identity is a class GUID + Opcode, not the
        // `(Provider, Id, Version)` tuple (their `Id` is commonly `0`, so
        // multiple such events would collapse onto one key), so they can never
        // form a valid `ManifestEventKey`.
        let source = match record.extended_data_bytes(EVENT_HEADER_EXT_TYPE_EVENT_SCHEMA_TL as u16) {
            // SCHEMA_TL wins even for providers with an in-band manifest: an
            // EventSource may write some events via TraceLogging.
            Some(schema_tl_bytes) => SchemaSource::TraceLogging(schema_tl_bytes),
            None => {
                if (record.EventHeader.Flags & EVENT_HEADER_FLAG_CLASSIC_HEADER) != 0 {
                    return Err(TdhDecodeError::Unsupported);
                }
                let desc = &record.EventHeader.EventDescriptor;
                let provider = record.provider_guid();

                if eventsource::is_manifest_descriptor(desc.Id, desc.Opcode, desc.Task) {
                    // CLR writes narrow enums at their declared width, unlike
                    // EventSource's widening. Use its registered manifest.
                    if provider != CLR_PROVIDER_GUID {
                        self.ingest_manifest_chunk(record, provider);
                    }
                    return Err(TdhDecodeError::InbandManifest);
                }

                // Only a manifest the emitting process sent itself is used:
                // any process can write manifest chunks under any GUID.
                let pid = record.EventHeader.ProcessId;
                let timestamp = record.EventHeader.TimeStamp;
                match self.inband.resolve(provider, pid, desc.Id, desc.Version, timestamp) {
                    Some(manifest) => SchemaSource::Inband(InbandEventKey {
                        manifest,
                        id: desc.Id,
                        version: desc.Version,
                    }),
                    None => SchemaSource::Manifest(ManifestEventKey {
                        provider,
                        id: desc.Id,
                        version: desc.Version,
                    }),
                }
            }
        };

        let idx = self.cached_or_decode(source, record, is_32bit)?;

        let schema = self.cache.get(idx);

        let user_data = record.user_data_slice();
        debug!(
            user_data_len = user_data.len(),
            field_count = schema.format.fields().len(),
            "TDH decode — user_data"
        );
        let event_name = if schema.event_name.is_empty() {
            None
        } else {
            Some(schema.event_name.as_str())
        };
        let provider_name = provider_name_from_traits(record)
            .or(schema.provider_name.as_deref());

        Ok(TdhDecodedEvent {
            event_data: EventData::new(user_data, user_data, &schema.format),
            event_name,
            provider_name,
            schema_id: schema.schema_id,
            source: schema.source,
        })
    }

    /// Returns the cache index for `source`, performing a real decode and
    /// inserting the schema on a miss.
    ///
    /// Centralized caching: a hit reuses the arena slot; a miss assigns a
    /// `SchemaId` and inserts under the key.  Returning the `Copy` index ends
    /// every `self` borrow before the caller reads the schema.
    fn cached_or_decode(
        &mut self,
        source: SchemaSource<'_>,
        record: &EVENT_RECORD,
        is_32bit: bool,
    ) -> Result<usize, TdhDecodeError> {
        if let Some(idx) = self.cache.index_of(&source, is_32bit) {
            return Ok(idx);
        }

        if let SchemaSource::Manifest(key) = &source {
            if self.cache.is_manifest_unsupported(key) {
                return Err(TdhDecodeError::Unsupported);
            }
        }

        let mut schema = match &source {
            SchemaSource::TraceLogging(_) => self.decode_tracelogging(record, is_32bit)?,
            SchemaSource::Manifest(key) => self.decode_manifest(record, is_32bit, key)?,
            SchemaSource::Inband(key) => self.decode_inband(key, is_32bit)?,
        };
        schema.schema_id = SchemaId(self.assign_schema_id());
        Ok(self.cache.insert(source, is_32bit, schema))
    }

    /// Feeds an EventSource manifest chunk to the in-band store and purges
    /// cached schemas of any manifests the store freed as a result.
    fn ingest_manifest_chunk(&mut self, record: &EVENT_RECORD, provider: Guid) {
        self.inband.ingest_chunk(
            provider,
            record.EventHeader.ProcessId,
            record.EventHeader.ThreadId,
            record.user_data_slice(),
            record.EventHeader.TimeStamp,
            Instant::now(),
        );

        for manifest in self.inband.take_freed() {
            self.cache.remove_inband(manifest);
        }
    }

    /// Builds the schema for an in-band EventSource event after a cache miss.
    fn decode_inband(
        &mut self,
        key: &InbandEventKey,
        is_32bit: bool,
    ) -> Result<CachedSchema, TdhDecodeError> {
        // `resolve()` only returns manifests that define (id, version), and
        // nothing is freed between resolve and here, so this cannot miss.
        let (provider_name, def) = self.inband
            .event(key.manifest, key.id, key.version)
            .ok_or(TdhDecodeError::NotFound)?;

        let schema = CachedSchema {
            event_name: def.name.clone(),
            format: self.cache.inband_format(key.manifest, def.template, &def.fields, is_32bit),
            schema_id: SchemaId(0), // assigned by caller
            provider_name: (!provider_name.is_empty()).then(|| provider_name.to_string()),
            source: SchemaSourceKind::InbandManifest,
        };
        debug!(
            event_name = %schema.event_name,
            id = key.id,
            version = key.version,
            manifest = key.manifest,
            field_count = schema.format.fields().len(),
            is_32bit,
            "TDH schema cache miss — built EventSource in-band schema"
        );
        Ok(schema)
    }

    /// Performs a real TraceLogging decode after a cache miss, returning the
    /// freshly built (but not yet cached) schema.
    ///
    /// The caller assigns the `SchemaId` and inserts the schema; this helper
    /// only walks the event via `TdhGetEventInformation`.
    fn decode_tracelogging(
        &mut self,
        record: &EVENT_RECORD,
        is_32bit: bool,
    ) -> Result<CachedSchema, TdhDecodeError> {
        call_tdh_get_event_information(record, &mut self.tei_buf)?;
        let schema = build_cached_schema(self.tei_buf.as_bytes(), is_32bit)?;
        debug!(
            event_name = %schema.event_name,
            field_count = schema.format.fields().len(),
            is_32bit,
            "TDH schema cache miss — decoded new TraceLogging schema"
        );
        Ok(schema)
    }

    /// Performs a real manifest decode after a cache miss, returning the
    /// freshly built (but not yet cached) schema.
    ///
    /// The caller assigns the `SchemaId` and inserts the schema; this helper
    /// only walks the event via `TdhGetEventInformation` and enforces the
    /// decoding-source guard:
    ///
    /// After `TdhGetEventInformation`, only a `DecodingSourceXMLFile` result
    /// is a genuine XML manifest.  WPP and WBEM results are returned as
    /// [`TdhDecodeError::Unsupported`] and the key is recorded in the negative
    /// cache, so a chatty unsupported provider pays the round trip only once.
    /// `NotFound` (unregistered manifest) is *not* negatively cached, since it
    /// can flip once a manifest registers.
    fn decode_manifest(
        &mut self,
        record: &EVENT_RECORD,
        is_32bit: bool,
        key: &ManifestEventKey,
    ) -> Result<CachedSchema, TdhDecodeError> {
        call_tdh_get_event_information(record, &mut self.tei_buf)?;

        // Only genuine XML-manifest schemas are cached here.  A "not
        // TraceLogging" event can still be WPP/WBEM, whose identity semantics
        // differ from `ManifestEventKey`; those are unsupported.
        let decoding_source = read_decoding_source(self.tei_buf.as_bytes())?;
        if decoding_source != DecodingSourceXMLFile {
            debug!(decoding_source, "TDH manifest path — unsupported decoding source");
            self.cache.mark_manifest_unsupported(*key);
            return Err(TdhDecodeError::Unsupported);
        }

        let schema = build_cached_schema(self.tei_buf.as_bytes(), is_32bit)?;
        debug!(
            event_name = %schema.event_name,
            id = key.id,
            version = key.version,
            field_count = schema.format.fields().len(),
            is_32bit,
            "TDH schema cache miss — decoded new manifest schema"
        );
        Ok(schema)
    }

    /// Allocates the next monotonic `SchemaId` value.
    fn assign_schema_id(&mut self) -> u64 {
        let id = self.next_schema_id;
        self.next_schema_id = id.wrapping_add(1);
        id
    }
}

impl Default for TdhDecoder {
    fn default() -> Self { Self::new() }
}

// ── Schema extraction from TDH ──────────────────────────────────────

/// Builds a `CachedSchema` from a `TRACE_EVENT_INFO` buffer.
///
/// Emits `EventField`s using the framework's standard `LocationType`
/// conventions so the resulting `EventFormat` is schema-stable and
/// can be cached directly.
fn build_cached_schema(tei_buf: &[u8], is_32bit: bool) -> Result<CachedSchema, TdhDecodeError> {
    if tei_buf.len() < std::mem::size_of::<TRACE_EVENT_INFO>() {
        return Err(TdhDecodeError::Malformed("buffer smaller than TRACE_EVENT_INFO"));
    }

    let tei = unsafe { &*(tei_buf.as_ptr() as *const TRACE_EVENT_INFO) };
    let property_count = tei.PropertyCount as usize;
    let top_level_count = tei.TopLevelPropertyCount as usize;

    let event_name = read_event_name(tei_buf, tei);
    let provider_name = if tei.DecodingSource == DecodingSourceXMLFile {
        read_provider_name(tei_buf, tei)
    } else {
        None
    };
    let source = if tei.DecodingSource == DecodingSourceTlg {
        SchemaSourceKind::TraceLogging
    } else {
        SchemaSourceKind::RegisteredManifest
    };

    if property_count == 0 {
        return Ok(CachedSchema {
            event_name,
            provider_name,
            format: Arc::new(EventFormat::new()),
            schema_id: SchemaId(0), // assigned by caller
            source,
        });
    }

    let props_offset = std::mem::size_of::<TRACE_EVENT_INFO>()
        - std::mem::size_of::<EVENT_PROPERTY_INFO>();
    let props_size = property_count
        .checked_mul(std::mem::size_of::<EVENT_PROPERTY_INFO>())
        .ok_or(TdhDecodeError::Malformed("property count overflow"))?;
    let props_end = props_offset
        .checked_add(props_size)
        .ok_or(TdhDecodeError::Malformed("property array end overflow"))?;
    if tei_buf.len() < props_end {
        return Err(TdhDecodeError::Malformed("buffer too small for declared property count"));
    }

    let properties: &[EVENT_PROPERTY_INFO] = unsafe {
        std::slice::from_raw_parts(
            tei_buf.as_ptr().add(props_offset) as *const EVENT_PROPERTY_INFO,
            property_count,
        )
    };

    let mut format = EventFormat::new();
    let mut running_offset: usize = 0;
    // Once we encounter the first variable-length field, all subsequent
    // offsets become 0 (the framework's skip chain resolves them lazily).
    let mut seen_variable = false;
    let mut seen_array = false;

    walk_properties(
        tei_buf, properties, 0..top_level_count,
        "", &mut format, &mut running_offset, &mut seen_variable, &mut seen_array,
        is_32bit, 0,
    )?;

    Ok(CachedSchema {
        event_name,
        provider_name,
        format: Arc::new(format),
        schema_id: SchemaId(0), // assigned by caller
        source,
    })
}

/// Maximum nesting depth for struct properties.
const MAX_STRUCT_DEPTH: usize = 8;

/// Recursively walks TDH properties, flattening structs, and emits
/// `EventField`s directly into the `EventFormat` using the framework's
/// `LocationType` conventions.
fn walk_properties(
    tei_buf: &[u8],
    properties: &[EVENT_PROPERTY_INFO],
    range: std::ops::Range<usize>,
    prefix: &str,
    format: &mut EventFormat,
    running_offset: &mut usize,
    seen_variable: &mut bool,
    seen_array: &mut bool,
    is_32bit: bool,
    depth: usize,
) -> Result<(), TdhDecodeError> {
    for i in range {
        if i >= properties.len() {
            return Err(TdhDecodeError::Malformed("property index out of bounds"));
        }

        let prop = &properties[i];
        let raw_name = read_property_name(tei_buf, prop);
        let name = if raw_name.is_empty() { std::format!("field{i}") } else { raw_name };
        let qualified_name = if prefix.is_empty() {
            name
        } else {
            std::format!("{prefix}.{name}")
        };

        let flags = prop.Flags;

        // Parameter counts are property indices, not literal counts.
        // Check before flattening structs so struct arrays stay unresolvable.
        if (flags & (PROPERTY_PARAM_COUNT | PROPERTY_PARAM_FIXED_COUNT)) != 0
            || unsafe { prop.Anonymous2.count } != 1
        {
            debug!(field = %qualified_name, flags, "skipping unsupported array property");
            let offset = if *seen_variable { 0 } else { *running_offset };
            format.add_field(EventField::new(
                qualified_name, "unsupported".to_string(),
                LocationType::Static, offset, 0,
            ));
            *seen_variable = true;
            *seen_array = true;
            continue;
        }

        // ── Struct property ─────────────────────────────────────────
        if (flags & PROPERTY_STRUCT) != 0 {
            if depth >= MAX_STRUCT_DEPTH {
                return Err(TdhDecodeError::Malformed("struct nesting depth exceeded"));
            }
            let struct_info = unsafe { prop.Anonymous1.structType };
            let start = struct_info.StructStartIndex as usize;
            let count = struct_info.NumOfStructMembers as usize;
            walk_properties(
                tei_buf, properties, start..start + count,
                &qualified_name, format, running_offset, seen_variable, seen_array,
                is_32bit, depth + 1,
            )?;
            continue;
        }

        // ── Leaf property ───────────────────────────────────────────
        let in_type = unsafe { prop.Anonymous1.nonStructType.InType } as i32;

        if *seen_array {
            // Direct field readers do not use the skip chain, so unknown
            // offsets must also have an unreadable location and size.
            format.add_field(EventField::new(
                qualified_name, intype_to_type_name(in_type).to_string(),
                LocationType::Static, 0, 0,
            ));
            continue;
        }

        // Read the raw TDH length before interpretation.
        let raw_len = unsafe { prop.Anonymous3.length } as usize;

        debug!(
            field = %qualified_name,
            in_type,
            flags = format!("0x{:x}", flags),
            raw_len,
            "TDH property leaf"
        );

        // Read the TDH-reported byte length for this property.
        //
        // When `PropertyParamLength` (0x2) is set, `Anonymous3` holds a
        // property *index* (parameterized length) — we must NOT interpret
        // it as a literal byte count.  In all other cases (including
        // `flags = 0x0`, common for TraceLoggingDynamic self-describing
        // fields with in_type >= 256), `Anonymous3.length` is a direct
        // byte count that TDH populates from the schema.
        // For variable-length in_types (counted strings, non-null-terminated
        // strings), never use the TDH-reported length as a fixed size because
        // it is per-event and the schema is cached.  Force these through the
        // dynamic LocationType path instead.
        let is_variable_intype = matches!(
            in_type,
            TDH_INTYPE_UNICODESTRING
            | TDH_INTYPE_ANSISTRING
            | TDH_INTYPE_MANIFEST_COUNTEDSTRING
            | TDH_INTYPE_MANIFEST_COUNTEDANSISTRING
            | TDH_INTYPE_COUNTEDSTRING
            | TDH_INTYPE_COUNTEDANSISTRING
            | TDH_INTYPE_REVERSEDCOUNTEDSTRING
            | TDH_INTYPE_REVERSEDCOUNTEDANSISTRING
            | TDH_INTYPE_NONNULLTERMINATEDSTRING
            | TDH_INTYPE_NONNULLTERMINATEDANSISTRING
        );

        let explicit_len: Option<usize> = if is_variable_intype {
            // Variable-length types must use their LocationType-specific
            // decoding (null-scan or length-prefix) rather than a cached
            // per-event byte count.
            None
        } else if (flags & PROPERTY_PARAM_LENGTH) == 0 {
            let len = raw_len;
            if len > 0 { Some(len) } else { None }
        } else {
            None
        };

        let offset = if *seen_variable { 0 } else { *running_offset };

        // If we have an explicit byte length, treat as fixed regardless
        // of the in_type.
        if let Some(len) = explicit_len {
            let type_name = intype_to_type_name(in_type);
            format.add_field(EventField::new(
                qualified_name, type_name.to_string(),
                LocationType::Static, offset, len,
            ));
            if !*seen_variable {
                *running_offset += len;
            }
            continue;
        }

        // Map TDH in-type to the framework's LocationType + size.
        let (type_name, loc, size) = intype_to_field_info(in_type, is_32bit);

        format.add_field(EventField::new(
            qualified_name, type_name.to_string(),
            loc, offset, size,
        ));

        if size == 0 {
            // Variable-length field: all subsequent offsets become 0.
            *seen_variable = true;
        } else if !*seen_variable {
            *running_offset += size;
        }
    }

    Ok(())
}

// ── Internal helpers ────────────────────────────────────────────────

/// Borrows the UTF-8 provider name from an event's provider traits.
///
/// Provider traits begin with a little-endian total length followed by a
/// NUL-terminated provider name. Optional traits may follow the name.
fn provider_name_from_traits(record: &EVENT_RECORD) -> Option<&str> {
    let data = record.extended_data_bytes(EVENT_HEADER_EXT_TYPE_PROV_TRAITS as u16)?;
    if data.len() < 3 {
        return None;
    }

    let traits_len = u16::from_le_bytes([data[0], data[1]]) as usize;
    if traits_len < 3 || traits_len > data.len() {
        return None;
    }

    let name_bytes = &data[2..traits_len];
    let nul = name_bytes.iter().position(|&byte| byte == 0)?;
    if nul == 0 {
        return None;
    }
    std::str::from_utf8(&name_bytes[..nul]).ok()
}

/// Reads `TRACE_EVENT_INFO.DecodingSource` from a filled TEI buffer.
///
/// Used by the manifest dispatch path to reject non-XML-manifest sources
/// (WPP / WBEM) before they are cached under a `ManifestEventKey`.
fn read_decoding_source(tei_buf: &[u8]) -> Result<DECODING_SOURCE, TdhDecodeError> {
    if tei_buf.len() < std::mem::size_of::<TRACE_EVENT_INFO>() {
        return Err(TdhDecodeError::Malformed("buffer smaller than TRACE_EVENT_INFO"));
    }
    // SAFETY: the cast to `*const TRACE_EVENT_INFO` requires the buffer to be
    // suitably aligned.  Callers pass the `AlignedTeiBuf` backing store, whose
    // element type satisfies `TRACE_EVENT_INFO`'s alignment (guaranteed by the
    // const assertion next to `AlignedTeiBuf`).
    let tei = unsafe { &*(tei_buf.as_ptr() as *const TRACE_EVENT_INFO) };
    Ok(tei.DecodingSource)
}

/// Backing element type for [`AlignedTeiBuf`].  Its alignment must satisfy
/// `TRACE_EVENT_INFO`'s (checked by the const assertion below).
type TeiBufElem = u64;

// Guarantees every `AlignedTeiBuf` data pointer is suitably aligned for the
// `*const TRACE_EVENT_INFO` casts in `read_decoding_source` and
// `build_cached_schema`, so those reads stay sound.  If the backing element
// type ever changes to something under-aligned, the build fails here.
const _: () = assert!(
    std::mem::align_of::<TeiBufElem>() >= std::mem::align_of::<TRACE_EVENT_INFO>(),
    "AlignedTeiBuf backing element must satisfy TRACE_EVENT_INFO alignment"
);

/// Aligned buffer for `TRACE_EVENT_INFO`.
struct AlignedTeiBuf {
    storage: Vec<TeiBufElem>,
    len: usize,
}

impl AlignedTeiBuf {
    fn new() -> Self {
        Self { storage: Vec::new(), len: 0 }
    }

    fn ensure_capacity(&mut self, byte_count: usize) {
        let elem_size = std::mem::size_of::<TeiBufElem>();
        let elem_count = byte_count.div_ceil(elem_size);
        if self.storage.len() < elem_count {
            self.storage.resize(elem_count, 0);
        }
    }

    fn as_bytes(&self) -> &[u8] {
        let ptr = self.storage.as_ptr() as *const u8;
        unsafe { std::slice::from_raw_parts(ptr, self.len) }
    }

    fn as_mut_ptr(&mut self) -> *mut TRACE_EVENT_INFO {
        self.storage.as_mut_ptr() as *mut TRACE_EVENT_INFO
    }

    fn fill(
        &mut self,
        mut query: impl FnMut(*mut TRACE_EVENT_INFO, &mut u32) -> u32,
    ) -> Result<(), TdhDecodeError> {
        self.len = 0;
        // Offer initialized storage, not the previous schema length or spare Vec capacity.
        let mut available = u32::try_from(std::mem::size_of_val(self.storage.as_slice()))
            .unwrap_or(u32::MAX);
        let ptr = if available == 0 { core::ptr::null_mut() } else { self.as_mut_ptr() };
        let mut size = available;
        let mut status = query(ptr, &mut size);
        if status == ERROR_INSUFFICIENT_BUFFER && size > available {
            self.ensure_capacity(size as usize);
            available = size;
            status = query(self.as_mut_ptr(), &mut size);
        }
        match status {
            ERROR_NOT_FOUND => Err(TdhDecodeError::NotFound),
            0 | ERROR_INSUFFICIENT_BUFFER if size == 0 =>
                Err(TdhDecodeError::Malformed("TDH returned zero buffer size")),
            0 if size > available => Err(TdhDecodeError::Malformed("TDH exceeded supplied buffer size")),
            0 => {
                self.len = size as usize;
                trace!(buffer_size = size, "TdhGetEventInformation succeeded");
                Ok(())
            }
            code => {
                warn!(win32_error = code, "TdhGetEventInformation failed");
                Err(TdhDecodeError::Win32(code))
            }
        }
    }
}

/// Calls `TdhGetEventInformation`, growing the buffer as needed.
fn call_tdh_get_event_information(
    record: &EVENT_RECORD,
    buf: &mut AlignedTeiBuf,
) -> Result<(), TdhDecodeError> {
    buf.fill(|ptr, size| unsafe {
        TdhGetEventInformation(
            record, 0, core::ptr::null(), ptr, size,
        )
    })
}

// SAFETY guard for the `EventNameOffset` union read below.
// `TRACE_EVENT_INFO_0` is a union with two `u32` arms
// (`EventNameOffset` and `ActivityIDNameOffset`) at the same offset.
// Either arm always yields a valid bit pattern for a `u32`.
//
// Pin the union's layout to `u32`'s (both size *and* alignment) so the
// `tei.Anonymous1.EventNameOffset` read stays sound: a future `windows-sys`
// bump that grows the union or changes its alignment fails the build here
// rather than silently mis-reading the field.
const _: () = assert!(
    std::mem::size_of::<
        windows_sys::Win32::System::Diagnostics::Etw::TRACE_EVENT_INFO_0
    >() == std::mem::size_of::<u32>(),
    "TRACE_EVENT_INFO_0 union must stay the size of a u32",
);
const _: () = assert!(
    std::mem::align_of::<
        windows_sys::Win32::System::Diagnostics::Etw::TRACE_EVENT_INFO_0
    >() == std::mem::align_of::<u32>(),
    "TRACE_EVENT_INFO_0 union must stay u32-aligned",
);

/// Reads the event name from `TRACE_EVENT_INFO`, selecting the offset by
/// decoding source.
///
/// TraceLogging carries the name at `EventNameOffset`; manifest and WPP
/// events instead expose it as the task name at `TaskNameOffset`.  The
/// dispatch in [`TdhDecoder::decode`] only builds manifest schemas for
/// `DecodingSourceXMLFile`, so in practice this reads `EventNameOffset` for
/// TraceLogging and `TaskNameOffset` for manifest events.
fn read_event_name(tei_buf: &[u8], tei: &TRACE_EVENT_INFO) -> String {
    let name_offset = if tei.DecodingSource == DecodingSourceTlg {
        // SAFETY: Both arms of `TRACE_EVENT_INFO_0` are `u32` at the same
        // offset, so either arm always yields a valid bit pattern.  The
        // const assertion above guards the 4-byte size against future
        // `windows-sys` layout drift.
        unsafe { tei.Anonymous1.EventNameOffset as usize }
    } else {
        tei.TaskNameOffset as usize
    };
    read_utf16_at(tei_buf, name_offset)
}

/// Reads a null-terminated UTF-16 property name from the TEI buffer.
fn read_property_name(tei_buf: &[u8], prop: &EVENT_PROPERTY_INFO) -> String {
    read_utf16_at(tei_buf, prop.NameOffset as usize)
}

/// Read optional provider metadata without accepting malformed offsets or
/// unterminated/invalid UTF-16 as a provider identity.
fn read_provider_name(tei_buf: &[u8], tei: &TRACE_EVENT_INFO) -> Option<String> {
    let offset = tei.ProviderNameOffset as usize;
    if offset == 0 {
        return None;
    }
    if offset < std::mem::size_of::<TRACE_EVENT_INFO>() || offset & 1 != 0
        || offset >= tei_buf.len()
    {
        warn!(offset, "invalid TDH provider name offset");
        return None;
    }
    let remaining = &tei_buf[offset..];
    let mut units = Vec::new();
    for bytes in remaining.chunks_exact(2) {
        let unit = u16::from_le_bytes([bytes[0], bytes[1]]);
        if unit == 0 {
            if units.is_empty() {
                return None;
            }
            return match String::from_utf16(&units) {
                Ok(name) => Some(name),
                Err(error) => {
                    warn!(%error, "invalid UTF-16 in TDH provider name");
                    None
                }
            };
        }
        units.push(unit);
    }
    warn!(offset, "unterminated TDH provider name");
    None
}

/// Reads a null-terminated UTF-16LE string from `buf` at `byte_offset`.
fn read_utf16_at(buf: &[u8], byte_offset: usize) -> String {
    if byte_offset == 0 || byte_offset >= buf.len() {
        return String::new();
    }
    let remaining = &buf[byte_offset..];
    let u16s: Vec<u16> = remaining
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&c| c != 0)
        .collect();
    String::from_utf16_lossy(&u16s)
}

/// Maps a TDH in-type to `(type_name, LocationType, size)`.
///
/// This is the single source of truth for the in-type → field-info
/// mapping, used by both `walk_properties` (schema construction) and
/// `intype_to_type_name` (explicit-length fallback).
pub(crate) const fn intype_to_field_info(in_type: i32, is_32bit: bool) -> (&'static str, LocationType, usize) {
    match in_type {
        // Fixed-size scalars
        TDH_INTYPE_INT8                          => ("s8",   LocationType::Static, 1),
        TDH_INTYPE_UINT8                         => ("u8",   LocationType::Static, 1),
        TDH_INTYPE_INT16                         => ("s16",  LocationType::Static, 2),
        TDH_INTYPE_UINT16                        => ("u16",  LocationType::Static, 2),
        TDH_INTYPE_INT32 | TDH_INTYPE_HEXINT32  => ("s32",  LocationType::Static, 4),
        TDH_INTYPE_UINT32                        => ("u32",  LocationType::Static, 4),
        // `TDH_INTYPE_BOOLEAN` is a Win32 `BOOL` — a 32-bit value
        // (TraceLogging `bool32`).  It is **not** a 1-byte boolean:
        // mapping it as `u8` would mis-size every subsequent field in
        // the same event.  TraceLogging encodes 1-byte booleans as
        // `TDH_INTYPE_UINT8` with `OutType::Boolean` (`bool8`).
        TDH_INTYPE_BOOLEAN                       => ("u32",  LocationType::Static, 4),
        TDH_INTYPE_INT64 | TDH_INTYPE_HEXINT64  => ("s64",  LocationType::Static, 8),
        TDH_INTYPE_UINT64                        => ("u64",  LocationType::Static, 8),
        TDH_INTYPE_FLOAT                         => ("float", LocationType::Static, 4),
        TDH_INTYPE_DOUBLE                        => ("double", LocationType::Static, 8),
        TDH_INTYPE_POINTER => {
            let sz = if is_32bit { 4 } else { 8 };
            ("pointer", LocationType::Static, sz)
        }
        TDH_INTYPE_FILETIME                      => ("filetime",   LocationType::Static, 8),
        TDH_INTYPE_SYSTEMTIME                    => ("systemtime", LocationType::Static, 16),
        TDH_INTYPE_GUID                          => ("guid",       LocationType::Static, 16),

        // Variable-length: null-terminated strings → size = 0
        TDH_INTYPE_ANSISTRING                    => ("string",  LocationType::StaticString, 0),
        TDH_INTYPE_UNICODESTRING                 => ("wstring", LocationType::StaticUTF16String, 0),

        // Counted strings (2-byte length prefix + content bytes).
        //
        // Two numeric families share this identical on-wire layout, so
        // they decode through the same `StaticLenPrefixArray` path:
        //   * Manifest range (22/23): emitted by `mc.exe` for manifest
        //     `CountedUnicodeString` / `CountedAnsiString` fields.
        //   * WBEM/WMI range (300/301): legacy WMI-sourced schemas.
        // TraceLogging self-describing events use the same in_type values,
        // so no separate handling is needed for the two decoding sources.
        TDH_INTYPE_MANIFEST_COUNTEDSTRING
        | TDH_INTYPE_COUNTEDSTRING               => ("counted_wstring", LocationType::StaticLenPrefixArray, 0),
        TDH_INTYPE_MANIFEST_COUNTEDANSISTRING
        | TDH_INTYPE_COUNTEDANSISTRING           => ("counted_string",  LocationType::StaticLenPrefixArray, 0),

        // Reversed-counted strings (length at end of data).
        // For TraceLogging the payload is typically null-terminated,
        // so we fall back to null-scan as a safe approximation.
        TDH_INTYPE_REVERSEDCOUNTEDSTRING         => ("wstring", LocationType::StaticUTF16String, 0),
        TDH_INTYPE_REVERSEDCOUNTEDANSISTRING     => ("string",  LocationType::StaticString, 0),

        // Non-null-terminated strings — scan for null as best effort.
        TDH_INTYPE_NONNULLTERMINATEDSTRING       => ("wstring", LocationType::StaticUTF16String, 0),
        TDH_INTYPE_NONNULLTERMINATEDANSISTRING   => ("string",  LocationType::StaticString, 0),

        // Variable-length: binary blobs, SID
        TDH_INTYPE_SID | TDH_INTYPE_BINARY      => ("binary", LocationType::Static, 0),

        // Unknown — treat as variable-length placeholder
        _ => ("unsupported", LocationType::Static, 0),
    }
}

/// Returns the type_name string for a TDH_INTYPE.
///
/// Delegates to [`intype_to_field_info`] and returns just the name.
const fn intype_to_type_name(in_type: i32) -> &'static str {
    intype_to_field_info(in_type, false).0
}

// ── Tests ───────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::abi::EVENT_HEADER_EXTENDED_DATA_ITEM;

    #[test]
    fn type_name_scalars() {
        assert_eq!(intype_to_type_name(TDH_INTYPE_INT8), "s8");
        assert_eq!(intype_to_type_name(TDH_INTYPE_UINT8), "u8");
        assert_eq!(intype_to_type_name(TDH_INTYPE_UINT32), "u32");
        assert_eq!(intype_to_type_name(TDH_INTYPE_DOUBLE), "double");
        assert_eq!(intype_to_type_name(TDH_INTYPE_GUID), "guid");
        assert_eq!(intype_to_type_name(TDH_INTYPE_UNICODESTRING), "wstring");
        assert_eq!(intype_to_type_name(TDH_INTYPE_ANSISTRING), "string");
        assert_eq!(intype_to_type_name(TDH_INTYPE_BINARY), "binary");
        assert_eq!(intype_to_type_name(999), "unsupported");
    }

    /// `TDH_INTYPE_BOOLEAN` is a Win32 `BOOL`, a 32-bit value
    /// (TraceLogging `bool32`).  Mapping it as `u8` (its previous
    /// behaviour) would mis-size every subsequent field in the same
    /// event.  TraceLogging encodes 1-byte booleans as
    /// `TDH_INTYPE_UINT8` with `OutType::Boolean` (`bool8`), which is
    /// covered by the `u8` case in `type_name_scalars`.
    #[test]
    fn type_name_boolean_is_u32() {
        assert_eq!(intype_to_type_name(TDH_INTYPE_BOOLEAN), "u32");
        let (name, loc, size) = intype_to_field_info(TDH_INTYPE_BOOLEAN, false);
        assert_eq!(name, "u32");
        assert_eq!(loc, LocationType::Static);
        assert_eq!(size, 4);
    }

    /// Verify that the extended TDH_INTYPE values 300-305 are all
    /// recognised as string types.  Per the windows-sys 0.59 constants,
    /// odd values (301, 303, 305) are ANSI and even values (300, 302,
    /// 304) are UTF-16.
    #[test]
    fn type_name_extended_strings() {
        // Counted string variants (2-byte length prefix)
        assert_eq!(intype_to_type_name(TDH_INTYPE_COUNTEDSTRING), "counted_wstring");
        assert_eq!(intype_to_type_name(TDH_INTYPE_COUNTEDANSISTRING), "counted_string");
        // Manifest-range counted strings (22/23) share the same on-wire
        // layout as the WBEM range (300/301) and map identically.
        assert_eq!(intype_to_type_name(TDH_INTYPE_MANIFEST_COUNTEDSTRING), "counted_wstring");
        assert_eq!(intype_to_type_name(TDH_INTYPE_MANIFEST_COUNTEDANSISTRING), "counted_string");
        // The LocationType is what actually drives decoding: both manifest
        // and WBEM counted strings must resolve to a 2-byte length-prefixed
        // array so the length prefix is consumed and following fields keep
        // their offsets.
        assert_eq!(
            intype_to_field_info(TDH_INTYPE_MANIFEST_COUNTEDSTRING, false),
            ("counted_wstring", LocationType::StaticLenPrefixArray, 0),
        );
        assert_eq!(
            intype_to_field_info(TDH_INTYPE_MANIFEST_COUNTEDANSISTRING, false),
            ("counted_string", LocationType::StaticLenPrefixArray, 0),
        );
        assert_eq!(
            intype_to_field_info(TDH_INTYPE_COUNTEDSTRING, false),
            ("counted_wstring", LocationType::StaticLenPrefixArray, 0),
        );
        // Reversed-counted → null-scan fallback
        assert_eq!(intype_to_type_name(TDH_INTYPE_REVERSEDCOUNTEDSTRING), "wstring");
        assert_eq!(intype_to_type_name(TDH_INTYPE_REVERSEDCOUNTEDANSISTRING), "string");
        // Non-null-terminated → null-scan fallback
        assert_eq!(intype_to_type_name(TDH_INTYPE_NONNULLTERMINATEDSTRING), "wstring");
        assert_eq!(intype_to_type_name(TDH_INTYPE_NONNULLTERMINATEDANSISTRING), "string");
    }

    #[test]
    fn read_utf16_at_basic() {
        let buf: Vec<u8> = vec![0xFF, 0xFF, b'A', 0, b'B', 0, 0, 0];
        assert_eq!(read_utf16_at(&buf, 2), "AB");
    }

    #[test]
    fn read_utf16_at_zero_offset() {
        assert_eq!(read_utf16_at(&[0x41, 0x00, 0x00, 0x00], 0), "");
    }

    #[test]
    fn read_utf16_at_out_of_bounds() {
        assert_eq!(read_utf16_at(&[0x41, 0x00], 100), "");
    }

    fn test_property(in_type: i32) -> EVENT_PROPERTY_INFO {
        let mut prop: EVENT_PROPERTY_INFO = unsafe { std::mem::zeroed() };
        prop.Anonymous1.nonStructType.InType = in_type as u16;
        prop.Anonymous2.count = 1;
        prop
    }

    fn test_struct_property(start: u16, members: u16) -> EVENT_PROPERTY_INFO {
        let mut prop: EVENT_PROPERTY_INFO = unsafe { std::mem::zeroed() };
        prop.Flags = PROPERTY_STRUCT;
        prop.Anonymous1.structType.StructStartIndex = start;
        prop.Anonymous1.structType.NumOfStructMembers = members;
        prop.Anonymous2.count = 1;
        prop
    }

    fn test_property_schema(
        properties: &[EVENT_PROPERTY_INFO],
        top_level_count: usize,
    ) -> CachedSchema {
        let props_offset = std::mem::size_of::<TRACE_EVENT_INFO>()
            - std::mem::size_of::<EVENT_PROPERTY_INFO>();
        let mut buf = AlignedTeiBuf::new();
        buf.len = (props_offset + std::mem::size_of_val(properties))
            .max(std::mem::size_of::<TRACE_EVENT_INFO>());
        buf.ensure_capacity(buf.len);
        // SAFETY: The zero-initialized buffer is aligned and sized for the
        // header and the entire property array, not just its first element.
        unsafe {
            let tei = buf.as_mut_ptr();
            (*tei).PropertyCount = properties.len() as u32;
            (*tei).TopLevelPropertyCount = top_level_count as u32;
            std::ptr::copy_nonoverlapping(
                properties.as_ptr(),
                std::ptr::addr_of_mut!((*tei).EventPropertyInfoArray)
                    .cast::<EVENT_PROPERTY_INFO>(),
                properties.len(),
            );
        }
        build_cached_schema(buf.as_bytes(), false).expect("valid property schema")
    }

    fn assert_unresolvable_suffix(
        format: &EventFormat,
        data: &[u8],
        prefix: &[&[u8]],
    ) {
        assert!(format.fields().len() > prefix.len());
        for (index, (field, bytes)) in format.fields_with_data(data).enumerate() {
            let reader = format.try_get_field_data_closure(&field.name);
            if let Some(expected) = prefix.get(index) {
                assert_eq!(bytes, *expected, "iterator: {}", field.name);
                assert_eq!(
                    reader.expect("readable prefix")(data), *expected,
                    "closure: {}", field.name,
                );
                continue;
            }

            assert!(bytes.is_empty(), "iterator must not guess {}", field.name);
            assert_eq!(field.location, LocationType::Static, "{}", field.name);
            assert_eq!(field.size, 0, "{}", field.name);
            let field_ref = format.get_field_ref(&field.name).expect("field metadata");
            assert!(
                format.get_data(field_ref, data).is_empty(),
                "direct access must not guess {}", field.name,
            );
            assert!(format.try_get_u32(field_ref, data).is_none());
            assert!(format.get_u32(field_ref, data).is_err());
            if index == prefix.len() {
                assert_eq!(field.type_name, "unsupported");
                assert!(reader.expect("array placeholder")(data).is_empty());
            } else {
                assert!(reader.is_none(), "closure must not guess {}", field.name);
                assert!(format.try_get_field_write_closure(&field.name).is_none());
            }
        }
    }

    #[test]
    fn cached_schema_unsupported_parameter_count_arrays() {
        for is_struct in [false, true] {
            for count_index in [0u16, 1, 2] {
                let mut properties: Vec<_> = (0..5)
                    .map(|_| test_property(TDH_INTYPE_UINT32)).collect();
                if is_struct {
                    properties[3] = test_struct_property(5, 2);
                    properties.extend([
                        test_property(TDH_INTYPE_UINT32),
                        test_property(TDH_INTYPE_UINT32),
                    ]);
                }
                properties[3].Flags |= PROPERTY_PARAM_COUNT;
                properties[3].Anonymous2.countPropertyIndex = count_index;
                let schema = test_property_schema(&properties, 5);
                assert_eq!(schema.format.fields().len(), 5);
                assert_eq!(schema.format.fields()[4].type_name, "u32");

                for count in [0u32, 1, 3] {
                    let mut prefix = [0x1122_3344, 0x5566_7788, 0x99AA_BBCC];
                    prefix[count_index as usize] = count;
                    let mut data: Vec<u8> = prefix.into_iter()
                        .flat_map(u32::to_le_bytes).collect();
                    let words = count * if is_struct { 2 } else { 1 };
                    data.extend((0..words).flat_map(|i| (0xAABB_CC00 + i).to_le_bytes()));
                    data.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
                    assert_unresolvable_suffix(
                        &schema.format, &data, &[&data[0..4], &data[4..8], &data[8..12]],
                    );
                }
            }
        }
    }

    #[test]
    fn cached_schema_unsupported_fixed_count_arrays() {
        for is_struct in [false, true] {
            for (flags, count) in [
                (0, 0u16),
                (0, 3),
                (PROPERTY_PARAM_FIXED_COUNT, 0),
                (PROPERTY_PARAM_FIXED_COUNT, 1),
                (PROPERTY_PARAM_FIXED_COUNT, 3),
            ] {
                let mut properties: Vec<_> = (0..5)
                    .map(|_| test_property(TDH_INTYPE_UINT32)).collect();
                if is_struct {
                    properties[3] = test_struct_property(5, 2);
                    properties.extend([
                        test_property(TDH_INTYPE_UINT32),
                        test_property(TDH_INTYPE_UINT32),
                    ]);
                }
                properties[3].Flags |= flags;
                properties[3].Anonymous2.count = count;
                let schema = test_property_schema(&properties, 5);
                assert_eq!(schema.format.fields().len(), 5);
                assert_eq!(schema.format.fields()[4].type_name, "u32");

                let mut data: Vec<u8> = [11u32, 22, 33].into_iter()
                    .flat_map(u32::to_le_bytes).collect();
                let words = u32::from(count) * if is_struct { 2 } else { 1 };
                data.extend((0..words).flat_map(|i| (0xAABB_CC00 + i).to_le_bytes()));
                data.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
                assert_unresolvable_suffix(
                    &schema.format, &data, &[&data[0..4], &data[4..8], &data[8..12]],
                );
            }
        }
    }

    #[test]
    fn cached_schema_unsupported_nested_array_suffix() {
        let mut properties = [
            test_property(TDH_INTYPE_UINT32),
            test_struct_property(3, 3),
            test_struct_property(8, 2),
            test_property(TDH_INTYPE_UINT32),
            test_struct_property(6, 2),
            test_property(TDH_INTYPE_UINT32),
            test_property(TDH_INTYPE_UINT32),
            test_property(TDH_INTYPE_ANSISTRING),
            test_property(TDH_INTYPE_UINT32),
            test_property(TDH_INTYPE_UNICODESTRING),
        ];
        properties[6].Anonymous2.count = 3;
        let schema = test_property_schema(&properties, 3);
        let names: Vec<_> = schema.format.fields().iter()
            .map(|field| field.name.as_str()).collect();
        assert_eq!(names, [
            "field0", "field1.field3", "field1.field4.field6",
            "field1.field4.field7", "field1.field5", "field2.field8", "field2.field9",
        ]);
        assert_eq!(schema.format.fields()[3].type_name, "string");
        assert_eq!(schema.format.fields()[6].type_name, "wstring");
        let mut data: Vec<u8> = [11u32, 22, 0x4141_4141, 0x4242_4242, 0x4343_4343]
            .into_iter().flat_map(u32::to_le_bytes).collect();
        data.extend_from_slice(b"actual-text\0");
        data.extend([33u32, 44].into_iter().flat_map(u32::to_le_bytes));
        data.extend("actual-wide\0".encode_utf16().flat_map(u16::to_le_bytes));
        assert_unresolvable_suffix(&schema.format, &data, &[&data[0..4], &data[4..8]]);
    }

    #[test]
    fn cached_schema_unsupported_array_after_variable_prefix() {
        let mut properties = [
            test_property(TDH_INTYPE_ANSISTRING),
            test_property(TDH_INTYPE_UINT32),
            test_property(TDH_INTYPE_ANSISTRING),
            test_property(TDH_INTYPE_UNICODESTRING),
        ];
        properties[1].Anonymous2.count = 3;
        let schema = test_property_schema(&properties, 4);
        assert_eq!(schema.format.fields().len(), 4);
        let mut data = b"prefix\0".to_vec();
        data.extend([0x4141_4141u32, 0x4242_4242, 0x4343_4343]
            .into_iter().flat_map(u32::to_le_bytes));
        data.extend_from_slice(b"actual-text\0");
        data.extend("actual-wide\0".encode_utf16().flat_map(u16::to_le_bytes));
        assert_unresolvable_suffix(&schema.format, &data, &[b"prefix"]);
        let mut output = String::new();
        schema.format.get_write_closure()(&mut output, &data);
        assert_eq!(output, "field0=prefix field1=");
    }

    #[test]
    fn cached_schema_scalar_struct_count_one() {
        let properties = [
            test_property(TDH_INTYPE_UINT32),
            test_struct_property(3, 2),
            test_property(TDH_INTYPE_UINT32),
            test_property(TDH_INTYPE_UINT32),
            test_property(TDH_INTYPE_UINT32),
        ];
        let schema = test_property_schema(&properties, 3);
        let values = [11u32, 22, 33, 44];
        let data: Vec<u8> = values.into_iter().flat_map(u32::to_le_bytes).collect();
        let names: Vec<_> = schema.format.fields().iter()
            .map(|field| field.name.as_str()).collect();
        assert_eq!(names, ["field0", "field1.field3", "field1.field4", "field2"]);
        for (index, (field, bytes)) in schema.format.fields_with_data(&data).enumerate() {
            assert_eq!(field.offset, index * 4);
            assert_eq!(field.size, 4);
            assert_eq!(bytes, values[index].to_le_bytes());
            let mut reader = schema.format.try_get_field_data_closure(&field.name)
                .expect("scalar field");
            assert_eq!(reader(&data), values[index].to_le_bytes());
            let field_ref = schema.format.get_field_ref(&field.name).unwrap();
            assert_eq!(schema.format.get_u32(field_ref, &data).unwrap(), values[index]);
        }
    }

    /// Scenario: TDH returns a provider name in a zero-property schema.
    /// Guarantees: The schema owns the decoded UTF-16 name independently of
    /// the reusable TDH buffer for manifest events, while TraceLogging names
    /// remain record-borrowed.
    #[test]
    fn cached_schema_extracts_provider_name() {
        let mut tei: TRACE_EVENT_INFO = unsafe { std::mem::zeroed() };
        tei.ProviderNameOffset = std::mem::size_of::<TRACE_EVENT_INFO>() as u32;
        let mut buf = AlignedTeiBuf::new();
        let name = "Provider.\u{2603}";
        let name_bytes: Vec<u8> = name.encode_utf16().chain(Some(0))
            .flat_map(u16::to_le_bytes).collect();
        buf.len = std::mem::size_of::<TRACE_EVENT_INFO>() + name_bytes.len();
        buf.ensure_capacity(buf.len);
        // SAFETY: The buffer is aligned for TRACE_EVENT_INFO and sized above.
        unsafe {
            buf.as_mut_ptr().write(tei);
            std::ptr::copy_nonoverlapping(
                name_bytes.as_ptr(),
                (buf.as_mut_ptr() as *mut u8).add(std::mem::size_of::<TRACE_EVENT_INFO>()),
                name_bytes.len(),
            );
        }
        // SAFETY: The initialized TDH buffer is aligned and sized above.
        unsafe { (*buf.as_mut_ptr()).DecodingSource = DecodingSourceTlg; }
        let schema = build_cached_schema(buf.as_bytes(), false).expect("valid schema");
        assert_eq!(schema.provider_name, None);

        // SAFETY: The initialized TDH buffer is aligned and sized above.
        unsafe { (*buf.as_mut_ptr()).DecodingSource = DecodingSourceXMLFile; }
        let schema = build_cached_schema(buf.as_bytes(), false).expect("valid schema");
        assert_eq!(schema.provider_name.as_deref(), Some(name));
        buf.ensure_capacity(8192);
        assert_eq!(schema.provider_name.as_deref(), Some(name));
    }

    /// Scenario: Optional provider metadata is missing, empty, outside the
    /// buffer, misaligned, unterminated, or contains invalid UTF-16.
    /// Guarantees: No malformed or absent metadata is exposed as a name.
    #[test]
    fn provider_name_metadata_unavailable_or_malformed() {
        let header_size = std::mem::size_of::<TRACE_EVENT_INFO>();
        let mut tei: TRACE_EVENT_INFO = unsafe { std::mem::zeroed() };
        let mut buf = vec![0u8; header_size + 4];
        for offset in [0, 2, header_size + 1, buf.len(), u32::MAX as usize] {
            tei.ProviderNameOffset = offset as u32;
            assert_eq!(read_provider_name(&buf, &tei), None);
        }
        tei.ProviderNameOffset = header_size as u32;
        assert_eq!(read_provider_name(&buf, &tei), None, "empty name");
        buf[header_size..].copy_from_slice(&[b'A', 0, b'B', 0]);
        assert_eq!(read_provider_name(&buf, &tei), None, "unterminated name");
        buf[header_size..].copy_from_slice(&[0x00, 0xD8, 0, 0]);
        assert_eq!(read_provider_name(&buf, &tei), None, "unpaired surrogate");
    }

    /// Scenario: Two providers emit identical TraceLogging event schemas.
    /// Guarantees: Provider names are borrowed from each record while the
    /// schema and its ID remain shared based on the inline schema bytes.
    #[test]
    fn tdh_decode_provider_names_are_borrowed_per_record() {
        let schema_a = build_tl_schema("ProviderA", "SameEvent", &[("X", TL_UINT32)]);
        let schema_b = build_tl_schema("ProviderB", "SameEvent", &[("X", TL_UINT32)]);
        let (prov_a, evt_a) = split_tl_schema(&schema_a);
        let (prov_b, evt_b) = split_tl_schema(&schema_b);
        assert_eq!(evt_a, evt_b);
        let user_data = 1u32.to_le_bytes();
        let mut ext_a = unsafe { std::mem::zeroed() };
        let mut ext_b = unsafe { std::mem::zeroed() };
        let mut record_a = build_test_record(prov_a, evt_a, &mut ext_a, &user_data);
        let mut record_b = build_test_record(prov_b, evt_b, &mut ext_b, &user_data);
        record_a.EventHeader.ProviderId.data1 = 1;
        record_b.EventHeader.ProviderId.data1 = 2;
        let mut decoder = TdhDecoder::new();
        let first = decoder.decode(&record_a).expect("decode A");
        assert_eq!(first.provider_name, Some("ProviderA"));
        let first_id = first.schema_id;
        let second = decoder.decode(&record_b).expect("decode B");
        assert_eq!(second.provider_name, Some("ProviderB"));
        assert_eq!(second.schema_id, first_id);
        assert_eq!(decoder.cache.schemas.len(), 1);

        // The name is not retained in the TraceLogging cache.
        record_a = build_test_record(&[], evt_a, &mut ext_a, &user_data);
        record_a.EventHeader.ProviderId.data1 = 1;
        let cached = decoder.decode(&record_a).expect("cached A");
        assert_eq!(cached.schema_id, first_id);
        assert_eq!(cached.provider_name, None);
        assert_eq!(decoder.cache.schemas.len(), 1);
    }

    /// Scenario: Provider traits are absent or malformed.
    /// Guarantees: Invalid metadata is ignored without affecting decoding.
    #[test]
    fn provider_name_traits_unavailable_or_malformed() {
        let record: EVENT_RECORD = unsafe { std::mem::zeroed() };
        assert_eq!(provider_name_from_traits(&record), None);

        for data in [
            &[][..],
            &[2, 0][..],
            &[9, 0, b'A', 0][..],
            &[4, 0, b'A', b'B'][..],
            &[3, 0, 0][..],
            &[5, 0, 0xFF, 0, 0][..],
        ] {
            let mut item: EVENT_HEADER_EXTENDED_DATA_ITEM = unsafe { std::mem::zeroed() };
            item.ExtType = EVENT_HEADER_EXT_TYPE_PROV_TRAITS as u16;
            item.DataSize = data.len() as u16;
            item.DataPtr = data.as_ptr() as u64;
            let mut record: EVENT_RECORD = unsafe { std::mem::zeroed() };
            record.ExtendedDataCount = 1;
            record.ExtendedData = &mut item;
            assert_eq!(provider_name_from_traits(&record), None);
        }

        let data = [6, 0, b'A', b'B', 0, 0xFF];
        let mut item: EVENT_HEADER_EXTENDED_DATA_ITEM = unsafe { std::mem::zeroed() };
        item.ExtType = EVENT_HEADER_EXT_TYPE_PROV_TRAITS as u16;
        item.DataSize = data.len() as u16;
        item.DataPtr = data.as_ptr() as u64;
        let mut record: EVENT_RECORD = unsafe { std::mem::zeroed() };
        record.ExtendedDataCount = 1;
        record.ExtendedData = &mut item;
        assert_eq!(provider_name_from_traits(&record), Some("AB"));
    }

    /// Scenario: A cached manifest schema has a TDH provider-name fallback.
    /// Guarantees: Valid provider traits take precedence, and the cached name
    /// is used when traits are absent.
    #[test]
    fn tdh_decode_manifest_provider_name_prefers_traits() {
        let traits = [
            16, 0, b'T', b'r', b'a', b'i', b't', b'P', b'r', b'o', b'v', b'i', b'd', b'e',
            b'r', 0,
        ];
        let mut item: EVENT_HEADER_EXTENDED_DATA_ITEM = unsafe { std::mem::zeroed() };
        item.ExtType = EVENT_HEADER_EXT_TYPE_PROV_TRAITS as u16;
        item.DataSize = traits.len() as u16;
        item.DataPtr = traits.as_ptr() as u64;
        let mut record: EVENT_RECORD = unsafe { std::mem::zeroed() };
        record.ExtendedDataCount = 1;
        record.ExtendedData = &mut item;
        let key = ManifestEventKey {
            provider: record.provider_guid(),
            id: 0,
            version: 0,
        };
        let mut decoder = TdhDecoder::new();
        decoder.cache.insert(SchemaSource::Manifest(key), false, CachedSchema {
            event_name: String::new(),
            provider_name: Some("ManifestProvider".to_string()),
            format: Arc::new(EventFormat::new()),
            schema_id: SchemaId(7),
            source: SchemaSourceKind::RegisteredManifest,
        });

        let result = decoder.decode(&record).expect("cached decode succeeds");
        assert_eq!(result.provider_name, Some("TraitProvider"));
        assert_eq!(result.schema_id, SchemaId(7));

        record.ExtendedDataCount = 0;
        record.ExtendedData = std::ptr::null_mut();
        let result = decoder.decode(&record).expect("cached decode succeeds");
        assert_eq!(result.provider_name, Some("ManifestProvider"));
        assert_eq!(result.schema_id, SchemaId(7));
    }

    // ── End-to-end TDH integration tests ────────────────────────────

    /// TL InType constants (same as TDH_INTYPE_* values).
    const TL_UINT32: u8 = 8;
    const TL_UINT64: u8 = 10;
    const TL_DOUBLE: u8 = 12;
    const TL_ANSISTRING: u8 = 2;
    const TL_UNICODESTRING: u8 = 1;

    /// Builds a TraceLogging schema metadata blob.
    fn build_tl_schema(
        provider_name: &str,
        event_name: &str,
        fields: &[(&str, u8)],
    ) -> Vec<u8> {
        let mut blob = Vec::new();
        let prov_size = 2u16 + provider_name.len() as u16 + 1;
        blob.extend_from_slice(&prov_size.to_le_bytes());
        blob.extend_from_slice(provider_name.as_bytes());
        blob.push(0);
        let mut event_body_len: usize = 1 + event_name.len() + 1;
        for (name, _) in fields {
            event_body_len += name.len() + 1 + 1;
        }
        let event_size = 2u16 + event_body_len as u16;
        blob.extend_from_slice(&event_size.to_le_bytes());
        blob.push(0);
        blob.extend_from_slice(event_name.as_bytes());
        blob.push(0);
        for (name, intype) in fields {
            blob.extend_from_slice(name.as_bytes());
            blob.push(0);
            blob.push(*intype);
        }
        blob
    }

    fn build_test_record(
        prov_blob: &[u8],
        event_blob: &[u8],
        ext_items: &mut [EVENT_HEADER_EXTENDED_DATA_ITEM; 2],
        user_data: &[u8],
    ) -> EVENT_RECORD {
        ext_items[0] = unsafe { std::mem::zeroed() };
        ext_items[0].ExtType = EVENT_HEADER_EXT_TYPE_PROV_TRAITS as u16;
        ext_items[0].DataSize = prov_blob.len() as u16;
        ext_items[0].DataPtr = prov_blob.as_ptr() as u64;
        ext_items[1] = unsafe { std::mem::zeroed() };
        ext_items[1].ExtType = EVENT_HEADER_EXT_TYPE_EVENT_SCHEMA_TL as u16;
        ext_items[1].DataSize = event_blob.len() as u16;
        ext_items[1].DataPtr = event_blob.as_ptr() as u64;
        let mut record: EVENT_RECORD = unsafe { std::mem::zeroed() };
        record.ExtendedDataCount = 2;
        record.ExtendedData = ext_items.as_mut_ptr();
        record.UserData = user_data.as_ptr() as *mut std::ffi::c_void;
        record.UserDataLength = user_data.len() as u16;
        record
    }

    fn split_tl_schema(blob: &[u8]) -> (&[u8], &[u8]) {
        let prov_size = u16::from_le_bytes([blob[0], blob[1]]) as usize;
        (&blob[..prov_size], &blob[prov_size..])
    }

    #[test]
    fn tdh_buffer_reuses_storage_across_schema_misses() {
        let mut buf = AlignedTeiBuf::new();
        // The last schema fits the retained storage, but not the preceding schema's used length.
        for (name, expected_calls) in [("First", 2), ("LargerSchemaName", 2), ("A", 1), ("Medium", 1)] {
            let blob = build_tl_schema("TestProvider", name, &[("Value", TL_UINT32)]);
            let (prov, evt) = split_tl_schema(&blob);
            let mut items = unsafe { std::mem::zeroed() };
            let data = 42u32.to_le_bytes();
            let record = build_test_record(prov, evt, &mut items, &data);
            let mut calls = 0;
            let mut used = 0;
            buf.fill(|ptr, size| {
                calls += 1;
                let status = unsafe { TdhGetEventInformation(&record, 0, core::ptr::null(), ptr, size) };
                used = *size;
                status
            }).unwrap();
            assert_eq!(calls, expected_calls, "{name}");
            assert_eq!(buf.as_bytes().len(), used as usize);
            let schema = build_cached_schema(buf.as_bytes(), false).unwrap();
            assert_eq!(schema.event_name, name);
            assert_eq!(schema.format.fields()[0].name, "Value");
        }
    }

    #[test]
    fn tdh_buffer_propagates_lookup_errors_after_growth() {
        use windows_sys::Win32::Foundation::ERROR_INVALID_PARAMETER;
        for code in [ERROR_NOT_FOUND, ERROR_INVALID_PARAMETER] {
            let mut buf = AlignedTeiBuf::new();
            let error = buf.fill(|ptr, size| {
                if ptr.is_null() {
                    *size = 128;
                    ERROR_INSUFFICIENT_BUFFER
                } else {
                    code
                }
            }).unwrap_err();
            if code == ERROR_NOT_FOUND {
                assert!(matches!(error, TdhDecodeError::NotFound));
            } else {
                assert!(matches!(error, TdhDecodeError::Win32(status) if status == code));
            }
            assert!(buf.as_bytes().is_empty());
        }
    }

    #[test]
    fn tdh_decode_single_u32() {
        let schema = build_tl_schema("TestProvider", "SingleU32", &[
            ("ProcessId", TL_UINT32),
        ]);
        let (prov, evt) = split_tl_schema(&schema);
        let user_data: Vec<u8> = 42u32.to_le_bytes().to_vec();
        let mut ext_items: [EVENT_HEADER_EXTENDED_DATA_ITEM; 2] = unsafe { std::mem::zeroed() };
        let record = build_test_record(prov, evt, &mut ext_items, &user_data);

        let mut decoder = TdhDecoder::new();
        let result = decoder.decode(&record).expect("decode should succeed");
        let _schema_id = result.schema_id;

        let fields = result.event_data.format().fields();
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].size, 4);
        assert_eq!(fields[0].offset, 0);
        assert_eq!(fields[0].location, LocationType::Static);
    }

    #[test]
    fn tdh_decode_multiple_scalars() {
        let schema = build_tl_schema("TestProvider", "MultiScalar", &[
            ("Code", TL_UINT32),
            ("Value", TL_DOUBLE),
            ("Count", TL_UINT64),
        ]);
        let mut user_data = Vec::new();
        user_data.extend_from_slice(&100u32.to_le_bytes());
        user_data.extend_from_slice(&3.14f64.to_le_bytes());
        user_data.extend_from_slice(&999u64.to_le_bytes());

        let (prov, evt) = split_tl_schema(&schema);
        let mut ext_items: [EVENT_HEADER_EXTENDED_DATA_ITEM; 2] = unsafe { std::mem::zeroed() };
        let record = build_test_record(prov, evt, &mut ext_items, &user_data);

        let mut decoder = TdhDecoder::new();
        let result = decoder.decode(&record).expect("decode should succeed");
        let event_data = &result.event_data;

        let fields = event_data.format().fields();
        assert_eq!(fields.len(), 3);
        assert_eq!(fields[0].name, "Code");
        assert_eq!(fields[0].offset, 0);
        assert_eq!(fields[0].size, 4);
        assert_eq!(fields[1].name, "Value");
        assert_eq!(fields[1].offset, 4);
        assert_eq!(fields[1].size, 8);
        assert_eq!(fields[2].name, "Count");
        assert_eq!(fields[2].offset, 12);
        assert_eq!(fields[2].size, 8);
    }

    #[test]
    fn tdh_decode_array_suffix_unresolvable() {
        let schema = build_tl_schema("TestProvider", "ArraySuffix", &[
            ("Prefix", TL_UINT32),
            ("Values", TL_UINT32 | tracelogging::InType::VariableCountFlag),
            ("Tail", TL_ANSISTRING),
            ("WideTail", TL_UNICODESTRING),
        ]);
        let (prov, evt) = split_tl_schema(&schema);
        for counts in [[0u16, 1, 3], [1, 3, 0], [3, 0, 1]] {
            let mut decoder = TdhDecoder::new();
            let mut schema_id = None;
            for count in counts {
                let prefix = 0x1122_3344u32.to_le_bytes();
                let mut data = prefix.to_vec();
                data.extend_from_slice(&count.to_le_bytes());
                data.extend((0..u32::from(count))
                    .flat_map(|i| (0x4141_4141 + i).to_le_bytes()));
                data.extend_from_slice(b"actual-text\0");
                data.extend("actual-wide\0".encode_utf16().flat_map(u16::to_le_bytes));
                let mut ext_items = unsafe { std::mem::zeroed() };
                let record = build_test_record(prov, evt, &mut ext_items, &data);
                let decoded = decoder.decode(&record).expect("partially decoded event");
                assert_eq!(decoded.schema_id, *schema_id.get_or_insert(decoded.schema_id));
                let format = decoded.event_data.format();
                let names: Vec<_> = format.fields().iter()
                    .map(|field| field.name.as_str()).collect();
                assert_eq!(names, ["Prefix", "Values.Count", "Values", "Tail", "WideTail"]);
                assert_unresolvable_suffix(format, &data, &[&prefix, &data[4..6]]);
            }
        }
    }

    #[test]
    fn tdh_decode_with_ansi_string() {
        let schema = build_tl_schema("TestProvider", "WithString", &[
            ("Id", TL_UINT32),
            ("Message", TL_ANSISTRING),
            ("Flags", TL_UINT32),
        ]);
        let mut user_data = Vec::new();
        user_data.extend_from_slice(&7u32.to_le_bytes());
        user_data.extend_from_slice(b"Hello\0");
        user_data.extend_from_slice(&0xFFu32.to_le_bytes());

        let (prov, evt) = split_tl_schema(&schema);
        let mut ext_items: [EVENT_HEADER_EXTENDED_DATA_ITEM; 2] = unsafe { std::mem::zeroed() };
        let record = build_test_record(prov, evt, &mut ext_items, &user_data);

        let mut decoder = TdhDecoder::new();
        let result = decoder.decode(&record).expect("decode should succeed");
        let event_data = &result.event_data;

        let fields = event_data.format().fields();
        assert_eq!(fields.len(), 3);
        assert_eq!(fields[0].name, "Id");
        assert_eq!(fields[0].offset, 0);
        assert_eq!(fields[0].size, 4);
        assert_eq!(fields[0].location, LocationType::Static);
        // Message: variable-length string with size = 0
        assert_eq!(fields[1].name, "Message");
        assert_eq!(fields[1].offset, 4);
        assert_eq!(fields[1].size, 0);
        assert_eq!(fields[1].location, LocationType::StaticString);
        // Flags: after a variable field, offset = 0
        assert_eq!(fields[2].name, "Flags");
        assert_eq!(fields[2].offset, 0);
        assert_eq!(fields[2].size, 4);

        // Verify the framework's lazy resolution works: read the Message
        // field using try_get_field_data_closure.
        let format = event_data.format();
        let mut msg_closure = format.try_get_field_data_closure("Message")
            .expect("should produce closure for Message");
        let msg_bytes = msg_closure(event_data.event_data());
        assert_eq!(msg_bytes, b"Hello");

        // Read the Flags field (after the variable string)
        let mut flags_closure = format.try_get_field_data_closure("Flags")
            .expect("should produce closure for Flags");
        let flags_bytes = flags_closure(event_data.event_data());
        assert_eq!(flags_bytes, &0xFFu32.to_le_bytes());
    }

    #[test]
    fn tdh_decode_with_unicode_string() {
        let schema = build_tl_schema("TestProvider", "WithWString", &[
            ("Name", TL_UNICODESTRING),
            ("Code", TL_UINT32),
        ]);
        let mut user_data = Vec::new();
        user_data.extend_from_slice(&[b'A', 0, b'B', 0, 0, 0]); // "AB\0" UTF-16LE
        user_data.extend_from_slice(&42u32.to_le_bytes());

        let (prov, evt) = split_tl_schema(&schema);
        let mut ext_items: [EVENT_HEADER_EXTENDED_DATA_ITEM; 2] = unsafe { std::mem::zeroed() };
        let record = build_test_record(prov, evt, &mut ext_items, &user_data);

        let mut decoder = TdhDecoder::new();
        let result = decoder.decode(&record).expect("decode should succeed");
        let event_data = &result.event_data;

        let fields = event_data.format().fields();
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[0].name, "Name");
        assert_eq!(fields[0].size, 0); // variable
        assert_eq!(fields[0].location, LocationType::StaticUTF16String);
        assert_eq!(fields[1].name, "Code");
        assert_eq!(fields[1].offset, 0); // after variable field

        // Verify lazy resolution
        let format = event_data.format();
        let mut name_closure = format.try_get_field_data_closure("Name")
            .expect("should produce closure for Name");
        let name_bytes = name_closure(event_data.event_data());
        // StaticUTF16String returns bytes up to (not including) the null
        assert_eq!(name_bytes, &[b'A', 0, b'B', 0]);
    }

    #[test]
    fn tdh_decode_event_name() {
        let schema = build_tl_schema("MyProvider", "ImportantEvent", &[
            ("X", TL_UINT32),
        ]);
        let (prov, evt) = split_tl_schema(&schema);
        let user_data = 1u32.to_le_bytes();
        let mut ext_items: [EVENT_HEADER_EXTENDED_DATA_ITEM; 2] = unsafe { std::mem::zeroed() };
        let record = build_test_record(prov, evt, &mut ext_items, &user_data);

        let mut decoder = TdhDecoder::new();
        let result = decoder.decode(&record).expect("decode should succeed");
        assert_eq!(result.event_name, Some("ImportantEvent"));
    }

    #[test]
    fn tdh_decode_schema_cache_reuse() {
        let schema = build_tl_schema("TestProvider", "Cached", &[
            ("Val", TL_UINT32),
        ]);
        let (prov, evt) = split_tl_schema(&schema);

        let user_data_1 = 111u32.to_le_bytes();
        let mut ext_items_1: [EVENT_HEADER_EXTENDED_DATA_ITEM; 2] = unsafe { std::mem::zeroed() };
        let record_1 = build_test_record(prov, evt, &mut ext_items_1, &user_data_1);

        let mut decoder = TdhDecoder::new();
        let r1 = decoder.decode(&record_1).expect("first decode");
        let id1 = r1.schema_id;
        assert_eq!(r1.event_data.format().fields()[0].size, 4);

        let user_data_2 = 222u32.to_le_bytes();
        let mut ext_items_2: [EVENT_HEADER_EXTENDED_DATA_ITEM; 2] = unsafe { std::mem::zeroed() };
        let record_2 = build_test_record(prov, evt, &mut ext_items_2, &user_data_2);
        let r2 = decoder.decode(&record_2).expect("second decode (cached)");
        assert_eq!(r2.schema_id, id1, "cache hit should return same SchemaId");
        assert_eq!(r2.event_data.format().fields()[0].size, 4);
    }

    #[test]
    fn tdh_decode_distinct_schemas_interleaved() {
        // Exercises the index -> schema mapping introduced by the append-only
        // `schemas` Vec.  With multiple distinct schemas cached, a bug that
        // mixed up indices (e.g. always returning the last-inserted schema)
        // would be caught here but not by the single-schema cache tests.
        let schema_a = build_tl_schema("ProviderA", "EventA", &[
            ("A", TL_UINT32),
        ]);
        let schema_b = build_tl_schema("ProviderB", "EventB", &[
            ("B1", TL_UINT32),
            ("B2", TL_UINT32),
        ]);
        let (prov_a, evt_a) = split_tl_schema(&schema_a);
        let (prov_b, evt_b) = split_tl_schema(&schema_b);

        let mut decoder = TdhDecoder::new();

        // First decode of each schema populates the cache with two entries.
        let ud_a = 1u32.to_le_bytes();
        let mut ext_a: [EVENT_HEADER_EXTENDED_DATA_ITEM; 2] = unsafe { std::mem::zeroed() };
        let rec_a = build_test_record(prov_a, evt_a, &mut ext_a, &ud_a);
        let ra = decoder.decode(&rec_a).expect("decode A");
        let id_a = ra.schema_id;
        assert_eq!(ra.event_name, Some("EventA"));
        assert_eq!(ra.event_data.format().fields().len(), 1);

        let ud_b = [3u32.to_le_bytes(), 4u32.to_le_bytes()].concat();
        let mut ext_b: [EVENT_HEADER_EXTENDED_DATA_ITEM; 2] = unsafe { std::mem::zeroed() };
        let rec_b = build_test_record(prov_b, evt_b, &mut ext_b, &ud_b);
        let rb = decoder.decode(&rec_b).expect("decode B");
        let id_b = rb.schema_id;
        assert_eq!(rb.event_name, Some("EventB"));
        assert_eq!(rb.event_data.format().fields().len(), 2);
        assert_ne!(id_a, id_b, "distinct schemas must get distinct SchemaIds");

        // Re-decode in reversed order: both are cache hits and each must read
        // back its own schema, not the other's.
        let mut ext_b2: [EVENT_HEADER_EXTENDED_DATA_ITEM; 2] = unsafe { std::mem::zeroed() };
        let rec_b2 = build_test_record(prov_b, evt_b, &mut ext_b2, &ud_b);
        let rb2 = decoder.decode(&rec_b2).expect("cache hit B");
        assert_eq!(rb2.schema_id, id_b, "B cache hit should map to B's schema");
        assert_eq!(rb2.event_name, Some("EventB"));
        assert_eq!(rb2.event_data.format().fields().len(), 2);

        let mut ext_a2: [EVENT_HEADER_EXTENDED_DATA_ITEM; 2] = unsafe { std::mem::zeroed() };
        let rec_a2 = build_test_record(prov_a, evt_a, &mut ext_a2, &ud_a);
        let ra2 = decoder.decode(&rec_a2).expect("cache hit A");
        assert_eq!(ra2.schema_id, id_a, "A cache hit should map to A's schema");
        assert_eq!(ra2.event_name, Some("EventA"));
        assert_eq!(ra2.event_data.format().fields().len(), 1);
    }

    #[test]
    fn tdh_decode_not_found_without_schema_tl() {
        // A non-classic EVENT_RECORD with no SCHEMA_TL item takes the
        // manifest path.  With a zeroed (unregistered) provider GUID,
        // TdhGetEventInformation returns ERROR_NOT_FOUND, which surfaces as
        // TdhDecodeError::NotFound — the public-API contract for events
        // whose schema can't be resolved on this machine.
        let mut record: EVENT_RECORD = unsafe { std::mem::zeroed() };
        record.ExtendedDataCount = 0;
        record.ExtendedData = std::ptr::null_mut();

        let mut decoder = TdhDecoder::new();
        match decoder.decode(&record) {
            Err(TdhDecodeError::NotFound) => {} // expected
            Err(other) => panic!("expected NotFound, got: {other}"),
            Ok(_) => panic!("expected NotFound error, but decode succeeded"),
        }
    }

    #[test]
    fn tdh_decode_pointer_width_cache_split() {
        // The same TL schema bytes under 32-bit and 64-bit headers
        // must produce two distinct cache entries because pointer
        // fields have different sizes (4 vs 8 bytes).
        let schema = build_tl_schema("TestProvider", "PtrEvent", &[
            ("Val", TL_UINT32),
        ]);
        let (prov, evt) = split_tl_schema(&schema);
        let user_data = 1u32.to_le_bytes();

        // 64-bit decode (default — flag not set)
        let mut ext_items_64: [EVENT_HEADER_EXTENDED_DATA_ITEM; 2] = unsafe { std::mem::zeroed() };
        let record_64 = build_test_record(prov, evt, &mut ext_items_64, &user_data);

        let mut decoder = TdhDecoder::new();
        let r64 = decoder.decode(&record_64).expect("64-bit decode");
        let id_64 = r64.schema_id;

        // 32-bit decode (set EVENT_HEADER_FLAG_32_BIT_HEADER)
        let mut ext_items_32: [EVENT_HEADER_EXTENDED_DATA_ITEM; 2] = unsafe { std::mem::zeroed() };
        let mut record_32 = build_test_record(prov, evt, &mut ext_items_32, &user_data);
        record_32.EventHeader.Flags |= EVENT_HEADER_FLAG_32_BIT_HEADER;

        let r32 = decoder.decode(&record_32).expect("32-bit decode");
        let id_32 = r32.schema_id;
        assert_ne!(id_64, id_32, "32-bit and 64-bit should get different SchemaIds");

        // Second 64-bit decode should return the same SchemaId
        let mut ext_items_64b: [EVENT_HEADER_EXTENDED_DATA_ITEM; 2] = unsafe { std::mem::zeroed() };
        let record_64b = build_test_record(prov, evt, &mut ext_items_64b, &user_data);
        let r64b = decoder.decode(&record_64b).expect("64-bit cache hit");
        assert_eq!(r64b.schema_id, id_64, "64-bit cache hit should return same ID");

        // Second 32-bit decode should return the same SchemaId
        let mut ext_items_32b: [EVENT_HEADER_EXTENDED_DATA_ITEM; 2] = unsafe { std::mem::zeroed() };
        let mut record_32b = build_test_record(prov, evt, &mut ext_items_32b, &user_data);
        record_32b.EventHeader.Flags |= EVENT_HEADER_FLAG_32_BIT_HEADER;
        let r32b = decoder.decode(&record_32b).expect("32-bit cache hit");
        assert_eq!(r32b.schema_id, id_32, "32-bit cache hit should return same ID");
    }

    // ── Manifest-path tests ─────────────────────────────────────────

    /// Classic (MOF/WBEM) events must be fast-rejected before any TDH call:
    /// their identity is a class GUID + Opcode, not `(Provider, Id, Version)`,
    /// and their `Id` is commonly 0, so routing them through the manifest
    /// cache would collapse distinct events onto one key.
    #[test]
    fn tdh_decode_classic_header_rejected_before_tdh() {
        let mut record: EVENT_RECORD = unsafe { std::mem::zeroed() };
        record.ExtendedDataCount = 0;
        record.ExtendedData = std::ptr::null_mut();
        record.EventHeader.Flags |= EVENT_HEADER_FLAG_CLASSIC_HEADER;

        let mut decoder = TdhDecoder::new();
        match decoder.decode(&record) {
            Err(TdhDecodeError::Unsupported) => {} // expected — rejected during source classification
            Err(other) => panic!("expected Unsupported for classic header, got: {other}"),
            Ok(_) => panic!("expected Unsupported error, but decode succeeded"),
        }
    }

    /// `read_event_name` must pick `EventNameOffset` for TraceLogging and
    /// `TaskNameOffset` for manifest events, selected by `DecodingSource`.
    #[test]
    fn read_event_name_selects_offset_by_decoding_source() {
        fn push_utf16(buf: &mut Vec<u8>, s: &str) {
            for u in s.encode_utf16() {
                buf.extend_from_slice(&u.to_le_bytes());
            }
            buf.extend_from_slice(&[0, 0]); // UTF-16 null terminator
        }

        // Layout: [TRACE_EVENT_INFO-sized header][EventName][TaskName].
        let mut buf = vec![0u8; std::mem::size_of::<TRACE_EVENT_INFO>()];
        let event_off = buf.len();
        push_utf16(&mut buf, "EventName");
        let task_off = buf.len();
        push_utf16(&mut buf, "TaskName");

        let mut tei: TRACE_EVENT_INFO = unsafe { std::mem::zeroed() };
        tei.TaskNameOffset = task_off as u32;
        // Writing a union field is safe; only reads are `unsafe`.
        tei.Anonymous1.EventNameOffset = event_off as u32;

        tei.DecodingSource = DecodingSourceTlg;
        assert_eq!(read_event_name(&buf, &tei), "EventName");

        tei.DecodingSource = DecodingSourceXMLFile;
        assert_eq!(read_event_name(&buf, &tei), "TaskName");
    }

    /// The manifest maps and the TraceLogging maps share one append-only
    /// arena but are indexed by different key types.  Verify that: entries
    /// never alias across sources, the 32-/64-bit split is honoured, and a
    /// duplicate manifest insert returns the existing index.
    #[test]
    fn manifest_cache_shared_arena_and_pointer_split() {
        let mk = |name: &str| CachedSchema {
            event_name: name.to_string(),
            provider_name: None,
            format: Arc::new(EventFormat::new()),
            schema_id: SchemaId(0),
            source: SchemaSourceKind::TraceLogging,
        };
        let key = ManifestEventKey {
            provider: Guid::from_u128(0x1122_3344_5566_7788_99AA_BBCC_DDEE_FF00),
            id: 5,
            version: 2,
        };

        let mut cache = SchemaCache::new();

        // 64-bit insert, then hit.
        let idx_a = cache.insert(SchemaSource::Manifest(key), false, mk("A"));
        assert_eq!(cache.index_of(&SchemaSource::Manifest(key), false), Some(idx_a));

        // The 32-bit map is a separate keyspace: same key misses there.
        assert_eq!(cache.index_of(&SchemaSource::Manifest(key), true), None);
        let idx_b = cache.insert(SchemaSource::Manifest(key), true, mk("B"));
        assert_ne!(idx_a, idx_b, "32-/64-bit split must yield distinct slots");

        // TraceLogging shares the arena but is indexed separately.
        let tl_idx = cache.insert(SchemaSource::TraceLogging(&[1, 2, 3]), false, mk("C"));
        assert_ne!(tl_idx, idx_a);
        assert_ne!(tl_idx, idx_b);
        assert_eq!(
            cache.index_of(&SchemaSource::TraceLogging(&[1, 2, 3]), false),
            Some(tl_idx)
        );

        // Each index reads back its own schema — no cross-source aliasing.
        assert_eq!(cache.get(idx_a).event_name, "A");
        assert_eq!(cache.get(idx_b).event_name, "B");
        assert_eq!(cache.get(tl_idx).event_name, "C");

        // A duplicate manifest insert returns the existing index and drops
        // the freshly built schema (no arena orphan).
        let before = cache.schemas.len();
        assert_eq!(
            cache.insert(SchemaSource::Manifest(key), false, mk("dup")),
            idx_a
        );
        assert_eq!(cache.schemas.len(), before, "duplicate must not grow arena");
        assert_eq!(cache.get(idx_a).event_name, "A", "original schema preserved");
    }

    /// The negative cache records permanently-unsupported manifest keys and
    /// is pointer-width independent (the decoding source doesn't depend on
    /// payload width).  Verify a marked key reports unsupported regardless of
    /// the `is_32bit` probe and that an unmarked key does not.
    #[test]
    fn manifest_unsupported_negative_cache() {
        let key = ManifestEventKey {
            provider: Guid::from_u128(0x0011_2233_4455_6677_8899_AABB_CCDD_EEFF),
            id: 7,
            version: 1,
        };
        let other = ManifestEventKey {
            provider: key.provider,
            id: 8,
            version: 1,
        };

        let mut cache = SchemaCache::new();
        assert!(!cache.is_manifest_unsupported(&key));

        cache.mark_manifest_unsupported(key);
        assert!(cache.is_manifest_unsupported(&key), "marked key must report unsupported");
        assert!(!cache.is_manifest_unsupported(&other), "distinct key unaffected");

        // Marking is not a positive-cache entry: index lookups still miss.
        assert_eq!(cache.index_of(&SchemaSource::Manifest(key), false), None);
        assert_eq!(cache.index_of(&SchemaSource::Manifest(key), true), None);
    }

    /// `read_decoding_source` must reject a buffer smaller than
    /// `TRACE_EVENT_INFO` (its bounds check guards the subsequent
    /// `*const TRACE_EVENT_INFO` cast) and, for a well-formed buffer,
    /// return the exact `DecodingSource` value stored in it.
    #[test]
    fn read_decoding_source_bounds_and_value() {
        // Under-sized buffer → Malformed, and (crucially) the cast is never
        // reached, so an unaligned `Vec<u8>` here is fine.
        let too_small = vec![0u8; std::mem::size_of::<TRACE_EVENT_INFO>() - 1];
        match read_decoding_source(&too_small) {
            Err(TdhDecodeError::Malformed(_)) => {} // expected
            other => panic!("expected Malformed for under-sized buffer, got: {other:?}"),
        }

        // Value path: build a real, properly-aligned `TRACE_EVENT_INFO` on the
        // stack, then view it as bytes.  Deriving the slice from the struct's
        // own address guarantees the alignment `read_decoding_source` requires.
        fn tei_bytes(tei: &TRACE_EVENT_INFO) -> &[u8] {
            // SAFETY: `tei` is a live `TRACE_EVENT_INFO`, so the pointer is
            // valid, aligned, and spans exactly `size_of::<TRACE_EVENT_INFO>()`
            // initialized bytes for the borrow's lifetime.
            unsafe {
                std::slice::from_raw_parts(
                    tei as *const TRACE_EVENT_INFO as *const u8,
                    std::mem::size_of::<TRACE_EVENT_INFO>(),
                )
            }
        }

        let mut tei: TRACE_EVENT_INFO = unsafe { std::mem::zeroed() };

        tei.DecodingSource = DecodingSourceXMLFile;
        assert_eq!(read_decoding_source(tei_bytes(&tei)).unwrap(), DecodingSourceXMLFile);

        tei.DecodingSource = DecodingSourceTlg;
        assert_eq!(read_decoding_source(tei_bytes(&tei)).unwrap(), DecodingSourceTlg);
    }

    /// TraceLogging inserts mirror the manifest single-hash vacancy semantics:
    /// a duplicate `insert` returns the existing index without growing the
    /// arena (no orphaned schema), and the 32-/64-bit maps stay separate
    /// keyspaces for identical bytes.
    #[test]
    fn tracelogging_duplicate_key_returns_existing_index() {
        let mk = |name: &str| CachedSchema {
            event_name: name.to_string(),
            provider_name: None,
            format: Arc::new(EventFormat::new()),
            schema_id: SchemaId(0),
            source: SchemaSourceKind::TraceLogging,
        };

        let mut cache = SchemaCache::new();

        let idx = cache.insert(SchemaSource::TraceLogging(&[9, 8, 7]), false, mk("first"));
        assert_eq!(
            cache.index_of(&SchemaSource::TraceLogging(&[9, 8, 7]), false),
            Some(idx)
        );

        // Duplicate insert returns the existing index and drops the freshly
        // built schema — the arena must not grow.
        let before = cache.schemas.len();
        assert_eq!(
            cache.insert(SchemaSource::TraceLogging(&[9, 8, 7]), false, mk("dup")),
            idx
        );
        assert_eq!(cache.schemas.len(), before, "duplicate must not grow arena");
        assert_eq!(cache.get(idx).event_name, "first", "original schema preserved");

        // The 32-bit map is a separate keyspace: the same bytes miss there.
        assert_eq!(cache.index_of(&SchemaSource::TraceLogging(&[9, 8, 7]), true), None);
    }

    // ── EventSource in-band manifest dispatch tests ─────────────────

    use super::super::eventsource::envelope::build_chunk;
    use super::super::eventsource::manifest::{TEST_MANIFEST, TEST_PROVIDER};

    /// Builds a non-TraceLogging record (no extended data) for `provider`.
    fn es_record(
        provider: Guid,
        pid: u32,
        (id, version, opcode, task): (u16, u8, u8, u16),
        user_data: &[u8],
    ) -> EVENT_RECORD {
        // SAFETY: `EVENT_RECORD` is plain C data; all-zero is a valid value.
        let mut record: EVENT_RECORD = unsafe { std::mem::zeroed() };
        // SAFETY: `Guid` and `windows_sys::core::GUID` are layout-identical
        // (asserted in `abi.rs`).
        record.EventHeader.ProviderId = unsafe { std::mem::transmute::<Guid, windows_sys::core::GUID>(provider) };
        record.EventHeader.ProcessId = pid;
        record.EventHeader.ThreadId = 1;
        record.EventHeader.EventDescriptor.Id = id;
        record.EventHeader.EventDescriptor.Version = version;
        record.EventHeader.EventDescriptor.Opcode = opcode;
        record.EventHeader.EventDescriptor.Task = task;
        record.UserData = user_data.as_ptr() as *mut std::ffi::c_void;
        record.UserDataLength = user_data.len() as u16;
        record
    }

    const MANIFEST_DESC: (u16, u8, u8, u16) = (0xFFFE, 1, 0xFE, 0xFFFE);

    /// Sends `xml` as `chunks` manifest chunk events from `pid`, asserting
    /// each is reported as `InbandManifest`.
    fn feed_manifest(decoder: &mut TdhDecoder, provider: Guid, pid: u32, xml: &[u8], chunks: usize) {
        let size = xml.len().div_ceil(chunks);
        let parts: Vec<&[u8]> = xml.chunks(size).collect();
        for (n, part) in parts.iter().enumerate() {
            let payload = build_chunk(parts.len() as u16, n as u16, part);
            let record = es_record(provider, pid, MANIFEST_DESC, &payload);
            assert!(matches!(decoder.decode(&record), Err(TdhDecodeError::InbandManifest)));
        }
    }

    fn values<'a>(event: &'a TdhDecodedEvent<'a>) -> Vec<(&'a str, &'a [u8])> {
        event.event_data.format()
            .fields_with_data(event.event_data.event_data())
            .map(|(f, bytes)| (f.name.as_str(), bytes))
            .collect()
    }

    fn utf16z(s: &str) -> Vec<u8> {
        let mut out: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
        out.extend_from_slice(&[0, 0]);
        out
    }

    #[test]
    fn clr_inband_manifest_is_ignored_and_registered_schema_is_used() {
        let mut decoder = TdhDecoder::new();
        let xml = br#"<events>
            <provider name="Microsoft-Windows-DotNETRuntime"
                guid="{E13C0D23-CCBC-4E12-931B-D9CC2EEE27E4}">
                <events><event value="1" symbol="InbandEvent"/></events>
            </provider>
        </events>"#;
        feed_manifest(&mut decoder, CLR_PROVIDER_GUID, 10, xml, 2);

        assert_eq!(decoder.inband_manifest_stats(), InbandManifestStats::default());
        assert!(!decoder.inband.has_partials());
        assert_eq!(decoder.inband.resolve(CLR_PROVIDER_GUID, 10, 1, 0, 0), None);

        let key = ManifestEventKey { provider: CLR_PROVIDER_GUID, id: 1, version: 0 };
        decoder.cache.insert(SchemaSource::Manifest(key), false, CachedSchema {
            event_name: "RegisteredEvent".to_string(),
            provider_name: None,
            format: Arc::new(EventFormat::new()),
            schema_id: SchemaId(42),
            source: SchemaSourceKind::RegisteredManifest,
        });
        let record = es_record(CLR_PROVIDER_GUID, 10, (1, 0, 0, 0), &[]);
        let event = decoder.decode(&record).expect("registered schema decode");
        assert_eq!(event.source, SchemaSourceKind::RegisteredManifest);
        assert_eq!(event.event_name, Some("RegisteredEvent"));
        assert_eq!(event.schema_id, SchemaId(42));
    }

    #[test]
    fn inband_manifest_decodes_all_scalars() {
        let mut decoder = TdhDecoder::new();
        feed_manifest(&mut decoder, TEST_PROVIDER, 10, TEST_MANIFEST.as_bytes(), 3);

        let mut payload = Vec::new();
        payload.extend_from_slice(&(-8i8).to_le_bytes());
        payload.extend_from_slice(&0xABu8.to_le_bytes());
        payload.extend_from_slice(&(-1600i16).to_le_bytes());
        payload.extend_from_slice(&0xBEEFu16.to_le_bytes());
        payload.extend_from_slice(&(-32_000_000i32).to_le_bytes());
        payload.extend_from_slice(&0xDEADBEEFu32.to_le_bytes());
        payload.extend_from_slice(&(-6_400_000_000_000i64).to_le_bytes());
        payload.extend_from_slice(&0x0102030405060708u64.to_le_bytes());
        payload.extend_from_slice(&3.5f32.to_le_bytes());
        payload.extend_from_slice(&2.25f64.to_le_bytes());
        payload.extend_from_slice(&1i32.to_le_bytes()); // win:Boolean = 4-byte BOOL
        payload.extend_from_slice(&(b'Z' as u16).to_le_bytes());

        let record = es_record(TEST_PROVIDER, 10, (1, 0, 0, 0xFFFD), &payload);
        let event = decoder.decode(&record).expect("in-band decode");

        assert_eq!(event.source, SchemaSourceKind::InbandManifest);
        assert_eq!(event.event_name, Some("AllScalars"));
        assert_eq!(event.provider_name, Some("OneCollect-Test-InbandManifest"));

        let v = values(&event);
        assert_eq!(v.len(), 12);
        assert_eq!(v[0], ("s8", &(-8i8).to_le_bytes()[..]));
        assert_eq!(v[3], ("u16", &0xBEEFu16.to_le_bytes()[..]));
        assert_eq!(v[7], ("u64", &0x0102030405060708u64.to_le_bytes()[..]));
        assert_eq!(v[9], ("f64", &2.25f64.to_le_bytes()[..]));
        assert_eq!(v[10], ("b", &1i32.to_le_bytes()[..]));
        assert_eq!(v[11], ("c", &(b'Z' as u16).to_le_bytes()[..]));
        assert_eq!(event.event_data.format().fields()[10].type_name, "u32");

        let stats = decoder.inband_manifest_stats();
        assert_eq!(stats.chunks, 3);
        assert_eq!(stats.manifests_completed, 1);
        assert_eq!(
            (stats.envelope_errors, stats.xml_errors, stats.stale_chunks, stats.partials_dropped),
            (0, 0, 0, 0),
        );
    }

    #[test]
    fn inband_manifest_decodes_strings_blob_and_parameterless() {
        let mut decoder = TdhDecoder::new();
        feed_manifest(&mut decoder, TEST_PROVIDER, 10, TEST_MANIFEST.as_bytes(), 1);

        // Strings(string first, string empty, int after)
        let mut payload = utf16z("hello-inband");
        payload.extend(utf16z(""));
        payload.extend_from_slice(&1234i32.to_le_bytes());
        let record = es_record(TEST_PROVIDER, 10, (2, 0, 0, 0xFFFC), &payload);
        let event = decoder.decode(&record).unwrap();
        let v = values(&event);
        let hello: Vec<u8> = "hello-inband".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(v[0], ("first", &hello[..]));
        assert_eq!(v[1], ("empty", &[][..]));
        assert_eq!(v[2], ("after", &1234i32.to_le_bytes()[..]));

        // Blob(int before, byte[] data, int after): data is u32 len + bytes.
        let mut payload = 7i32.to_le_bytes().to_vec();
        payload.extend_from_slice(&5u32.to_le_bytes());
        payload.extend_from_slice(&[1, 2, 3, 4, 5]);
        payload.extend_from_slice(&9i32.to_le_bytes());
        let record = es_record(TEST_PROVIDER, 10, (4, 0, 0, 0xFFF9), &payload);
        let event = decoder.decode(&record).unwrap();
        assert_eq!(values(&event), vec![
            ("before", &7i32.to_le_bytes()[..]),
            ("data", &[1, 2, 3, 4, 5][..]),
            ("after", &9i32.to_le_bytes()[..]),
        ]);
        assert_eq!(event.event_data.format().fields()[1].type_name, "binary");

        // Ping(): no template, empty payload.
        let record = es_record(TEST_PROVIDER, 10, (5, 0, 0, 0xFFF9), &[]);
        let event = decoder.decode(&record).unwrap();
        assert_eq!(event.event_name, Some("Ping"));
        assert!(event.event_data.format().fields().is_empty());

        // Start/Stop share a task but report their symbol names.
        let payload = 42i32.to_le_bytes();
        let start = es_record(TEST_PROVIDER, 10, (6, 0, 1, 1), &payload);
        assert_eq!(decoder.decode(&start).unwrap().event_name, Some("RequestStart"));
        let stop = es_record(TEST_PROVIDER, 10, (7, 0, 2, 1), &payload);
        assert_eq!(decoder.decode(&stop).unwrap().event_name, Some("RequestStop"));
    }

    #[test]
    fn inband_manifest_decodes_narrow_enums_as_four_bytes() {
        let mut decoder = TdhDecoder::new();
        feed_manifest(&mut decoder, TEST_PROVIDER, 10, TEST_MANIFEST.as_bytes(), 1);

        // SmallEnums(ByteColor color, ShortLevel level, int after): the
        // manifest declares win:UInt8 / win:UInt16, but EventSource writes
        // each enum as a 4-byte integer.
        let mut payload = 200u32.to_le_bytes().to_vec();
        payload.extend_from_slice(&(-2i32).to_le_bytes());
        payload.extend_from_slice(&4321i32.to_le_bytes());
        let record = es_record(TEST_PROVIDER, 10, (9, 0, 0, 0xFFF5), &payload);
        let event = decoder.decode(&record).unwrap();
        assert_eq!(values(&event), vec![
            ("color", &200u32.to_le_bytes()[..]),
            ("level", &(-2i32).to_le_bytes()[..]),
            ("after", &4321i32.to_le_bytes()[..]),
        ]);
        let format = event.event_data.format();
        for (name, expected) in [("color", "200 "), ("level", "-2 ")] {
            let mut output = String::new();
            format.try_get_field_write_closure(name).unwrap()(&mut output, &payload);
            assert_eq!(output, expected);
        }
    }

    #[test]
    fn inband_empty_provider_name_allows_fallback_and_traits_override() {
        for name_attr in ["", r#"name="""#, r#"name="ManifestProvider""#] {
            let mut decoder = TdhDecoder::new();
            let xml = format!(r#"<events><provider {name_attr} guid="{{369e340b-d54c-5d95-1211-b7a318f16882}}">
<events><event value="1" symbol="E"/></events></provider></events>"#);
            feed_manifest(&mut decoder, TEST_PROVIDER, 10, xml.as_bytes(), 1);
            let mut record = es_record(TEST_PROVIDER, 10, (1, 0, 0, 0), &[]);
            let event = decoder.decode(&record).unwrap();
            let expected = if name_attr == r#"name="ManifestProvider""# { Some("ManifestProvider") } else { None };
            assert_eq!(event.provider_name, expected);
            let schema_id = event.schema_id;

            let traits = b"\x10\x00TraitProvider\0";
            let mut item: EVENT_HEADER_EXTENDED_DATA_ITEM = unsafe { std::mem::zeroed() };
            item.ExtType = EVENT_HEADER_EXT_TYPE_PROV_TRAITS as u16;
            item.DataSize = traits.len() as u16;
            item.DataPtr = traits.as_ptr() as u64;
            record.ExtendedDataCount = 1;
            record.ExtendedData = &mut item;
            let event = decoder.decode(&record).unwrap();
            assert_eq!(event.provider_name, Some("TraitProvider"));
            assert_eq!(event.schema_id, schema_id);
        }
    }

    #[test]
    fn tracelogging_event_from_inband_provider_takes_tl_path() {
        let mut decoder = TdhDecoder::new();
        feed_manifest(&mut decoder, TEST_PROVIDER, 10, TEST_MANIFEST.as_bytes(), 1);

        // Same provider GUID and an Id the manifest defines, but the event
        // carries SCHEMA_TL: it must decode via TraceLogging.
        let schema = build_tl_schema("OneCollect-Test-InbandManifest", "MixedTl", &[("Value", TL_UINT32)]);
        let (prov, evt) = split_tl_schema(&schema);
        let user_data = 4242u32.to_le_bytes();
        // SAFETY: `EVENT_HEADER_EXTENDED_DATA_ITEM` is plain C data; all-zero
        // is a valid value.
        let mut ext_items: [EVENT_HEADER_EXTENDED_DATA_ITEM; 2] = unsafe { std::mem::zeroed() };
        let mut record = build_test_record(prov, evt, &mut ext_items, &user_data);
        // SAFETY: `Guid` and `windows_sys::core::GUID` are layout-identical
        // (asserted in `abi.rs`).
        record.EventHeader.ProviderId = unsafe { std::mem::transmute::<Guid, windows_sys::core::GUID>(TEST_PROVIDER) };
        record.EventHeader.ProcessId = 10;
        record.EventHeader.EventDescriptor.Id = 1;

        let event = decoder.decode(&record).expect("TL decode");
        assert_eq!(event.source, SchemaSourceKind::TraceLogging);
        assert_eq!(event.event_name, Some("MixedTl"));
        assert_eq!(event.provider_name, Some("OneCollect-Test-InbandManifest"));
    }

    /// In-band schemas follow the TDH unsupported-array policy: the prefix
    /// stays readable, and the placeholder plus every trailing field expose
    /// no bytes.
    #[test]
    fn inband_unsupported_field_makes_suffix_unresolvable() {
        use super::super::eventsource::manifest::{build_format, FieldDef, FieldKind};

        let field = |name: &str, kind: FieldKind| FieldDef { name: name.to_string(), kind };

        let format = build_format(&[
            field("a", FieldKind::InType(TDH_INTYPE_UINT32)),
            field("b", FieldKind::InType(TDH_INTYPE_UINT32)),
            field("arr", FieldKind::Unsupported),
            field("after", FieldKind::InType(TDH_INTYPE_UINT32)),
            field("blob", FieldKind::Blob32),
            field("text", FieldKind::InType(TDH_INTYPE_UNICODESTRING)),
        ], false);
        let mut data: Vec<u8> = [0x1122_3344u32, 0x5566_7788, 0xAAAA_AAAA, 0xBBBB_BBBB, 0xDEAD_BEEF, 2]
            .into_iter().flat_map(u32::to_le_bytes).collect();
        data.extend_from_slice(&[0xCC, 0xDD]);
        data.extend("wide\0".encode_utf16().flat_map(u16::to_le_bytes));
        assert_unresolvable_suffix(&format, &data, &[&data[0..4], &data[4..8]]);

        let format = build_format(&[
            field("s", FieldKind::InType(TDH_INTYPE_ANSISTRING)),
            field("arr", FieldKind::Unsupported),
            field("after", FieldKind::InType(TDH_INTYPE_UINT32)),
        ], false);
        let mut data = b"prefix\0".to_vec();
        data.extend([0x4141_4141u32, 0x4242_4242, 0xDEAD_BEEF]
            .into_iter().flat_map(u32::to_le_bytes));
        assert_unresolvable_suffix(&format, &data, &[b"prefix"]);
    }

    #[test]
    fn events_before_manifest_and_undefined_ids_fall_through() {
        let mut decoder = TdhDecoder::new();
        let payload = 1i32.to_le_bytes();

        // Before any manifest: OS-registered path → NotFound.
        let record = es_record(TEST_PROVIDER, 10, (6, 0, 1, 1), &payload);
        assert!(matches!(decoder.decode(&record), Err(TdhDecodeError::NotFound)));

        // Partial manifest only: still NotFound.
        let half = &TEST_MANIFEST.as_bytes()[..100];
        let chunk = build_chunk(2, 0, half);
        let chunk_record = es_record(TEST_PROVIDER, 10, MANIFEST_DESC, &chunk);
        assert!(matches!(decoder.decode(&chunk_record), Err(TdhDecodeError::InbandManifest)));
        assert!(matches!(decoder.decode(&record), Err(TdhDecodeError::NotFound)));

        // After the manifest: decodes; an Id it doesn't define falls through.
        feed_manifest(&mut decoder, TEST_PROVIDER, 10, TEST_MANIFEST.as_bytes(), 2);
        assert!(decoder.decode(&record).is_ok());
        let undefined = es_record(TEST_PROVIDER, 10, (99, 0, 0, 0), &payload);
        assert!(matches!(decoder.decode(&undefined), Err(TdhDecodeError::NotFound)));
        // Version mismatch also falls through (event 8 only exists at v2).
        let wrong_version = es_record(TEST_PROVIDER, 10, (8, 0, 0, 0), &payload);
        assert!(matches!(decoder.decode(&wrong_version), Err(TdhDecodeError::NotFound)));
        let right_version = es_record(TEST_PROVIDER, 10, (8, 2, 0, 0), &payload);
        assert_eq!(decoder.decode(&right_version).unwrap().event_name, Some("Versioned"));
    }

    #[test]
    fn malformed_chunks_are_still_reported_as_inband_manifest() {
        let mut decoder = TdhDecoder::new();

        let mut bad_magic = build_chunk(1, 0, b"<x/>");
        bad_magic[3] = 0;
        let record = es_record(TEST_PROVIDER, 10, MANIFEST_DESC, &bad_magic);
        assert!(matches!(decoder.decode(&record), Err(TdhDecodeError::InbandManifest)));

        // A chunk that arrives before its chunk 0 (from another process) is
        // buffered, not rejected.
        let early = build_chunk(3, 2, b"zz");
        let record = es_record(TEST_PROVIDER, 11, MANIFEST_DESC, &early);
        assert!(matches!(decoder.decode(&record), Err(TdhDecodeError::InbandManifest)));

        let bad_xml = build_chunk(1, 0, b"<events><provider");
        let record = es_record(TEST_PROVIDER, 10, MANIFEST_DESC, &bad_xml);
        assert!(matches!(decoder.decode(&record), Err(TdhDecodeError::InbandManifest)));

        let stats = decoder.inband_manifest_stats();
        assert_eq!(stats.chunks, 3);
        assert_eq!(stats.envelope_errors, 1);
        assert_eq!(stats.stale_chunks, 0);
        assert_eq!(stats.xml_errors, 1);
        assert_eq!(stats.partials_dropped, 0);
        assert!(decoder.inband.has_partials());
    }

    #[test]
    fn inband_schema_ids_pointer_width_and_identical_processes() {
        let mut decoder = TdhDecoder::new();
        feed_manifest(&mut decoder, TEST_PROVIDER, 10, TEST_MANIFEST.as_bytes(), 1);
        feed_manifest(&mut decoder, TEST_PROVIDER, 20, TEST_MANIFEST.as_bytes(), 2);

        // Misc(Guid, DateTime, IntPtr, enum)
        let payload_64 = [0u8; 16 + 8 + 8 + 4];
        let payload_32 = [0u8; 16 + 8 + 4 + 4];

        let r64 = es_record(TEST_PROVIDER, 10, (3, 0, 0, 0), &payload_64);
        let (id_64, ptr_64) = {
            let e = decoder.decode(&r64).unwrap();
            (e.schema_id, e.event_data.format().fields()[2].size)
        };

        let mut r32 = es_record(TEST_PROVIDER, 10, (3, 0, 0, 0), &payload_32);
        r32.EventHeader.Flags |= EVENT_HEADER_FLAG_32_BIT_HEADER;
        let (id_32, ptr_32) = {
            let e = decoder.decode(&r32).unwrap();
            (e.schema_id, e.event_data.format().fields()[2].size)
        };

        assert_ne!(id_64, id_32);
        assert_eq!((ptr_64, ptr_32), (8, 4));

        // A different process with an identical manifest shares the schema.
        let other = es_record(TEST_PROVIDER, 20, (3, 0, 0, 0), &payload_64);
        assert_eq!(decoder.decode(&other).unwrap().schema_id, id_64);
        // Identical re-send keeps SchemaIds stable.
        feed_manifest(&mut decoder, TEST_PROVIDER, 10, TEST_MANIFEST.as_bytes(), 1);
        assert_eq!(decoder.decode(&r64).unwrap().schema_id, id_64);
    }

    #[test]
    fn event_from_before_pid_reuse_is_not_decoded_with_the_new_manifest() {
        let manifest = |ty: &str| format!(r#"<events><provider name="P" guid="{{369e340b-d54c-5d95-1211-b7a318f16882}}">
<events><event value="1" symbol="E" template="T"/></events>
<templates><template tid="T"><data name="v" inType="{ty}"/></template></templates>
</provider></events>"#);
        let send = |decoder: &mut TdhDecoder, xml: String, at: i64| {
            let payload = build_chunk(1, 0, xml.as_bytes());
            let mut record = es_record(TEST_PROVIDER, 10, MANIFEST_DESC, &payload);
            record.EventHeader.TimeStamp = at;
            assert!(matches!(decoder.decode(&record), Err(TdhDecodeError::InbandManifest)));
        };

        let payload = 5u64.to_le_bytes();
        let event_at = |at: i64| {
            let mut record = es_record(TEST_PROVIDER, 10, (1, 0, 0, 0), &payload);
            record.EventHeader.TimeStamp = at;
            record
        };

        for old_completes_first in [true, false] {
            let mut decoder = TdhDecoder::new();
            if old_completes_first {
                send(&mut decoder, manifest("win:UInt32"), 10);
                send(&mut decoder, manifest("win:UInt64"), 20);
            } else {
                send(&mut decoder, manifest("win:UInt64"), 20);
                // Cache the new layout before the late conflict arrives.
                assert!(decoder.decode(&event_at(25)).is_ok());
                send(&mut decoder, manifest("win:UInt32"), 10);
            }
            assert!(matches!(decoder.decode(&event_at(15)), Err(TdhDecodeError::NotFound)));
            assert_eq!(decoder.decode(&event_at(25)).unwrap().event_data.format().fields()[0].size, 8);
        }
    }

    #[test]
    fn rebinding_purges_cached_schemas_and_reuses_slots() {
        let manifest = |ty: &str| format!(r#"<events><provider name="P" guid="{{369e340b-d54c-5d95-1211-b7a318f16882}}">
<events><event value="1" symbol="E" template="T"/></events>
<templates><template tid="T"><data name="v" inType="{ty}"/></template></templates>
</provider></events>"#);

        let mut decoder = TdhDecoder::new();
        feed_manifest(&mut decoder, TEST_PROVIDER, 10, manifest("win:UInt32").as_bytes(), 1);

        let payload = 5u64.to_le_bytes();
        let record = es_record(TEST_PROVIDER, 10, (1, 0, 0, 0), &payload);
        let first_id = {
            let e = decoder.decode(&record).unwrap();
            assert_eq!(e.event_data.format().fields()[0].size, 4);
            e.schema_id
        };
        let slots = decoder.cache.schemas.len();

        // The PID is reused by a process with a different build.
        feed_manifest(&mut decoder, TEST_PROVIDER, 10, manifest("win:UInt64").as_bytes(), 1);
        assert!(decoder.cache.inband_64.is_empty(), "old schemas purged");
        assert!(decoder.cache.inband_formats.is_empty(), "old formats purged");
        assert_eq!(decoder.cache.free.len(), 1);

        let e = decoder.decode(&record).unwrap();
        assert_eq!(e.event_data.format().fields()[0].size, 8, "new layout used");
        assert_ne!(e.schema_id, first_id, "SchemaIds are never reused");
        assert_eq!(decoder.cache.schemas.len(), slots, "freed slot was recycled");
    }

    #[test]
    fn process_without_its_own_manifest_takes_os_path() {
        let mut decoder = TdhDecoder::new();
        feed_manifest(&mut decoder, TEST_PROVIDER, 10, TEST_MANIFEST.as_bytes(), 1);

        let payload = 42i32.to_le_bytes();
        let bound = es_record(TEST_PROVIDER, 10, (6, 0, 1, 1), &payload);
        assert_eq!(decoder.decode(&bound).unwrap().source, SchemaSourceKind::InbandManifest);

        // PID 30 sent no manifest.  Even though it is the only manifest for
        // the provider, it isn't used: the OS lookup misses for this
        // unregistered provider.
        let unbound = es_record(TEST_PROVIDER, 30, (6, 0, 1, 1), &payload);
        assert!(matches!(decoder.decode(&unbound), Err(TdhDecodeError::NotFound)));
    }

    #[test]
    fn events_sharing_a_template_share_one_compiled_format() {
        let xml = r#"<events><provider name="P" guid="{369e340b-d54c-5d95-1211-b7a318f16882}">
<events><event value="1" symbol="A" template="T"/><event value="2" symbol="B" template="T"/></events>
<templates><template tid="T"><data name="v" inType="win:UInt32"/></template></templates>
</provider></events>"#;

        let mut decoder = TdhDecoder::new();
        feed_manifest(&mut decoder, TEST_PROVIDER, 10, xml.as_bytes(), 1);

        let payload = 7u32.to_le_bytes();
        let decode = |decoder: &mut TdhDecoder, id| {
            let record = es_record(TEST_PROVIDER, 10, (id, 0, 0, 0), &payload);
            let e = decoder.decode(&record).unwrap();
            (e.schema_id, e.event_name.map(str::to_string), e.event_data.format() as *const EventFormat)
        };
        let (id_a, name_a, format_a) = decode(&mut decoder, 1);
        let (id_b, name_b, format_b) = decode(&mut decoder, 2);

        assert_ne!(id_a, id_b, "event identity stays separate");
        assert_eq!((name_a.as_deref(), name_b.as_deref()), (Some("A"), Some("B")));
        assert_eq!(format_a, format_b, "one compiled format per template");
        assert_eq!(decoder.cache.inband_formats.len(), 1);
    }

    #[test]
    fn conflicting_manifests_are_not_guessed_for_unbound_process() {
        let manifest = |ty: &str| format!(r#"<events><provider name="P" guid="{{369e340b-d54c-5d95-1211-b7a318f16882}}">
<events><event value="1" symbol="E" template="T"/></events>
<templates><template tid="T"><data name="v" inType="{ty}"/></template></templates>
</provider></events>"#);

        let mut decoder = TdhDecoder::new();
        feed_manifest(&mut decoder, TEST_PROVIDER, 10, manifest("win:UInt32").as_bytes(), 1);
        feed_manifest(&mut decoder, TEST_PROVIDER, 20, manifest("win:UInt64").as_bytes(), 1);

        let payload = 5u64.to_le_bytes();
        let p10 = es_record(TEST_PROVIDER, 10, (1, 0, 0, 0), &payload);
        let p20 = es_record(TEST_PROVIDER, 20, (1, 0, 0, 0), &payload);
        let p30 = es_record(TEST_PROVIDER, 30, (1, 0, 0, 0), &payload);

        assert_eq!(decoder.decode(&p10).unwrap().event_data.format().fields()[0].size, 4);
        assert_eq!(decoder.decode(&p20).unwrap().event_data.format().fields()[0].size, 8);
        assert!(matches!(decoder.decode(&p30), Err(TdhDecodeError::NotFound)));
    }
}
