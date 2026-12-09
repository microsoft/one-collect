// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Time-scoped tracking of kernel dynamic symbols.
//!
//! Kernel dynamic code (BPF JIT images, BPF trampolines and dispatchers)
//! can be registered and unregistered while a trace is being recorded.
//! `/proc/kallsyms` only describes what is loaded when it is read, which
//! for exports is after recording stops. Code that was unloaded before then
//! would otherwise be unknown, or worse, attributed to whichever symbol
//! happened to precede it in kallsyms at finalization time.
//!
//! [`KernelDynamicSymbols`] records each registration as a generation with
//! an exact extent and a `[load, unload)` lifetime so that samples can be
//! resolved against the code that was actually present when they were taken.

use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// The kind of kernel dynamic code a symbol describes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KernelDynamicSymbolKind {
    /// A JIT compiled BPF program (or subprogram).
    Bpf,
    /// Out-of-line kernel code such as BPF trampolines and dispatchers.
    OutOfLine,
    /// A kind this version does not understand.
    Other(u16),
}

impl KernelDynamicSymbolKind {
    /// Converts a `PERF_RECORD_KSYMBOL` `ksym_type` value.
    pub fn from_ksym_type(ksym_type: u16) -> Self {
        match ksym_type {
            1 => { Self::Bpf },
            2 => { Self::OutOfLine },
            other => { Self::Other(other) },
        }
    }
}

/// A single lifetime (generation) of a kernel dynamic symbol.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KernelDynamicSymbol {
    start: u64,
    len: u64,
    name_id: usize,
    kind: KernelDynamicSymbolKind,
    load_time: u64,
    unload_time: Option<u64>,
    load_observed: bool,
    observed_unload_time: Option<u64>,
    observed_load_bound: Option<u64>,
}

impl KernelDynamicSymbol {
    /// First address of the symbol.
    pub fn start(&self) -> u64 { self.start }

    /// Length of the symbol in bytes.
    pub fn len(&self) -> u64 { self.len }

    /// Last address of the symbol (inclusive).
    pub fn end(&self) -> u64 { self.start + self.len - 1 }

    /// First address past the symbol (exclusive).
    pub fn end_exclusive(&self) -> u64 { self.start + self.len }

    pub fn name_id(&self) -> usize { self.name_id }

    pub fn kind(&self) -> KernelDynamicSymbolKind { self.kind }

    /// Time the symbol became valid. Symbols that were already loaded when
    /// tracking began (or whose registration was not observed) use the
    /// earliest time they are known to be valid, which is 0 when unknown.
    pub fn load_time(&self) -> u64 { self.load_time }

    /// Time the symbol stopped being valid (exclusive), if it was unloaded
    /// while being tracked.
    pub fn unload_time(&self) -> Option<u64> { self.unload_time }

    /// Whether the registration of this symbol was observed directly.
    pub fn load_observed(&self) -> bool { self.load_observed }

    pub fn contains(
        &self,
        address: u64) -> bool {
        address >= self.start && address < self.end_exclusive()
    }

    pub fn is_live_at(
        &self,
        time: u64) -> bool {
        time >= self.load_time &&
            self.unload_time.map_or(true, |unload| time < unload)
    }

    fn overlaps(
        &self,
        start: u64,
        end_exclusive: u64) -> bool {
        self.start < end_exclusive && start < self.end_exclusive()
    }
}

/// Diagnostic counters describing how kernel dynamic symbol records were
/// interpreted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KernelDynamicSymbolStats {
    /// Register records accepted.
    pub registers: u64,
    /// Unregister records that closed an observed registration.
    pub unregisters: u64,
    /// Unregister records without an observed registration. This is
    /// expected for code loaded before tracking began; the symbol is
    /// assumed valid from the latest point it could have been loaded.
    pub unmatched_unregisters: u64,
    /// Open generations closed because new code was registered over them,
    /// which implies their unregister record was lost.
    pub implicit_unloads: u64,
    /// Unregister records whose extent or name did not match the open
    /// generation they closed.
    pub mismatched_unregisters: u64,
    /// Duplicate records (e.g. the same record seen through multiple
    /// perf events), which are ignored.
    pub duplicates: u64,
    /// Records with an empty or overflowing extent, which are ignored so
    /// their addresses stay unknown.
    pub invalid: u64,
    /// Symbols taken from a snapshot of already loaded code that were not
    /// otherwise described by records.
    pub snapshot_symbols: u64,
    /// Distinct (process, address) pairs whose samples fall in more than
    /// one generation, or in a generation and outside of any, or that are
    /// also covered by another generation emitted for the process. Readers
    /// that resolve symbols by address without time can misattribute these.
    pub time_ambiguous_addresses: u64,
}

#[derive(Clone, Debug)]
struct SnapshotSymbol {
    time: u64,
    start: u64,
    len: u64,
    kind: KernelDynamicSymbolKind,
    name_id: usize,
    name_is_exact: bool,
    tag_is_known: bool,
}

#[derive(Clone)]
struct SnapshotBaseline {
    symbols: Vec<KernelDynamicSymbol>,
    open: BTreeMap<u64, usize>,
    stats: KernelDynamicSymbolStats,
    invalid_snapshot_count: u64,
}

#[derive(Clone, Copy)]
struct LifecycleRecord {
    time: u64,
    address: u64,
    len: u64,
    kind: KernelDynamicSymbolKind,
    name_id: usize,
    unregister: bool,
}

/// Time-scoped store of kernel dynamic symbols.
#[derive(Default)]
pub struct KernelDynamicSymbols {
    symbols: Vec<KernelDynamicSymbol>,
    open: BTreeMap<u64, usize>,
    snapshots: Vec<SnapshotSymbol>,
    snapshot_history: Vec<SnapshotSymbol>,
    /* Preserve point observations if an inferred lifetime is later discarded. */
    snapshot_observations: Vec<(usize, u64)>,
    snapshot_baseline: Option<SnapshotBaseline>,
    records_since_snapshot: Vec<LifecycleRecord>,
    snapshot_records_pending: bool,
    uncertain_ranges: HashSet<(u64, u64)>,
    range_index: OnceCell<KernelDynamicRangeIndex>,
    stats: KernelDynamicSymbolStats,
    invalid_snapshot_count: u64,
    /* (start, index) of every generation, for overlap queries. */
    by_start: BTreeSet<(u64, usize)>,
    /* Upper bound on any generation's length, bounding overlap queries. */
    max_len: u64,
}

pub(crate) struct KernelDynamicRangeIndex {
    /* Each tuple is (start, end, maximum end through this entry). */
    ranges: Vec<(u64, u64, u64)>,
    open: Vec<(u64, u64, u64)>,
}

impl KernelDynamicRangeIndex {
    pub(crate) fn make_ranges(extents: impl Iterator<Item = (u64, u64)>) -> Vec<(u64, u64, u64)> {
        let mut ranges: Vec<_> = extents.map(|(start, end)| (start, end, 0)).collect();
        ranges.sort_unstable_by_key(|range| range.0);
        let mut max_end = 0;
        for range in &mut ranges {
            max_end = max_end.max(range.1);
            range.2 = max_end;
        }
        ranges
    }

    pub(crate) fn contains(ranges: &[(u64, u64, u64)], address: u64) -> bool {
        let end = ranges.partition_point(|range| range.0 <= address);
        end != 0 && ranges[end - 1].2 >= address
    }

    pub(crate) fn any_contains(&self, address: u64) -> bool {
        Self::contains(&self.ranges, address)
    }

    pub(crate) fn open_contains(&self, address: u64) -> bool {
        Self::contains(&self.open, address)
    }

    pub(crate) fn clip_end(&self, start: u64, end: u64) -> u64 {
        let split = self.ranges.partition_point(|range| range.0 <= start);
        let mut end = match self.ranges.get(split) {
            Some(range) if range.0 <= end => range.0 - 1,
            _ => end,
        };
        let mut i = split;
        while i != 0 && self.ranges[i - 1].2 >= start {
            i -= 1;
            if self.ranges[i].1 >= start {
                end = end.min(self.ranges[i].1);
            }
        }
        end
    }
}

impl KernelDynamicSymbols {
    pub fn new() -> Self { Self::default() }

    pub fn is_empty(&self) -> bool { self.symbols.is_empty() }

    /// All generations in the order they were recorded.
    pub fn symbols(&self) -> &[KernelDynamicSymbol] { &self.symbols }

    pub fn stats(&self) -> &KernelDynamicSymbolStats { &self.stats }

    pub(crate) fn range_index(&self) -> &KernelDynamicRangeIndex {
        self.range_index.get_or_init(|| KernelDynamicRangeIndex {
            ranges: KernelDynamicRangeIndex::make_ranges(
                self.symbols.iter().map(|symbol| (symbol.start(), symbol.end()))
                    .chain(self.uncertain_ranges.iter().copied())),
            open: KernelDynamicRangeIndex::make_ranges(
                self.open.values().map(|index| {
                    let symbol = &self.symbols[*index];
                    (symbol.start(), symbol.end())
                })),
        })
    }

    pub(crate) fn mask_uncertain_range(&mut self, start: u64, len: u64) {
        if Self::valid_extent(start, len) {
            self.uncertain_ranges.insert((start, start + len - 1));
            self.range_index.take();
        }
    }

    pub(crate) fn has_uncertain_ranges(&self) -> bool {
        !self.uncertain_ranges.is_empty()
    }

    pub(crate) fn reset_for_replay(&mut self) {
        self.symbols.clear();
        self.by_start.clear();
        self.open.clear();
        self.snapshots.clone_from(&self.snapshot_history);
        self.snapshot_observations.clear();
        self.snapshot_baseline = None;
        self.records_since_snapshot.clear();
        self.snapshot_records_pending = false;
        self.range_index.take();
        self.stats = KernelDynamicSymbolStats::default();
        self.stats.invalid = self.invalid_snapshot_count;
    }

    pub(crate) fn stats_mut(&mut self) -> &mut KernelDynamicSymbolStats { &mut self.stats }

    fn valid_extent(
        address: u64,
        len: u64) -> bool {
        len != 0 && address.checked_add(len).is_some()
    }

    fn push_symbol(&mut self, symbol: KernelDynamicSymbol) {
        self.max_len = self.max_len.max(symbol.len);
        self.by_start.insert((symbol.start, self.symbols.len()));
        self.symbols.push(symbol);
    }

    fn rebuild_by_start(&mut self) {
        self.by_start = self.symbols.iter().enumerate()
            .map(|(index, symbol)| (symbol.start, index))
            .collect();
    }

    /// Indices of generations overlapping `[start, end_exclusive)`, ascending.
    fn overlapping(&self, start: u64, end_exclusive: u64) -> Vec<usize> {
        let low = start.saturating_sub(self.max_len);
        let mut indices: Vec<usize> = self.by_start.range((low, 0)..(end_exclusive, 0))
            .map(|(_, index)| *index)
            .filter(|index| self.symbols[*index].overlaps(start, end_exclusive))
            .collect();
        indices.sort_unstable();
        indices
    }

    /// Open generations overlapping `[start, end_exclusive)`.
    fn open_overlapping(&self, start: u64, end_exclusive: u64) -> Vec<(u64, usize)> {
        let low = start.saturating_sub(self.max_len);
        self.open.range(low..end_exclusive)
            .filter(|(_, index)| self.symbols[**index].overlaps(start, end_exclusive))
            .map(|(start, index)| (*start, *index))
            .collect()
    }

    pub(crate) fn has_open_identity(
        &self, address: u64, len: u64, kind: KernelDynamicSymbolKind, name_id: usize) -> bool {
        self.open.get(&address).is_some_and(|index| {
            let symbol = &self.symbols[*index];
            symbol.len == len && symbol.kind == kind && symbol.name_id == name_id
        })
    }

    fn close(
        &mut self,
        index: usize,
        time: u64) {
        let symbol = &mut self.symbols[index];

        symbol.unload_time = Some(time.max(symbol.load_time));
    }

    /// Records that `name_id` was registered at `[address, address + len)`
    /// at `time`. Records must be supplied in time order.
    pub fn register(
        &mut self,
        time: u64,
        address: u64,
        len: u64,
        kind: KernelDynamicSymbolKind,
        name_id: usize) {
        if self.snapshot_baseline.is_some() {
            self.records_since_snapshot.push(LifecycleRecord {
                time, address, len, kind, name_id, unregister: false,
            });
            self.snapshot_records_pending = true;
        }
        if !Self::valid_extent(address, len) {
            self.stats.invalid += 1;
            return;
        }

        if let Some(index) = self.open.get(&address) {
            let existing = &self.symbols[*index];

            if existing.load_time == time &&
               existing.len == len &&
               existing.kind == kind &&
               existing.name_id == name_id {
                self.stats.duplicates += 1;
                return;
            }
        }

        self.range_index.take();

        /*
         * Any open generation overlapping the new code must have been
         * unloaded already; its unregister record was lost. Close it now so
         * it cannot be attributed beyond this point.
         */
        let end_exclusive = address + len;
        let stale = self.open_overlapping(address, end_exclusive);

        for (start, index) in stale {
            self.open.remove(&start);
            self.close(index, time);
            self.stats.implicit_unloads += 1;
        }

        self.open.insert(address, self.symbols.len());

        self.push_symbol(
            KernelDynamicSymbol {
                start: address,
                len,
                name_id,
                kind,
                load_time: time,
                unload_time: None,
                load_observed: true,
                observed_unload_time: None,
                observed_load_bound: None,
            });

        self.stats.registers += 1;
    }

    /// Records that the symbol at `[address, address + len)` was
    /// unregistered at `time`. Records must be supplied in time order.
    pub fn unregister(
        &mut self,
        time: u64,
        address: u64,
        len: u64,
        kind: KernelDynamicSymbolKind,
        name_id: usize) {
        if self.snapshot_baseline.is_some() {
            self.records_since_snapshot.push(LifecycleRecord {
                time, address, len, kind, name_id, unregister: true,
            });
            self.snapshot_records_pending = true;
        }
        if !Self::valid_extent(address, len) {
            self.stats.invalid += 1;
            return;
        }

        self.range_index.take();

        if let Some(index) = self.open.remove(&address) {
            let existing = &self.symbols[index];
            let matches = existing.len == len && existing.name_id == name_id &&
                existing.kind == kind;

            if !matches {
                self.stats.mismatched_unregisters += 1;
            }

            self.close(index, time);
            if matches {
                self.symbols[index].observed_unload_time = Some(time);
                self.stats.unregisters += 1;
                return;
            }
        }

        let end_exclusive = address + len;
        let mut load_time = 0;
        let mut observed_load_bound: Option<u64> = None;

        for index in self.overlapping(address, end_exclusive) {
            let symbol = &self.symbols[index];

            if symbol.start == address &&
               symbol.unload_time == Some(time) &&
               symbol.len == len &&
               symbol.kind == kind &&
               symbol.name_id == name_id {
                // The first unregister of a generation implicitly retired at
                // this time is its observed unload, not a duplicate.
                if symbol.observed_unload_time.is_none() {
                    self.symbols[index].observed_unload_time = Some(time);
                    self.stats.unregisters += 1;
                } else {
                    self.stats.duplicates += 1;
                }
                return;
            }

            /*
             * Without a registration, the code can only have been loaded
             * after anything previously seen at these addresses went away.
             */
            if let Some(unload) = symbol.unload_time {
                if unload <= time {
                    load_time = load_time.max(unload);
                }
            }
            if let Some(unload) = symbol.observed_unload_time.filter(|unload| *unload <= time) {
                observed_load_bound = Some(observed_load_bound.map_or(unload, |bound| bound.max(unload)));
            }
        }

        let stale = self.open_overlapping(address, end_exclusive);

        for (start, index) in stale {
            self.open.remove(&start);
            self.close(index, time);
            self.stats.implicit_unloads += 1;
            load_time = time;
        }

        self.push_symbol(
            KernelDynamicSymbol {
                start: address,
                len,
                name_id,
                kind,
                load_time,
                unload_time: Some(time),
                load_observed: false,
                observed_unload_time: Some(time),
                observed_load_bound,
            });

        self.stats.unmatched_unregisters += 1;
    }

    /// Records that `name_id` was observed loaded at `[address, address + len)`
    /// at `time` by a snapshot of the system (e.g. enumerating loaded BPF
    /// programs). Unlike records, snapshots may be added in any order
    /// relative to records; they are reconciled by [`Self::apply_snapshots`].
    pub fn add_snapshot(
        &mut self,
        time: u64,
        address: u64,
        len: u64,
        kind: KernelDynamicSymbolKind,
        name_id: usize) {
        self.add_snapshot_with_name_certainty(time, address, len, kind, name_id, true, true);
    }

    pub(crate) fn add_snapshot_with_name_certainty(
        &mut self,
        time: u64,
        address: u64,
        len: u64,
        kind: KernelDynamicSymbolKind,
        name_id: usize,
        name_is_exact: bool,
        tag_is_known: bool) {
        if !Self::valid_extent(address, len) {
            self.stats.invalid += 1;
            self.invalid_snapshot_count += 1;
            return;
        }

        let snapshot = SnapshotSymbol {
            time,
            start: address,
            len,
            kind,
            name_id,
            name_is_exact,
            tag_is_known,
        };
        self.snapshots.push(snapshot.clone());
        self.snapshot_history.push(snapshot);
    }

    /// Reconciles snapshot symbols with the recorded generations. Must be
    /// called after all records have been supplied and before lookups.
    ///
    /// A snapshot symbol already described by an identical live generation
    /// is ignored. Conflicting snapshot-only generations leave an unknown
    /// gap after the last observation when the transition was not recorded.
    /// A synthesized BPF name cannot disprove a matching extent and tag.
    /// Later calls reconcile all snapshots in timestamp order, including
    /// older observations and lifecycle records added after a previous call.
    pub fn apply_snapshots(&mut self) {
        self.apply_snapshots_with(|_, _| false, |_| false);
    }

    pub(crate) fn apply_snapshots_with(
        &mut self,
        same_bpf_tag: impl Fn(usize, usize) -> bool,
        unknown_bpf_name: impl Fn(usize) -> bool) {
        if self.snapshots.is_empty() && !self.snapshot_records_pending {
            return;
        }
        /*
         * New snapshots may precede already reconciled ones, and lifecycle
         * records can change their bounds even with no new snapshots.
         * Rebuild from lifecycle-only state and reconcile in timestamp order.
         */
        if let Some(baseline) = self.snapshot_baseline.take() {
            self.symbols.clone_from(&baseline.symbols);
            self.rebuild_by_start();
            self.open.clone_from(&baseline.open);
            self.stats = baseline.stats.clone();
            self.stats.invalid += self.invalid_snapshot_count - baseline.invalid_snapshot_count;
            self.snapshot_observations.clear();
            for record in std::mem::take(&mut self.records_since_snapshot) {
                if record.unregister {
                    self.unregister(record.time, record.address, record.len, record.kind, record.name_id);
                } else {
                    self.register(record.time, record.address, record.len, record.kind, record.name_id);
                }
            }
            self.snapshots.clone_from(&self.snapshot_history);
        }
        /* Save lifecycle-only state so later passes replay only new records. */
        self.snapshot_baseline = Some(SnapshotBaseline {
            symbols: self.symbols.clone(),
            open: self.open.clone(),
            stats: self.stats.clone(),
            invalid_snapshot_count: self.invalid_snapshot_count,
        });
        self.snapshot_records_pending = false;
        let mut snapshots = std::mem::take(&mut self.snapshots);
        self.range_index.take();
        snapshots.sort_by_key(|snapshot| snapshot.time);

        for snapshot in snapshots {
            let end_exclusive = snapshot.start + snapshot.len;
            let overlap = self.overlapping(snapshot.start, end_exclusive);
            // An unmatched unregister can identify a preloaded program only
            // when no other lifecycle or snapshot evidence could describe a
            // different occupant during its inferred lifetime.
            let unnamed_inferred_generations: Vec<_> = overlap.iter()
                .map(|index| &self.symbols[*index])
                .filter(|candidate| {
                    if candidate.load_observed || candidate.kind != KernelDynamicSymbolKind::Bpf ||
                        candidate.start != snapshot.start || candidate.len != snapshot.len ||
                        !candidate.is_live_at(snapshot.time) || !unknown_bpf_name(candidate.name_id) {
                        return false;
                    }
                    let Some(end) = candidate.observed_unload_time.filter(|end| *end > snapshot.time) else {
                        return false;
                    };
                    let lifecycle_conflict = overlap.iter().map(|index| &self.symbols[*index]).any(|other| {
                        !std::ptr::eq(*candidate, other) &&
                            other.overlaps(candidate.start, candidate.end_exclusive()) &&
                            ((other.load_time < end &&
                              other.unload_time.map_or(true, |unload| unload > candidate.load_time)) ||
                             (!other.load_observed &&
                              other.observed_unload_time.is_some_and(|unload| unload > candidate.load_time) &&
                              other.observed_load_bound.map_or(true, |bound| bound < end)))
                    });
                    let snapshot_conflict = self.snapshot_history.iter().any(|other| {
                        other.start < candidate.end_exclusive() &&
                            candidate.start < other.start + other.len &&
                            other.time >= candidate.load_time && other.time <= end &&
                            (other.start != snapshot.start || other.len != snapshot.len ||
                             other.kind != snapshot.kind || other.name_id != snapshot.name_id)
                    });
                    !lifecycle_conflict && !snapshot_conflict
                })
                .cloned()
                .collect();
            let unnamed_observed_generation = |symbol: &KernelDynamicSymbol| {
                symbol.kind == KernelDynamicSymbolKind::Bpf &&
                    symbol.load_time <= snapshot.time &&
                    symbol.observed_unload_time.is_some_and(|unload| snapshot.time < unload) &&
                    unknown_bpf_name(symbol.name_id) &&
                    (symbol.load_observed || unnamed_inferred_generations.contains(symbol))
            };
            let matches_snapshot = |symbol: &KernelDynamicSymbol| {
                symbol.start == snapshot.start &&
                    symbol.len == snapshot.len &&
                    symbol.kind == snapshot.kind &&
                    (symbol.name_id == snapshot.name_id ||
                     unnamed_observed_generation(symbol) ||
                     (!snapshot.name_is_exact && snapshot.kind == KernelDynamicSymbolKind::Bpf &&
                      !unknown_bpf_name(symbol.name_id) &&
                      (!snapshot.tag_is_known || same_bpf_tag(symbol.name_id, snapshot.name_id))))
            };
            /*
             * A later unregister of a different generation proves a change
             * after this snapshot, unless its registration or a prior
             * observed unregister bounds its start after the snapshot.
             * Otherwise keep only the snapshot timestamp rather than
             * inventing a transition.
             */
            let uncertain = overlap.iter().map(|index| &self.symbols[*index]).any(|symbol| {
                symbol.overlaps(snapshot.start, end_exclusive) &&
                    !matches_snapshot(symbol) &&
                    symbol.observed_unload_time.is_some_and(|unload| unload > snapshot.time) &&
                    if symbol.load_observed {
                        symbol.load_time <= snapshot.time
                    } else {
                        symbol.observed_load_bound.map_or(true, |bound| bound <= snapshot.time)
                    }
            });
            let tied_unload = overlap.iter().map(|index| &self.symbols[*index]).any(|symbol| {
                matches_snapshot(symbol) &&
                    symbol.observed_unload_time == Some(snapshot.time)
            });
            let conflicts: Vec<usize> = overlap.iter().copied()
                .filter(|index| {
                    let symbol = &self.symbols[*index];
                    symbol.overlaps(snapshot.start, end_exclusive) &&
                        symbol.is_live_at(snapshot.time) &&
                        !matches_snapshot(symbol) &&
                        !(tied_unload && symbol.load_observed &&
                          symbol.load_time == snapshot.time)
                })
                .collect();
            let mut snapshot_conflict = false;
            let mut observed_copies = Vec::new();
            for index in conflicts {
                let start = self.symbols[index].start;
                let inferred_later_unload = !self.symbols[index].load_observed &&
                    self.symbols[index].observed_unload_time.is_some_and(|unload| unload > snapshot.time);
                let last_snapshot = if !self.symbols[index].load_observed &&
                    self.symbols[index].observed_unload_time.is_none() {
                    self.snapshot_observations.iter()
                        .filter(|(observed_index, time)| *observed_index == index && *time < snapshot.time)
                        .map(|(_, time)| *time)
                        .max()
                } else {
                    None
                };
                if self.open.get(&start) == Some(&index) {
                    self.open.remove(&start);
                    self.stats.implicit_unloads += 1;
                }
                if let Some(time) = last_snapshot {
                    self.close(index, time + 1);
                    snapshot_conflict = true;
                } else {
                    self.close(index, snapshot.time);
                }
                if inferred_later_unload {
                    for (_, time) in self.snapshot_observations.iter()
                        .filter(|(observed_index, time)| *observed_index == index && *time < snapshot.time) {
                        let mut observed = self.symbols[index].clone();
                        observed.load_time = *time;
                        observed.unload_time = Some(*time + 1);
                        observed.observed_unload_time = None;
                        observed_copies.push(observed);
                    }
                    for observed in observed_copies.drain(..) {
                        self.push_symbol(observed);
                    }
                    self.symbols[index].load_time = snapshot.time;
                }
            }

            let mut load_time = if uncertain || snapshot_conflict { snapshot.time } else { 0 };
            let mut unload_time = if uncertain { snapshot.time.checked_add(1) } else { None };
            let mut described = None;

            for index in self.overlapping(snapshot.start, end_exclusive) {
                let symbol = &self.symbols[index];
                if !symbol.overlaps(snapshot.start, end_exclusive) {
                    continue;
                }

                if symbol.is_live_at(snapshot.time) && matches_snapshot(symbol) {
                    described = Some(index);
                    break;
                }

                if let Some(unload) = symbol.observed_unload_time.filter(|unload| *unload <= snapshot.time) {
                    load_time = load_time.max(unload);
                }

                let unnamed_at_unregister = snapshot.kind == KernelDynamicSymbolKind::Bpf &&
                    symbol.kind == snapshot.kind &&
                    symbol.start == snapshot.start &&
                    symbol.len == snapshot.len &&
                    unknown_bpf_name(symbol.name_id);
                // A same-timestamp snapshot may precede the unregister. An
                // unidentified unregister can describe the snapshot as well.
                if (matches_snapshot(symbol) || unnamed_at_unregister) &&
                    symbol.observed_unload_time == Some(snapshot.time) {
                    if let Some(end) = snapshot.time.checked_add(1) {
                        unload_time = Some(unload_time.map_or(end, |unload| end.min(unload)));
                    }
                }

                if matches_snapshot(symbol) {
                    if symbol.load_observed && symbol.load_time > snapshot.time {
                        load_time = load_time.max(snapshot.time);
                    }
                    if let Some(unload) = symbol.observed_unload_time.filter(|unload| *unload > snapshot.time) {
                        load_time = load_time.max(snapshot.time);
                        unload_time = Some(unload_time.map_or(unload, |end| end.min(unload)));
                    }
                }

                if symbol.load_time > snapshot.time {
                    unload_time = Some(
                        unload_time.map_or(
                            symbol.load_time,
                            |unload| unload.min(symbol.load_time)));
                } else if let Some(unload) = symbol.unload_time.filter(|unload| *unload <= snapshot.time) {
                    load_time = load_time.max(unload);
                }
            }

            if let Some(index) = described {
                // A snapshot tied to a matching unregister describes the
                // retiring program, not a replacement registered at the tie.
                let tied_replacement = tied_unload && self.symbols[index].load_observed &&
                    self.symbols[index].load_time == snapshot.time;
                if unnamed_observed_generation(&self.symbols[index]) && !tied_replacement {
                    self.symbols[index].name_id = snapshot.name_id;
                }
                if uncertain {
                    let end = snapshot.time + 1;
                    if self.symbols[index].unload_time.map_or(true, |unload| unload > end) {
                        let start = self.symbols[index].start;
                        if self.open.get(&start) == Some(&index) {
                            self.open.remove(&start);
                            self.stats.implicit_unloads += 1;
                        }
                        self.close(index, end);
                    }
                }
                self.snapshot_observations.push((index, snapshot.time));
                continue;
            }

            let snapshot_name_id = if !snapshot.name_is_exact &&
                snapshot.kind == KernelDynamicSymbolKind::Bpf && snapshot.tag_is_known {
                let mut names = HashSet::new();
                for index in self.overlapping(snapshot.start, end_exclusive) {
                    let symbol = &self.symbols[index];
                    if symbol.start == snapshot.start &&
                        symbol.len == snapshot.len &&
                        symbol.kind == snapshot.kind &&
                        symbol.observed_unload_time == Some(snapshot.time) &&
                        !unknown_bpf_name(symbol.name_id) &&
                        same_bpf_tag(symbol.name_id, snapshot.name_id) {
                        names.insert(symbol.name_id);
                    }
                }
                if names.len() == 1 {
                    *names.iter().next().unwrap()
                } else {
                    snapshot.name_id
                }
            } else {
                snapshot.name_id
            };

            if unload_time.is_none() {
                if self.open.contains_key(&snapshot.start) {
                    continue;
                }

                self.open.insert(snapshot.start, self.symbols.len());
            }

            self.snapshot_observations.push((self.symbols.len(), snapshot.time));
            self.push_symbol(
                KernelDynamicSymbol {
                    start: snapshot.start,
                    len: snapshot.len,
                    name_id: snapshot_name_id,
                    kind: snapshot.kind,
                    load_time,
                    unload_time,
                    load_observed: false,
                    observed_unload_time: None,
                    observed_load_bound: None,
                });

            self.stats.snapshot_symbols += 1;
        }
    }

    /// Finds the generation containing `address` that was live at `time`.
    pub fn find(
        &self,
        address: u64,
        time: u64) -> Option<&KernelDynamicSymbol> {
        self.symbols
            .iter()
            .filter(|symbol| symbol.contains(address) && symbol.is_live_at(time))
            .max_by_key(|symbol| (symbol.load_time, symbol.load_observed))
    }

    /// Whether `address` lies inside any recorded generation or masked
    /// uncertain range.
    pub fn any_contains(
        &self,
        address: u64) -> bool {
        self.range_index().any_contains(address)
    }

    /// Whether `address` lies inside a generation still loaded at the end
    /// of tracking.
    pub fn open_contains(
        &self,
        address: u64) -> bool {
        self.range_index().open_contains(address)
    }

    /// Clips an inclusive `[start, end]` range so that it does not extend
    /// into any recorded generation or masked uncertain range that starts
    /// after `start`, nor past the end of one containing `start`.
    pub fn clip_end(
        &self,
        start: u64,
        end: u64) -> u64 {
        self.range_index().clip_end(start, end)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const X: u64 = 0xffffffffc0000000;
    const SEC: u64 = 1_000_000_000;

    fn names(symbols: &KernelDynamicSymbols, address: u64, time: u64) -> Option<usize> {
        symbols.find(address, time).map(|symbol| symbol.name_id())
    }

    #[test]
    fn overlap_index_matches_linear_scan() {
        let mut seed = 0xdead_beef_cafe_f00du64;
        let mut rand = move |n: u64| { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; seed % n };
        let kinds = [KernelDynamicSymbolKind::Bpf, KernelDynamicSymbolKind::OutOfLine];
        for _ in 0..500 {
            let mut symbols = KernelDynamicSymbols::new();
            let mut time = 0;
            for step in 0..rand(50) {
                time += rand(3);
                let address = X + rand(8) * 16;
                let len = 1 + rand(64);
                let kind = kinds[rand(2) as usize];
                let name = rand(4) as usize;
                match rand(3) {
                    0 => symbols.register(time, address, len, kind, name),
                    1 => symbols.unregister(time, address, len, kind, name),
                    _ => symbols.add_snapshot(rand(time + 1), address, len, kind, name),
                }
                if step % 7 == 0 { symbols.apply_snapshots(); }
                for _ in 0..4 {
                    let start = X + rand(200);
                    let end = start + 1 + rand(64);
                    let linear: Vec<_> = (0..symbols.symbols.len())
                        .filter(|index| symbols.symbols[*index].overlaps(start, end)).collect();
                    assert_eq!(linear, symbols.overlapping(start, end));
                    let mut open: Vec<_> = symbols.open.iter()
                        .filter(|(_, index)| symbols.symbols[**index].overlaps(start, end))
                        .map(|(start, index)| (*start, *index)).collect();
                    open.sort_unstable();
                    assert_eq!(open, symbols.open_overlapping(start, end));
                }
            }
        }
    }

    #[test]
    fn address_reuse_is_time_scoped() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        let mut symbols = KernelDynamicSymbols::new();

        symbols.register(SEC, X, 256, bpf, 1);
        symbols.unregister(2 * SEC, X, 256, bpf, 1);
        symbols.register(3 * SEC, X, 128, bpf, 2);
        symbols.unregister(4 * SEC, X, 128, bpf, 2);

        let at = X + 64;
        assert_eq!(None, names(&symbols, at, SEC / 2));
        assert_eq!(Some(1), names(&symbols, at, SEC + SEC / 2));
        assert_eq!(None, names(&symbols, at, 2 * SEC));
        assert_eq!(None, names(&symbols, at, 2 * SEC + SEC / 2));
        assert_eq!(Some(2), names(&symbols, at, 3 * SEC + SEC / 2));
        assert_eq!(None, names(&symbols, at, 4 * SEC));

        /* Exclusive end of B, but still inside A's old extent */
        assert_eq!(None, names(&symbols, X + 128, 3 * SEC + SEC / 2));
        assert_eq!(Some(1), names(&symbols, X + 128, SEC + SEC / 2));
        assert_eq!(None, names(&symbols, X + 256, SEC + SEC / 2));
        assert_eq!(None, names(&symbols, X - 1, SEC + SEC / 2));

        assert_eq!(2, symbols.stats().registers);
        assert_eq!(2, symbols.stats().unregisters);
    }

    #[test]
    fn unload_without_register_is_valid_until_unload() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        let mut symbols = KernelDynamicSymbols::new();

        symbols.unregister(5 * SEC, X, 64, bpf, 7);

        assert_eq!(Some(7), names(&symbols, X, 0));
        assert_eq!(Some(7), names(&symbols, X + 63, 5 * SEC - 1));
        assert_eq!(None, names(&symbols, X, 5 * SEC));
        assert!(!symbols.symbols()[0].load_observed());
        assert_eq!(1, symbols.stats().unmatched_unregisters);
    }

    #[test]
    fn unmatched_unregister_starts_after_prior_occupant() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        let mut symbols = KernelDynamicSymbols::new();

        symbols.register(SEC, X, 256, bpf, 1);
        symbols.unregister(2 * SEC, X, 256, bpf, 1);
        /* Register of the second program was lost */
        symbols.unregister(4 * SEC, X + 16, 32, bpf, 2);

        assert_eq!(Some(1), names(&symbols, X + 20, SEC + 1));
        assert_eq!(Some(2), names(&symbols, X + 20, 3 * SEC));
        assert_eq!(2 * SEC, symbols.symbols()[1].load_time());
    }

    #[test]
    fn unmatched_unregister_closes_overlapping_open_generation() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        let mut symbols = KernelDynamicSymbols::new();
        symbols.register(SEC, X, 256, bpf, 1);
        symbols.unregister(4 * SEC, X + 128, 64, bpf, 2);

        assert_eq!(Some(1), names(&symbols, X + 130, 3 * SEC));
        assert_eq!(None, names(&symbols, X + 130, 4 * SEC));
        assert_eq!(None, names(&symbols, X, 4 * SEC));
        assert_eq!(1, symbols.stats().implicit_unloads);
        assert!(!symbols.open_contains(X));
    }

    #[test]
    fn register_over_open_generation_closes_it() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        let mut symbols = KernelDynamicSymbols::new();

        symbols.register(SEC, X, 256, bpf, 1);
        /* Unregister of the first program was lost */
        symbols.register(3 * SEC, X + 128, 64, bpf, 2);

        assert_eq!(Some(1), names(&symbols, X + 130, 2 * SEC));
        assert_eq!(Some(2), names(&symbols, X + 130, 3 * SEC));
        assert_eq!(None, names(&symbols, X, 3 * SEC));
        assert_eq!(1, symbols.stats().implicit_unloads);
        assert!(!symbols.open_contains(X));
        assert!(symbols.open_contains(X + 128));
    }

    #[test]
    fn duplicates_and_invalid_records_are_ignored() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        let mut symbols = KernelDynamicSymbols::new();

        symbols.register(SEC, X, 64, bpf, 1);
        symbols.register(SEC, X, 64, bpf, 1);
        symbols.unregister(2 * SEC, X, 64, bpf, 1);
        symbols.unregister(2 * SEC, X, 64, bpf, 1);
        symbols.register(SEC, X, 0, bpf, 1);
        symbols.register(SEC, u64::MAX - 1, 16, bpf, 1);

        assert_eq!(1, symbols.symbols().len());
        assert_eq!(2, symbols.stats().duplicates);
        assert_eq!(2, symbols.stats().invalid);
        assert_eq!(Some(1), names(&symbols, X, SEC));
        assert_eq!(None, names(&symbols, X, 2 * SEC));
    }

    #[test]
    fn duplicate_lifecycle_records_require_matching_kind() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        let out_of_line = KernelDynamicSymbolKind::OutOfLine;
        let mut symbols = KernelDynamicSymbols::new();
        symbols.register(10, X, 64, bpf, 1);
        symbols.register(10, X, 64, out_of_line, 1);

        assert_eq!(out_of_line, symbols.find(X, 10).unwrap().kind());
        assert_eq!(2, symbols.stats().registers);
        assert_eq!(0, symbols.stats().duplicates);
        symbols.unregister(20, X, 64, bpf, 1);
        assert_eq!(1, symbols.stats().mismatched_unregisters);
        assert_eq!(1, symbols.stats().unmatched_unregisters);
        assert_eq!(0, symbols.stats().duplicates);
        assert!(symbols.symbols().iter().any(|symbol| symbol.kind() == bpf &&
            symbol.observed_unload_time == Some(20)));
        symbols.unregister(20, X, 64, bpf, 1);
        assert_eq!(1, symbols.stats().duplicates);
    }

    #[test]
    fn historical_unregister_duplicate_requires_matching_kind() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        let out_of_line = KernelDynamicSymbolKind::OutOfLine;
        let mut symbols = KernelDynamicSymbols::new();
        symbols.unregister(20, X, 64, bpf, 1);
        symbols.unregister(20, X, 64, out_of_line, 1);

        assert_eq!(2, symbols.stats().unmatched_unregisters);
        assert_eq!(0, symbols.stats().duplicates);
        assert!(symbols.symbols().iter().any(|symbol| symbol.kind() == out_of_line &&
            symbol.observed_unload_time == Some(20)));
        symbols.unregister(20, X, 64, out_of_line, 1);
        assert_eq!(1, symbols.stats().duplicates);
    }

    #[test]
    fn replay_preserves_invalid_snapshot_count() {
        let mut symbols = KernelDynamicSymbols::new();
        symbols.add_snapshot(SEC, X, 0, KernelDynamicSymbolKind::Bpf, 1);
        assert_eq!(1, symbols.stats().invalid);

        symbols.reset_for_replay();

        assert_eq!(1, symbols.stats().invalid);
    }

    #[test]
    fn clip_end_stops_at_dynamic_code() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        let mut symbols = KernelDynamicSymbols::new();

        symbols.register(SEC, X, 64, bpf, 1);
        symbols.unregister(2 * SEC, X, 64, bpf, 1);

        /* A preceding static symbol whose inferred extent covers X */
        assert_eq!(X - 1, symbols.clip_end(X - 0x100, X + 0x1000));
        /* A static symbol starting inside the extent is clipped to it */
        assert_eq!(X + 63, symbols.clip_end(X + 8, X + 0x1000));
        /* Unrelated symbols are untouched */
        assert_eq!(X + 0x2000, symbols.clip_end(X + 0x1000, X + 0x2000));
    }

    #[test]
    fn range_queries_handle_overlaps_and_uncertain_ranges() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        let mut symbols = KernelDynamicSymbols::new();
        symbols.register(SEC, X, 256, bpf, 1);
        symbols.unregister(2 * SEC, X, 256, bpf, 1);
        symbols.register(3 * SEC, X + 128, 64, bpf, 2);
        symbols.register(4 * SEC, X + 512, 16, bpf, 3);
        symbols.mask_uncertain_range(X + 540, 8);
        let open: Vec<usize> = symbols.open.values().copied().collect();
        let ranges: Vec<(u64, u64, bool)> = symbols.symbols().iter().enumerate()
            .map(|(i, symbol)| (symbol.start(), symbol.end(), open.contains(&i)))
            .chain([(X + 540, X + 547, false)])
            .collect();
        assert_eq!(2, open.len());
        for offset in 0..600 {
            let address = X - 1 + offset;
            let mut end = X + 600;
            for &(start, range_end, _) in &ranges {
                if start > address {
                    if start <= end { end = start - 1; }
                } else if address <= range_end {
                    end = end.min(range_end);
                }
            }
            assert_eq!(ranges.iter().any(|r| r.0 <= address && address <= r.1),
                symbols.any_contains(address));
            assert_eq!(ranges.iter().any(|r| r.2 && r.0 <= address && address <= r.1),
                symbols.open_contains(address));
            assert_eq!(end, symbols.clip_end(address, X + 600));
        }
    }

    #[test]
    fn range_index_updates_after_lifecycle_and_snapshot_changes() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        let mut symbols = KernelDynamicSymbols::new();
        assert!(!symbols.range_index().any_contains(X));
        symbols.register(10, X, 64, bpf, 1);
        assert!(symbols.range_index().open_contains(X));
        symbols.unregister(20, X, 64, bpf, 1);
        assert!(symbols.range_index().any_contains(X));
        assert!(!symbols.range_index().open_contains(X));
        symbols.add_snapshot(30, X + 128, 64, bpf, 2);
        symbols.apply_snapshots();
        assert!(symbols.range_index().open_contains(X + 128));
    }

    #[test]
    fn snapshot_without_records_stays_open() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        let mut symbols = KernelDynamicSymbols::new();

        symbols.add_snapshot(SEC, X, 64, bpf, 1);
        symbols.apply_snapshots();

        assert_eq!(Some(1), names(&symbols, X, 0));
        assert_eq!(Some(1), names(&symbols, X + 63, 10 * SEC));
        assert!(symbols.open_contains(X + 63));
        assert_eq!(1, symbols.stats().snapshot_symbols);
    }

    #[test]
    fn snapshot_matching_later_registration_does_not_backdate_across_unload() {
        let mut symbols = KernelDynamicSymbols::new();
        let bpf = KernelDynamicSymbolKind::Bpf;
        symbols.register(1, X, 64, bpf, 1);
        symbols.unregister(5, X, 64, bpf, 1);
        symbols.register(30, X, 64, bpf, 2);
        symbols.add_snapshot(25, X, 64, bpf, 2);
        symbols.apply_snapshots();

        assert_eq!(Some(1), names(&symbols, X, 4));
        assert_eq!(None, names(&symbols, X, 5));
        assert_eq!(None, names(&symbols, X, 24));
        assert_eq!(Some(2), names(&symbols, X, 25));
        assert_eq!(Some(2), names(&symbols, X, 29));
        assert_eq!(Some(2), names(&symbols, X, 30));
        assert_eq!(Some(2), names(&symbols, X, 40));
    }

    #[test]
    fn snapshot_bounded_by_surrounding_generations() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        let mut symbols = KernelDynamicSymbols::new();

        /* Unloaded before the snapshot; a register for 2 was never seen */
        symbols.unregister(SEC, X, 64, bpf, 9);
        /* Program 2 unloaded and its address reused by 3 after the snapshot */
        symbols.register(5 * SEC, X, 32, bpf, 3);
        symbols.add_snapshot(3 * SEC, X, 64, bpf, 2);
        symbols.apply_snapshots();

        assert_eq!(Some(9), names(&symbols, X, SEC - 1));
        assert_eq!(Some(2), names(&symbols, X, SEC));
        assert_eq!(Some(2), names(&symbols, X + 40, 4 * SEC));
        assert_eq!(Some(3), names(&symbols, X, 5 * SEC));
        assert_eq!(None, names(&symbols, X + 40, 5 * SEC));
        assert!(!symbols.open_contains(X + 40));
    }

    #[test]
    fn snapshot_described_by_records_is_ignored() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        let mut symbols = KernelDynamicSymbols::new();

        /* Loaded before tracking, unloaded during it */
        symbols.unregister(4 * SEC, X, 64, bpf, 1);
        /* Loaded during tracking, before the snapshot */
        symbols.register(SEC, X + 0x100, 64, bpf, 2);
        symbols.add_snapshot(2 * SEC, X, 64, bpf, 1);
        symbols.add_snapshot(2 * SEC, X + 0x100, 64, bpf, 2);
        symbols.apply_snapshots();

        assert_eq!(2, symbols.symbols().len());
        assert_eq!(0, symbols.stats().snapshot_symbols);
        assert_eq!(None, names(&symbols, X, 4 * SEC));
    }

    #[test]
    fn snapshot_reconciles_conflicting_generation_and_lost_register() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        let mut symbols = KernelDynamicSymbols::new();
        symbols.register(SEC, X, 256, bpf, 1);
        symbols.unregister(4 * SEC, X + 128, 64, bpf, 2);
        symbols.add_snapshot(2 * SEC, X + 128, 64, bpf, 2);
        symbols.apply_snapshots();

        assert_eq!(Some(1), names(&symbols, X + 130, 2 * SEC - 1));
        assert_eq!(Some(2), names(&symbols, X + 130, 2 * SEC));
        assert_eq!(Some(2), names(&symbols, X + 130, 3 * SEC));
        assert_eq!(None, names(&symbols, X + 130, 4 * SEC));
        assert_eq!(None, names(&symbols, X, 2 * SEC));
    }

    #[test]
    fn snapshot_closes_conflicting_open_generation() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        let mut symbols = KernelDynamicSymbols::new();
        symbols.register(SEC, X, 64, bpf, 1);
        symbols.add_snapshot(2 * SEC, X, 64, bpf, 2);
        symbols.apply_snapshots();
        assert_eq!(Some(1), names(&symbols, X, 2 * SEC - 1));
        assert_eq!(Some(2), names(&symbols, X, 2 * SEC));
        assert_eq!(Some(2), names(&symbols, X, 3 * SEC));
        assert_eq!(1, symbols.stats().implicit_unloads);
    }

    #[test]
    fn tied_snapshot_does_not_retire_distinct_replacement() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        let mut symbols = KernelDynamicSymbols::new();
        symbols.register(10, X, 64, bpf, 1);
        symbols.unregister(20, X, 64, bpf, 1);
        symbols.register(20, X, 64, bpf, 2);
        symbols.add_snapshot(20, X, 64, bpf, 1);
        symbols.apply_snapshots();

        assert_eq!(Some(2), names(&symbols, X, 20));
        assert_eq!(Some(2), names(&symbols, X, 21));
        assert_eq!(None, symbols.symbols().iter()
            .find(|symbol| symbol.name_id() == 2).unwrap().unload_time());
    }

    #[test]
    fn tied_snapshot_outside_later_unloaded_replacement_keeps_lifetime() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        let mut symbols = KernelDynamicSymbols::new();
        symbols.register(10, X, 64, bpf, 1);
        symbols.unregister(20, X, 64, bpf, 1);
        symbols.register(20, X, 32, bpf, 2);
        symbols.unregister(40, X, 32, bpf, 2);
        symbols.add_snapshot(20, X, 64, bpf, 1);
        symbols.apply_snapshots();

        assert_eq!(Some(1), names(&symbols, X + 48, 20));
        assert_eq!(Some(2), names(&symbols, X, 30));
        assert_eq!(None, names(&symbols, X + 48, 21));
    }

    #[test]
    fn unregister_after_tied_implicit_retire_is_observed() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        let mut symbols = KernelDynamicSymbols::new();
        symbols.register(10, X, 64, bpf, 1);
        symbols.register(40, X + 32, 64, bpf, 2);
        symbols.unregister(40, X, 64, bpf, 1);

        let a = symbols.symbols().iter().find(|symbol| symbol.name_id() == 1).unwrap();
        assert_eq!(Some(40), a.observed_unload_time);
        assert_eq!(1, symbols.stats().unregisters);
        assert_eq!(0, symbols.stats().duplicates);
        assert_eq!(Some(2), names(&symbols, X + 48, 50));
    }

    #[test]
    fn tied_snapshot_does_not_name_nameless_replacement() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        let mut symbols = KernelDynamicSymbols::new();
        symbols.register(10, X, 64, bpf, 1);
        symbols.unregister(20, X, 64, bpf, 1);
        symbols.register(20, X, 64, bpf, 3);
        symbols.unregister(40, X, 64, bpf, 3);
        symbols.add_snapshot(20, X, 64, bpf, 1);
        symbols.apply_snapshots_with(|_, _| false, |name| name == 3);

        assert_eq!(Some(3), names(&symbols, X, 30));
        assert_eq!(Some(1), names(&symbols, X, 15));
    }

    #[test]
    fn tied_synthesized_snapshot_uses_recorded_generation_name() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        let mut symbols = KernelDynamicSymbols::new();
        symbols.register(10, X, 64, bpf, 1);
        symbols.unregister(20, X, 64, bpf, 1);
        symbols.add_snapshot_with_name_certainty(20, X, 64, bpf, 2, false, true);
        symbols.apply_snapshots_with(|actual, snapshot| actual == 1 && snapshot == 2, |_| false);

        assert_eq!(Some(1), names(&symbols, X, 20));
    }

    #[test]
    fn snapshot_preserves_mismatched_unregister_at_same_address() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        let mut symbols = KernelDynamicSymbols::new();
        symbols.register(SEC, X, 256, bpf, 1);
        symbols.unregister(4 * SEC, X, 64, bpf, 2);
        symbols.add_snapshot(2 * SEC, X, 64, bpf, 2);
        symbols.apply_snapshots();
        assert_eq!(Some(1), names(&symbols, X, 2 * SEC - 1));
        assert_eq!(Some(2), names(&symbols, X, 2 * SEC));
        assert_eq!(None, names(&symbols, X, 4 * SEC));
        assert_eq!(1, symbols.stats().mismatched_unregisters);
    }

    #[test]
    fn snapshot_preserves_later_unmatched_unregister_and_unknown_transition() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        let mut symbols = KernelDynamicSymbols::new();
        symbols.unregister(40, X + 16, 32, bpf, 2);
        symbols.add_snapshot(25, X, 64, bpf, 1);
        symbols.add_snapshot(30, X, 64, bpf, 1);
        symbols.apply_snapshots();

        assert_eq!(None, names(&symbols, X + 16, 24));
        assert_eq!(Some(1), names(&symbols, X + 16, 25));
        assert_eq!(None, names(&symbols, X + 16, 26));
        assert_eq!(Some(1), names(&symbols, X + 16, 30));
        assert_eq!(None, names(&symbols, X + 16, 31));
        assert_eq!(None, names(&symbols, X + 16, 40));
        assert_eq!(None, names(&symbols, X + 16, 41));
        assert!(!symbols.open_contains(X));
    }

    #[test]
    fn snapshot_preserves_later_unregister_when_generation_already_described() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        let mut symbols = KernelDynamicSymbols::new();
        symbols.register(10, X, 64, bpf, 1);
        symbols.unregister(40, X + 16, 32, bpf, 2);
        symbols.add_snapshot(25, X, 64, bpf, 1);
        symbols.apply_snapshots();

        assert_eq!(Some(1), names(&symbols, X, 24));
        assert_eq!(Some(1), names(&symbols, X, 25));
        assert_eq!(None, names(&symbols, X, 26));
        assert_eq!(None, names(&symbols, X + 16, 40));
    }

    #[test]
    fn snapshot_keeps_recorded_lifetime_before_later_unmatched_unregister() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        for (offset, len) in [(0, 64), (0, 32), (16, 32)] {
            let mut symbols = KernelDynamicSymbols::new();
            symbols.register(10, X, 64, bpf, 1);
            symbols.unregister(40, X, 64, bpf, 1);
            symbols.unregister(50, X + offset, len, bpf, 2);
            symbols.add_snapshot(25, X, 64, bpf, 1);
            symbols.apply_snapshots();

            assert_eq!(Some(1), names(&symbols, X + offset, 10));
            assert_eq!(Some(1), names(&symbols, X + offset, 25));
            assert_eq!(Some(1), names(&symbols, X + offset, 30));
            assert_eq!(Some(1), names(&symbols, X + offset, 39));
            assert_eq!(Some(2), names(&symbols, X + offset, 40));
            assert_eq!(None, names(&symbols, X + offset, 50));
        }
    }

    #[test]
    fn implicit_retirement_does_not_bound_a_later_unmatched_generation() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        let mut symbols = KernelDynamicSymbols::new();
        symbols.register(10, X, 64, bpf, 1);
        symbols.unregister(50, X, 32, bpf, 2);
        symbols.add_snapshot(25, X, 64, bpf, 1);
        symbols.apply_snapshots();

        assert_eq!(Some(1), names(&symbols, X, 25));
        assert_eq!(None, names(&symbols, X, 26));
        assert_eq!(None, names(&symbols, X, 49));
        assert_eq!(None, names(&symbols, X, 50));
    }

    #[test]
    fn snapshot_preserves_observed_conflicting_generation_before_snapshot() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        let mut symbols = KernelDynamicSymbols::new();
        symbols.register(10, X, 64, bpf, 2);
        symbols.unregister(40, X, 64, bpf, 2);
        symbols.add_snapshot(25, X, 64, bpf, 1);
        symbols.apply_snapshots();

        assert_eq!(Some(2), names(&symbols, X, 24));
        assert_eq!(Some(1), names(&symbols, X, 25));
        assert_eq!(None, names(&symbols, X, 26));
        assert_eq!(None, names(&symbols, X, 40));
    }

    #[test]
    fn snapshot_still_uses_observed_later_registration_as_boundary() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        let mut symbols = KernelDynamicSymbols::new();
        symbols.register(30, X, 64, bpf, 2);
        symbols.unregister(40, X, 64, bpf, 2);
        symbols.add_snapshot(25, X, 64, bpf, 1);
        symbols.apply_snapshots();

        assert_eq!(Some(1), names(&symbols, X, 29));
        assert_eq!(Some(2), names(&symbols, X, 30));
        assert_eq!(None, names(&symbols, X, 40));
    }

    #[test]
    fn snapshot_after_conflict_can_match_preserved_unregister() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        let mut symbols = KernelDynamicSymbols::new();
        symbols.unregister(40, X, 64, bpf, 2);
        symbols.add_snapshot(25, X, 64, bpf, 1);
        symbols.add_snapshot(35, X, 64, bpf, 2);
        symbols.apply_snapshots();

        assert_eq!(Some(1), names(&symbols, X, 25));
        assert_eq!(None, names(&symbols, X, 34));
        assert_eq!(Some(2), names(&symbols, X, 35));
        assert_eq!(Some(2), names(&symbols, X, 39));
        assert_eq!(None, names(&symbols, X, 40));
    }

    #[test]
    fn later_snapshot_starts_after_preserved_unregister() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        for separate_passes in [false, true] {
            let mut symbols = KernelDynamicSymbols::new();
            symbols.unregister(40, X + 16, 32, bpf, 2);
            symbols.add_snapshot(25, X, 64, bpf, 1);
            if separate_passes {
                symbols.apply_snapshots();
            }
            symbols.add_snapshot(45, X, 64, bpf, 3);
            symbols.apply_snapshots();

            assert_eq!(Some(1), names(&symbols, X + 16, 25));
            assert_eq!(None, names(&symbols, X + 16, 26));
            assert_eq!(None, names(&symbols, X + 16, 39));
            assert_eq!(Some(3), names(&symbols, X + 16, 40));
            assert_eq!(Some(3), names(&symbols, X + 16, 45));
        }
    }

    #[test]
    fn conflicting_snapshots_keep_earlier_observations() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        for separate_passes in [false, true] {
            let mut symbols = KernelDynamicSymbols::new();
            symbols.unregister(40, X, 64, bpf, 2);
            symbols.add_snapshot(20, X, 64, bpf, 2);
            symbols.add_snapshot(22, X, 64, bpf, 2);
            if separate_passes {
                symbols.apply_snapshots();
            }
            symbols.add_snapshot(25, X, 64, bpf, 1);
            symbols.apply_snapshots();

            assert_eq!(Some(2), names(&symbols, X, 20));
            assert_eq!(None, names(&symbols, X, 21));
            assert_eq!(Some(2), names(&symbols, X, 22));
            assert_eq!(None, names(&symbols, X, 23));
            assert_eq!(Some(1), names(&symbols, X, 25));
            assert_eq!(None, names(&symbols, X, 26));
            assert_eq!(None, names(&symbols, X, 40));
        }
    }

    #[test]
    fn conflicting_snapshot_only_generations_leave_unobserved_gap_unknown() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        for separate_passes in [false, true] {
            for (offset, len) in [(0, 64), (16, 32)] {
                let mut symbols = KernelDynamicSymbols::new();
                symbols.add_snapshot(20, X, 64, bpf, 1);
                symbols.add_snapshot(23, X, 64, bpf, 1);
                if separate_passes {
                    symbols.apply_snapshots();
                }
                symbols.add_snapshot(30, X + offset, len, bpf, 2);
                symbols.apply_snapshots();

                assert_eq!(Some(1), names(&symbols, X + offset, 20));
                assert_eq!(Some(1), names(&symbols, X + offset, 23));
                assert_eq!(None, names(&symbols, X + offset, 24));
                assert_eq!(None, names(&symbols, X + offset, 29));
                assert_eq!(Some(2), names(&symbols, X + offset, 30));
                assert_eq!(Some(2), names(&symbols, X + offset, 31));
            }
        }
    }

    #[test]
    fn incremental_older_snapshot_preserves_later_observation() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        for (offset, len) in [(0, 64), (16, 32)] {
            let mut symbols = KernelDynamicSymbols::new();
            symbols.add_snapshot(30, X + offset, len, bpf, 2);
            symbols.apply_snapshots();
            symbols.add_snapshot(20, X, 64, bpf, 1);
            symbols.apply_snapshots();

            assert_eq!(Some(1), names(&symbols, X + offset, 20));
            assert_eq!(None, names(&symbols, X + offset, 21));
            assert_eq!(None, names(&symbols, X + offset, 29));
            assert_eq!(Some(2), names(&symbols, X + offset, 30));
            assert_eq!(Some(2), names(&symbols, X + offset, 31));
        }
    }

    #[test]
    fn incremental_snapshot_replay_preserves_later_records_and_invalid_counts() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        let mut symbols = KernelDynamicSymbols::new();
        symbols.add_snapshot(30, X, 64, bpf, 2);
        symbols.apply_snapshots();
        symbols.register(35, X, 64, bpf, 3);
        symbols.register(36, X, 0, bpf, 4);
        symbols.unregister(40, X, 64, bpf, 3);
        symbols.add_snapshot(10, X, 0, bpf, 4);
        symbols.add_snapshot(20, X, 64, bpf, 1);
        symbols.apply_snapshots();

        assert_eq!(Some(1), names(&symbols, X, 20));
        assert_eq!(None, names(&symbols, X, 21));
        assert_eq!(Some(2), names(&symbols, X, 30));
        assert_eq!(Some(2), names(&symbols, X, 34));
        assert_eq!(Some(3), names(&symbols, X, 35));
        assert_eq!(None, names(&symbols, X, 40));
        assert_eq!(2, symbols.stats().invalid);
        assert_eq!(1, symbols.stats().registers);
        assert_eq!(1, symbols.stats().unregisters);
    }

    #[test]
    fn post_snapshot_records_reconcile_without_new_valid_snapshots() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        for observed_register in [false, true] {
            for invalid_snapshot in [false, true] {
                let mut ordered = KernelDynamicSymbols::new();
                let mut incremental = KernelDynamicSymbols::new();
                ordered.add_snapshot(20, X, 64, bpf, 1);
                incremental.add_snapshot(20, X, 64, bpf, 1);
                incremental.apply_snapshots();
                incremental.range_index();

                for symbols in [&mut ordered, &mut incremental] {
                    if observed_register {
                        symbols.register(10, X, 64, bpf, 2);
                    }
                    symbols.unregister(40, X, 64, bpf, 2);
                    if invalid_snapshot {
                        symbols.add_snapshot(25, X, 0, bpf, 3);
                    }
                }
                ordered.apply_snapshots();
                incremental.range_index();
                incremental.apply_snapshots();

                for time in [0, 10, 19, 20, 21, 39, 40] {
                    assert_eq!(names(&ordered, X, time), names(&incremental, X, time),
                        "registered={observed_register}, invalid={invalid_snapshot}, time={time}");
                }
                assert_eq!(ordered.symbols(), incremental.symbols());
                assert_eq!(ordered.stats(), incremental.stats());
                assert_eq!(ordered.open_contains(X), incremental.open_contains(X));
                assert_eq!(ordered.range_index().open_contains(X),
                    incremental.range_index().open_contains(X));

                let symbols = incremental.symbols().to_vec();
                let stats = incremental.stats().clone();
                incremental.apply_snapshots();
                assert_eq!(symbols, incremental.symbols());
                assert_eq!(&stats, incremental.stats());
            }
        }
    }

    #[test]
    fn repeated_reconciliation_retains_records_and_invalid_snapshot_count() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        let mut incremental = KernelDynamicSymbols::new();
        incremental.add_snapshot(20, X, 64, bpf, 1);
        incremental.apply_snapshots();
        incremental.unregister(40, X, 64, bpf, 2);
        incremental.apply_snapshots();
        incremental.add_snapshot(25, X, 0, bpf, 9);
        incremental.apply_snapshots();
        assert_eq!(1, incremental.stats().invalid);
        incremental.register(50, X, 64, bpf, 3);
        incremental.apply_snapshots();
        incremental.unregister(60, X, 64, bpf, 3);
        incremental.apply_snapshots();
        incremental.add_snapshot(45, X, 64, bpf, 4);
        incremental.apply_snapshots();

        let mut ordered = KernelDynamicSymbols::new();
        ordered.unregister(40, X, 64, bpf, 2);
        ordered.register(50, X, 64, bpf, 3);
        ordered.unregister(60, X, 64, bpf, 3);
        ordered.add_snapshot(20, X, 64, bpf, 1);
        ordered.add_snapshot(25, X, 0, bpf, 9);
        ordered.add_snapshot(45, X, 64, bpf, 4);
        ordered.apply_snapshots();

        assert_eq!(ordered.symbols(), incremental.symbols());
        assert_eq!(ordered.stats(), incremental.stats());
        for time in [19, 20, 21, 39, 40, 45, 50, 59, 60] {
            assert_eq!(names(&ordered, X, time), names(&incremental, X, time), "time={time}");
        }
    }

    #[test]
    fn older_incremental_snapshot_matches_ordered_reconciliation_with_unregister() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        let mut ordered = KernelDynamicSymbols::new();
        let mut incremental = KernelDynamicSymbols::new();
        for symbols in [&mut ordered, &mut incremental] {
            symbols.unregister(40, X + 16, 32, bpf, 2);
        }
        ordered.add_snapshot(20, X, 64, bpf, 1);
        ordered.add_snapshot(30, X + 16, 32, bpf, 2);
        ordered.apply_snapshots();
        incremental.add_snapshot(30, X + 16, 32, bpf, 2);
        incremental.apply_snapshots();
        incremental.add_snapshot(20, X, 64, bpf, 1);
        incremental.apply_snapshots();

        for address in [X, X + 16, X + 63] {
            for time in [19, 20, 21, 29, 30, 39, 40] {
                assert_eq!(names(&ordered, address, time), names(&incremental, address, time),
                    "address {address:#x}, time {time}");
            }
        }
        assert_eq!(Some(1), names(&incremental, X + 16, 20));
        assert_eq!(Some(2), names(&incremental, X + 16, 30));
    }

    #[test]
    fn unregister_at_snapshot_time_bounds_the_previous_generation() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        let mut symbols = KernelDynamicSymbols::new();
        symbols.unregister(25, X, 64, bpf, 2);
        symbols.add_snapshot(25, X, 64, bpf, 1);
        symbols.apply_snapshots();

        assert_eq!(Some(2), names(&symbols, X, 24));
        assert_eq!(Some(1), names(&symbols, X, 25));
        assert_eq!(Some(1), names(&symbols, X, 40));
    }

    #[test]
    fn matching_snapshot_at_unregister_time_does_not_reopen_generation() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        for observed_register in [false, true] {
            let mut symbols = KernelDynamicSymbols::new();
            if observed_register {
                symbols.register(10, X, 64, bpf, 1);
            }
            symbols.unregister(20, X, 64, bpf, 1);
            symbols.add_snapshot(20, X, 64, bpf, 1);
            symbols.apply_snapshots();

            assert_eq!(Some(1), names(&symbols, X, 19));
            assert_eq!(Some(1), names(&symbols, X, 20));
            assert_eq!(None, names(&symbols, X, 21));
            assert!(!symbols.range_index().open_contains(X));
        }
    }

    #[test]
    fn snapshot_at_unregister_time_preserves_new_observed_generation() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        let mut symbols = KernelDynamicSymbols::new();
        symbols.register(10, X, 64, bpf, 1);
        symbols.unregister(20, X, 64, bpf, 1);
        symbols.register(20, X, 64, bpf, 1);
        symbols.add_snapshot(20, X, 64, bpf, 1);
        symbols.apply_snapshots();

        assert_eq!(Some(1), names(&symbols, X, 19));
        assert_eq!(Some(1), names(&symbols, X, 20));
        assert_eq!(Some(1), names(&symbols, X, 21));
        assert!(symbols.range_index().open_contains(X));
    }

    #[test]
    fn synthesized_snapshot_matching_tag_at_unregister_time_is_bounded() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        let mut symbols = KernelDynamicSymbols::new();
        symbols.register(10, X, 64, bpf, 1);
        symbols.unregister(20, X, 64, bpf, 1);
        symbols.add_snapshot_with_name_certainty(20, X, 64, bpf, 2, false, true);
        symbols.apply_snapshots_with(|_, _| true, |_| false);

        assert_eq!(Some(1), names(&symbols, X, 19));
        assert_eq!(Some(1), names(&symbols, X, 20));
        assert_eq!(None, names(&symbols, X, 21));
    }

    #[test]
    fn snapshot_at_unnamed_unregister_time_is_bounded() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        for observed_register in [false, true] {
            let mut symbols = KernelDynamicSymbols::new();
            if observed_register {
                symbols.register(10, X, 64, bpf, 1);
            }
            symbols.unregister(20, X, 64, bpf, 1);
            symbols.add_snapshot(20, X, 64, bpf, 2);
            symbols.apply_snapshots_with(|_, _| false, |name| name == 1);

            assert_eq!(Some(1), names(&symbols, X, 19));
            assert_eq!(Some(2), names(&symbols, X, 20));
            assert_eq!(None, names(&symbols, X, 21));
        }
    }

    #[test]
    fn snapshot_identifies_preloaded_unnamed_generation_until_unregister() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        for prior in [false, true] {
            let mut symbols = KernelDynamicSymbols::new();
            if prior {
                symbols.register(5, X, 64, bpf, 3);
                symbols.unregister(10, X, 64, bpf, 3);
            }
            symbols.unregister(40, X, 64, bpf, 1);
            symbols.add_snapshot_with_name_certainty(20, X, 64, bpf, 2, false, true);
            symbols.apply_snapshots_with(|_, _| false, |name| name == 1);

            assert_eq!(Some(if prior { 3 } else { 2 }), names(&symbols, X, 9));
            for time in [10, 20, 39] {
                assert_eq!(Some(2), names(&symbols, X + 63, time));
            }
            assert_eq!(None, names(&symbols, X, 40));
            assert_eq!(0, symbols.stats().snapshot_symbols);
        }
    }

    #[test]
    fn unnamed_unregister_does_not_merge_conflicting_snapshot_evidence() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        for separate_passes in [false, true] {
            let mut symbols = KernelDynamicSymbols::new();
            symbols.unregister(40, X, 64, bpf, 1);
            symbols.add_snapshot(20, X, 64, bpf, 2);
            if separate_passes {
                symbols.apply_snapshots_with(|_, _| false, |name| name == 1);
            }
            symbols.add_snapshot(25, X, 64, bpf, 3);
            symbols.apply_snapshots_with(|_, _| false, |name| name == 1);

            assert_eq!(Some(2), names(&symbols, X, 20));
            assert_eq!(None, names(&symbols, X, 21));
            assert_eq!(Some(3), names(&symbols, X, 25));
            assert_eq!(None, names(&symbols, X, 26));
            assert_eq!(None, names(&symbols, X, 40));
        }
    }

    #[test]
    fn unnamed_unregister_does_not_merge_overlapping_lifecycle_evidence() {
        let bpf = KernelDynamicSymbolKind::Bpf;
        for exact in [false, true] {
            let mut symbols = KernelDynamicSymbols::new();
            symbols.register(10, X, 64, bpf, 3);
            symbols.unregister(40, X + 16, 32, bpf, 1);
            symbols.add_snapshot_with_name_certainty(20, X + 16, 32, bpf, 2, exact, false);
            symbols.apply_snapshots_with(|_, _| false, |name| name == 1);

            assert_eq!(Some(3), names(&symbols, X + 16, 19));
            assert_eq!(Some(2), names(&symbols, X + 16, 20));
            assert_eq!(None, names(&symbols, X + 16, 21));
            assert_eq!(None, names(&symbols, X + 16, 39));
            assert_eq!(None, names(&symbols, X + 16, 40));
        }
    }
}
