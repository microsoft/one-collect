// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Time-scoped tracking of dynamic kernel symbols.
//!
//! Dynamic kernel code (BPF JIT images, BPF trampolines and dispatchers)
//! can be loaded and unloaded while a trace is being recorded.
//! `/proc/kallsyms` only describes what is loaded when it is read, which
//! for exports is after recording stops. Code that was unloaded before then
//! would otherwise be unknown, or worse, attributed to whichever symbol
//! happened to precede it in kallsyms at finalization time.
//!
//! [`DynamicKernelSymbols`] collects load and unload events and
//! observations of already loaded symbols, and builds a load history of one
//! [`DynamicKernelSymbol`] per load so that samples can
//! be resolved against the code that was actually present when they were
//! taken. It is filled while recording and passed to
//! [`ExportMachine::add_kernel_mappings_with`](super::ExportMachine::add_kernel_mappings_with).

use tracing::{info, warn};

use crate::intern::InternedStrings;

mod events;
mod history;
#[cfg(target_os = "linux")]
pub(crate) mod names;
mod ranges;
#[cfg(target_os = "linux")]
mod samples;

use events::{LoadUnloadEvent, LoadUnloadEvents};
use history::LoadHistory;
pub use history::{DynamicKernelSymbol, DynamicKernelSymbolKind, DynamicKernelSymbolStats};
pub(crate) use ranges::DynamicKernelRangeIndex;
#[cfg(target_os = "linux")]
pub(crate) use samples::{count_ambiguous_dynamic_kernel_addresses, DynamicKernelSampleIndex};

/// How exactly the name of a loaded symbol is known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotName {
    /// The name is the kernel's name for the symbol.
    Exact,
    /// The kernel's name could not be read, so the name was synthesized
    /// (e.g. from a BPF program's tag and its truncated program name).
    /// `tag_known` indicates whether the BPF tag in the name is reliable.
    Synthesized { tag_known: bool },
}

/// Dynamic kernel symbols and their load history.
///
/// Fill it with [`Self::add_event`] and [`Self::add_loaded_symbol`] in any
/// order, then call [`Self::build_history`] before lookups. Kernel mapping
/// finalization builds it automatically. Names are IDs in the string
/// table of the [`ExportMachine`](super::ExportMachine) it is used with.
#[derive(Default)]
pub struct DynamicKernelSymbols {
    capture_start_time: u64,
    events: LoadUnloadEvents,
    history: LoadHistory,
}

impl DynamicKernelSymbols {
    /// `capture_start_time` is the timestamp at which capture of load and
    /// unload events started. Earlier events are ignored, and symbols are
    /// not considered loaded before it.
    pub fn new(capture_start_time: u64) -> Self {
        Self {
            capture_start_time,
            ..Default::default()
        }
    }

    /// The timestamp at which capture of load and unload events started.
    pub fn capture_start_time(&self) -> u64 { self.capture_start_time }

    #[cfg(target_os = "linux")]
    pub(crate) fn set_capture_start_time(&mut self, time: u64) {
        self.capture_start_time = time;
    }

    /// Records that `name_id` was loaded (or unloaded, when `unload` is
    /// true) at `[address, address + len)` at `time`. Events may be added
    /// in any order; they are replayed in timestamp order by
    /// [`Self::build_history`]. The extent is treated as exact.
    pub fn add_event(
        &mut self,
        time: u64,
        address: u64,
        len: u64,
        kind: DynamicKernelSymbolKind,
        unload: bool,
        name_id: usize) {
        self.push_event(time, address, len, kind, unload, name_id, false, false);
    }

    /// Records a `PERF_RECORD_KSYMBOL` event. The kernel reports the size of
    /// a whole BPF trampoline image rather than of the code in it, so a
    /// trampoline's extent is reduced to its first byte and the reported
    /// range is masked as uncertain. `name` is interned in `strings`.
    #[cfg(target_os = "linux")]
    pub(crate) fn add_ksymbol_record(
        &mut self,
        time: u64,
        address: u64,
        len: u64,
        kind: DynamicKernelSymbolKind,
        unload: bool,
        name: &str,
        strings: &mut InternedStrings) {
        if time < self.capture_start_time {
            return;
        }
        let name_id = strings.to_id(name);
        let extent_normalized = names::bpf_function_name(name)
            .is_some_and(|function| function.starts_with(names::BPF_TRAMPOLINE_PREFIX)) && len != 0 &&
            address.checked_add(len).is_some();
        let len = if extent_normalized {
            self.history.mask_uncertain_range(address, len);
            1
        } else {
            len
        };
        self.push_event(time, address, len, kind, unload, name_id, true, extent_normalized);
    }

    fn push_event(
        &mut self,
        time: u64,
        address: u64,
        len: u64,
        kind: DynamicKernelSymbolKind,
        unload: bool,
        name_id: usize,
        is_perf: bool,
        perf_extent_normalized: bool) {
        if time < self.capture_start_time {
            return;
        }
        self.events.push(LoadUnloadEvent {
            time, address, len, kind, unregister: unload, name_id, is_perf, perf_extent_normalized,
        });
    }

    /// Records that `name_id` was observed loaded at `[address, address + len)`
    /// at `time`, e.g. by enumerating already loaded BPF programs. This may
    /// be called at any point relative to events.
    pub fn add_loaded_symbol(
        &mut self,
        time: u64,
        address: u64,
        len: u64,
        kind: DynamicKernelSymbolKind,
        name_id: usize,
        name: SnapshotName) {
        self.history.add_loaded_symbol(time, address, len, kind, name_id, name);
        self.events.mark_needs_replay();
    }

    /// Builds the load history from all events and loaded symbols added so
    /// far. It can be called again after adding more; each call rebuilds
    /// from everything added. `strings` is the table the name IDs were
    /// interned in.
    pub fn build_history(
        &mut self,
        strings: &InternedStrings) {
        self.events.replay_into(&mut self.history);

        #[cfg(target_os = "linux")]
        self.history.apply_snapshots_with(
            |left, right| {
                match (strings.from_id(left), strings.from_id(right)) {
                    (Ok(left), Ok(right)) => names::bpf_identity_tag(left).zip(names::bpf_identity_tag(right))
                        .is_some_and(|(left, right)| left == right),
                    _ => false,
                }
            },
            |name| matches!(strings.from_id(name), Ok(name) if names::bpf_function_name(name) == Some("")));

        #[cfg(not(target_os = "linux"))]
        {
            let _ = strings;
            self.history.apply_snapshots_with(|_, _| false, |_| false);
        }

        self.log_stats();
    }

    fn log_stats(&self) {
        if self.is_empty() {
            return;
        }
        let stats = self.stats();

        info!("Dynamic kernel symbols: generations={}, registers={}, unregisters={}, \
            unmatched_unregisters={}, implicit_unloads={}, mismatched_unregisters={}, \
            duplicates={}, invalid={}, snapshot_symbols={}",
            self.symbols().len(), stats.registers, stats.unregisters,
            stats.unmatched_unregisters, stats.implicit_unloads,
            stats.mismatched_unregisters, stats.duplicates, stats.invalid,
            stats.snapshot_symbols);

        if stats.implicit_unloads != 0 || stats.mismatched_unregisters != 0 {
            warn!("Dynamic kernel symbol records were lost or inconsistent, \
                some BPF frames may be attributed with approximate load times");
        }
    }

    pub fn is_empty(&self) -> bool { self.history.is_empty() }

    /// Every load in the history, in the order it was built.
    pub fn symbols(&self) -> &[DynamicKernelSymbol] { self.history.symbols() }

    pub fn stats(&self) -> &DynamicKernelSymbolStats { self.history.stats() }

    /// Finds the symbol containing `address` that was loaded at `time`.
    pub fn find(
        &self,
        address: u64,
        time: u64) -> Option<&DynamicKernelSymbol> {
        self.history.find(address, time)
    }

    /// Whether `address` lies inside any symbol or masked uncertain range.
    pub fn any_contains(
        &self,
        address: u64) -> bool {
        self.history.any_contains(address)
    }

    /// Whether `address` lies inside a symbol still loaded at the end of
    /// capture.
    pub fn open_contains(
        &self,
        address: u64) -> bool {
        self.history.open_contains(address)
    }

    /// Clips an inclusive `[start, end]` range so that it does not extend
    /// into any symbol or masked uncertain range that starts after `start`,
    /// nor past the end of one containing `start`.
    pub fn clip_end(
        &self,
        start: u64,
        end: u64) -> u64 {
        self.history.clip_end(start, end)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn range_index(&self) -> &DynamicKernelRangeIndex {
        self.history.range_index()
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn has_uncertain_ranges(&self) -> bool {
        self.history.has_uncertain_ranges()
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn stats_mut(&mut self) -> &mut DynamicKernelSymbolStats {
        self.history.stats_mut()
    }
}
