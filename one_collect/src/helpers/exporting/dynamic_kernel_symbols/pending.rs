// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Dynamic kernel symbol records waiting to be replayed in timestamp order.
//!
//! Perf delivers records from each CPU's ring separately, so an earlier
//! record can arrive after a later one has been seen. Records are queued
//! here and replayed into [`DynamicKernelSymbols`] in timestamp order when
//! kernel mappings are added.

use std::collections::{HashMap, HashSet};

use super::{DynamicKernelSymbolKind, DynamicKernelSymbols};

#[derive(Clone, Copy)]
pub(crate) struct PendingDynamicKernelSymbol {
    pub(crate) time: u64,
    pub(crate) address: u64,
    pub(crate) len: u64,
    pub(crate) kind: DynamicKernelSymbolKind,
    pub(crate) unregister: bool,
    pub(crate) name_id: usize,
    pub(crate) is_perf: bool,
    pub(crate) perf_extent_normalized: bool,
}

#[derive(Default)]
pub(crate) struct DynamicKernelSymbolQueue {
    events: Vec<PendingDynamicKernelSymbol>,
    needs_replay: bool,
}

impl DynamicKernelSymbolQueue {
    pub(crate) fn push(&mut self, event: PendingDynamicKernelSymbol) {
        self.events.push(event);
        self.needs_replay = true;
    }

    /// Forces the next replay, e.g. after a snapshot was added.
    pub(crate) fn mark_needs_replay(&mut self) {
        self.needs_replay = true;
    }

    /// Replays all records in timestamp order into `symbols`, if any
    /// changed since the last replay.
    pub(crate) fn replay_into(&mut self, symbols: &mut DynamicKernelSymbols) {
        if !self.needs_replay {
            return;
        }
        self.needs_replay = false;
        symbols.reset_for_replay();
        let mut pending = self.events.clone();
        pending.sort_by_key(|event| event.time);
        let valid = |event: &PendingDynamicKernelSymbol| {
            event.len != 0 && event.address.checked_add(event.len).is_some()
        };
        let key = |event: &PendingDynamicKernelSymbol| {
            (event.address, event.len, event.kind, event.name_id)
        };

        // An exact unload can establish the extent of a preceding perf-only
        // registration, but not across another overlapping observation.
        if pending.iter().any(|event| !event.is_perf && event.unregister && valid(event)) {
            let mut last_at_address = HashMap::<u64, Vec<usize>>::new();
            // Generations open before each tick, and for each perf-only
            // registration the largest extent that would not overlap them.
            let mut open = std::collections::BTreeMap::<u64, Vec<(u64, DynamicKernelSymbolKind, usize)>>::new();
            let mut open_max_len = 0u64;
            let mut free_extent = HashMap::<usize, u64>::new();
            let mut first = 0;
            while first < pending.len() {
                let end = first + pending[first..].partition_point(|event| event.time == pending[first].time);
                for index in first..end {
                    let event = pending[index];
                    if !event.perf_extent_normalized || event.unregister {
                        continue;
                    }
                    let at = open.get(&event.address).map_or(false, |entries| entries.iter()
                        .any(|&(_, kind, name_id)| kind != event.kind || name_id != event.name_id));
                    let below = open.range(event.address.saturating_sub(open_max_len)..event.address)
                        .any(|(&address, entries)| entries.iter().any(|&(len, _, _)| address + len > event.address));
                    let free = if at || below {
                        0
                    } else {
                        open.range(event.address + 1..).next()
                            .map_or(u64::MAX, |(&address, _)| address - event.address)
                    };
                    free_extent.insert(index, free);
                }
                for index in first..end {
                    let event = pending[index];
                    if !event.is_perf && event.unregister && valid(&event) {
                        if let Some(previous) = last_at_address.get(&event.address) {
                            let load = pending[previous[0]];
                            let fits = free_extent.get(&previous[0])
                                .map_or(false, |&free| event.len <= free);
                            if fits && previous.iter().all(|&i| pending[i].perf_extent_normalized &&
                                !pending[i].unregister && pending[i].kind == event.kind &&
                                pending[i].name_id == event.name_id) {
                                let overlaps = |other: &PendingDynamicKernelSymbol| {
                                    valid(other) && other.address < event.address + event.len &&
                                        event.address < other.address + other.len
                                };
                                let start = pending.partition_point(|other| other.time < load.time);
                                let ambiguous = (start..end).any(|i| {
                                    let other = pending[i];
                                    let matching_load = other.time == load.time && other.address == event.address &&
                                        other.perf_extent_normalized && !other.unregister &&
                                        other.kind == event.kind && other.name_id == event.name_id;
                                    let matching_unload = other.time == event.time && other.address == event.address &&
                                        other.perf_extent_normalized && other.unregister &&
                                        other.kind == event.kind && other.name_id == event.name_id;
                                    i != index && !matching_load && !matching_unload && overlaps(&other)
                                });
                                if !ambiguous {
                                    for &i in previous {
                                        pending[i].len = event.len;
                                    }
                                }
                            }
                        }
                    }
                }
                let mut at_address = HashMap::<u64, Vec<usize>>::new();
                for index in first..end {
                    at_address.entry(pending[index].address).or_default().push(index);
                }
                last_at_address.extend(at_address);
                for event in &pending[first..end] {
                    if !valid(event) {
                        continue;
                    }
                    if event.unregister {
                        if let Some(entries) = open.get_mut(&event.address) {
                            let same = |entry: &(u64, DynamicKernelSymbolKind, usize)| {
                                entry.1 == event.kind && entry.2 == event.name_id
                            };
                            let position = entries.iter().position(|entry| same(entry) && entry.0 == event.len)
                                .or_else(|| entries.iter().position(same));
                            if let Some(position) = position {
                                entries.swap_remove(position);
                                if entries.is_empty() {
                                    open.remove(&event.address);
                                }
                            }
                        }
                    } else {
                        // Mirror replay: manual and perf copies of one
                        // identity coalesce, and a registration retires
                        // the open generations it overlaps.
                        let len = open.get(&event.address)
                            .and_then(|entries| entries.iter()
                                .find(|entry| entry.1 == event.kind && entry.2 == event.name_id))
                            .map_or(event.len, |entry| entry.0.max(event.len));
                        let end = event.address + len;
                        let retired: Vec<u64> = open.range(event.address.saturating_sub(open_max_len)..end)
                            .map(|(&address, _)| address)
                            .collect();
                        for address in retired {
                            if let Some(entries) = open.get_mut(&address) {
                                entries.retain(|entry| address + entry.0 <= event.address);
                                if entries.is_empty() {
                                    open.remove(&address);
                                }
                            }
                        }
                        open_max_len = open_max_len.max(len);
                        open.entry(event.address).or_default()
                            .push((len, event.kind, event.name_id));
                    }
                }
                first = end;
            }
        }

        let mut manual_extents = HashMap::<
            (u64, DynamicKernelSymbolKind, usize), u64>::new();
        let mut first = 0;
        while first < pending.len() {
            let end = first + pending[first..].partition_point(|event| event.time == pending[first].time);
            if end - first == 1 {
                // Nothing in a lone event's tick can reorder or resize it
                // except a preceding manual extent for its unregister.
                let raw = pending[first];
                let mut event = raw;
                if event.perf_extent_normalized && event.unregister {
                    if let Some(len) = manual_extents.get(&(event.address, event.kind, event.name_id)) {
                        event.len = *len;
                    }
                }
                apply(symbols, event);
                manual_extents.retain(|&(address, kind, name_id), len| {
                    symbols.has_open_identity(address, *len, kind, name_id)
                });
                if !raw.is_perf && !raw.unregister && valid(&raw) &&
                    symbols.has_open_identity(
                        raw.address, raw.len, raw.kind, raw.name_id) {
                    manual_extents.insert((raw.address, raw.kind, raw.name_id), raw.len);
                }
                first = end;
                continue;
            }
            let raw_group = &pending[first..end];
            let mut group = raw_group.to_vec();
            for event in &mut group {
                if !event.perf_extent_normalized {
                    continue;
                }
                let identity = (event.address, event.kind, event.name_id);
                let exact = raw_group.iter()
                    .find(|candidate| !candidate.is_perf &&
                        valid(candidate) &&
                        candidate.address == event.address &&
                        candidate.kind == event.kind &&
                        candidate.name_id == event.name_id &&
                        candidate.unregister == event.unregister)
                    .map(|candidate| candidate.len)
                    .or_else(|| event.unregister.then(|| manual_extents.get(&identity).copied()).flatten());
                if let Some(exact) = exact {
                    event.len = exact;
                }
            }
            // Preserve explicit, ordered manual lifecycles when no other
            // overlapping registration makes same-tick order ambiguous.
            let mut manual_state = HashMap::new();
            let mut ordered = HashSet::new();
            for event in &group {
                if event.is_perf || !valid(event) {
                    continue;
                }
                let state = manual_state.entry(key(event)).or_insert(0);
                if event.unregister {
                    if *state == 1 { *state = 2; }
                } else {
                    if *state == 2 { ordered.insert(key(event)); }
                    *state = 1;
                }
            }
            ordered.retain(|identity| {
                !group.iter().any(|event| {
                    if !valid(event) { return false; }
                    if key(event) == *identity {
                        return event.is_perf && (!event.perf_extent_normalized ||
                            !group.iter().any(|manual| {
                                !manual.is_perf && key(manual) == *identity &&
                                    manual.unregister == event.unregister
                            }));
                    }
                    !event.unregister && event.address < identity.0 + identity.1 &&
                        identity.0 < event.address + event.len
                })
            });
            let registrations: HashSet<_> = group.iter()
                .filter(|event| !event.unregister && !ordered.contains(&key(event))).map(key).collect();
            let mut closed_prior = HashMap::new();
            let mut early = Vec::new();
            let mut late = HashMap::<_, Vec<PendingDynamicKernelSymbol>>::new();
            for (position, event) in group.iter().enumerate() {
                if !event.unregister || ordered.contains(&key(event)) {
                    continue;
                }
                let identity = key(event);
                if !closed_prior.contains_key(&identity) && symbols.has_open_identity(
                    event.address, event.len, event.kind, event.name_id) {
                    closed_prior.insert(identity, (event.is_perf, false));
                    early.push(*event);
                    continue;
                }
                // The other source's copy of the same retirement is a
                // duplicate unless that source registered a replacement first.
                if let Some((source, paired)) = closed_prior.get_mut(&identity) {
                    let replaced_first = group[..position].iter().any(|other| {
                        !other.unregister && other.is_perf == event.is_perf && key(other) == identity
                    });
                    if !*paired && *source != event.is_perf && !replaced_first {
                        *paired = true;
                        symbols.stats_mut().duplicates += 1;
                        continue;
                    }
                }
                if registrations.contains(&identity) {
                    late.entry(identity).or_default().push(*event);
                } else {
                    early.push(*event);
                }
            }
            for event in early {
                apply(symbols, event);
            }
            let mut applied = HashSet::new();
            for event in group.iter().filter(|event| !event.unregister && !ordered.contains(&key(event))) {
                let identity = key(event);
                if applied.insert(identity) {
                    apply(symbols, *event);
                    if let Some(unregisters) = late.remove(&identity) {
                        for unregister in unregisters {
                            apply(symbols, unregister);
                        }
                    }
                } else {
                    symbols.stats_mut().duplicates += 1;
                }
            }
            for event in group.iter().filter(|event| ordered.contains(&key(event))) {
                if event.is_perf {
                    symbols.stats_mut().duplicates += 1;
                } else {
                    apply(symbols, *event);
                }
            }
            manual_extents.retain(|&(address, kind, name_id), len| {
                symbols.has_open_identity(address, *len, kind, name_id)
            });
            for event in raw_group.iter().filter(|event| {
                !event.is_perf && !event.unregister && valid(event)
            }) {
                if symbols.has_open_identity(
                    event.address, event.len, event.kind, event.name_id) {
                    manual_extents.insert((event.address, event.kind, event.name_id), event.len);
                }
            }
            first = end;
        }
    }
}

fn apply(symbols: &mut DynamicKernelSymbols, event: PendingDynamicKernelSymbol) {
    if event.unregister {
        symbols.unregister(
            event.time, event.address, event.len, event.kind, event.name_id);
    } else {
        symbols.register(
            event.time, event.address, event.len, event.kind, event.name_id);
    }
}
