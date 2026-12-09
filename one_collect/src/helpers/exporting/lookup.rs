// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use std::collections::HashMap;

pub(crate) struct AddressLookupItem {
    address: u64,
    index: u32,
    valid: bool,
}

impl AddressLookupItem {
    pub(crate) fn new(
        address: u64,
        index: u32,
        valid: bool) -> Self {
        Self {
            address,
            index,
            valid,
        }
    }
}

#[derive(Default)]
pub(crate) struct AddressLookup {
    nodes: Vec<AddressLookupNode>,
    /* Per-node runs; see AddressLookupNode::entries. */
    by_start: Vec<(u64, u32)>,
    by_end: Vec<(u64, u32)>,
}

struct AddressInterval {
    start: u64,
    end: u64,
    index: u32,
}

const NO_NODE: u32 = u32::MAX;

struct AddressLookupNode {
    center: u64,
    /* Intervals containing center: by_start/by_end[entries..entries + len]. */
    entries: u32,
    len: u32,
    left: u32,
    right: u32,
}

impl AddressLookup {
    pub(crate) fn is_empty(&self) -> bool { self.nodes.is_empty() }

    pub(crate) fn clear(&mut self) {
        self.nodes.clear();
        self.by_start.clear();
        self.by_end.clear();
    }

    pub(crate) fn visit(
        &self,
        address: u64,
        mut visit: impl FnMut(u32)) {
        let mut next = if self.nodes.is_empty() { NO_NODE } else { 0 };
        while next != NO_NODE {
            let node = &self.nodes[next as usize];
            let entries = node.entries as usize..(node.entries + node.len) as usize;
            if address <= node.center {
                for &(start, index) in &self.by_start[entries] {
                    if start > address { break; }
                    visit(index);
                }
                next = node.left;
            } else {
                for &(end, index) in &self.by_end[entries] {
                    if end < address { break; }
                    visit(index);
                }
                next = node.right;
            }
        }
    }

    #[cfg(test)]
    fn find(&self, address: u64) -> Vec<u32> {
        let mut indexes = Vec::new();
        self.visit(address, |index| indexes.push(index));
        indexes
    }

    pub(crate) fn update(
        &mut self,
        items: &mut Vec<AddressLookupItem>) {
        self.clear();
        items.sort_by(|a,b| a.address.cmp(&b.address));

        let mut active = HashMap::new();
        let mut intervals = Vec::new();
        for item in items.iter() {
            if item.valid {
                active.entry(item.index).or_insert(item.address);
            } else if let Some(start) = active.remove(&item.index) {
                if start < item.address {
                    intervals.push(AddressInterval {
                        start,
                        end: item.address - 1,
                        index: item.index,
                    });
                }
            }
        }
        for (index, start) in active {
            intervals.push(AddressInterval { start, end: u64::MAX, index });
        }

        intervals.sort_by_key(|interval| interval.start);
        /* Flat storage keeps the retained lookup compact for many mappings. */
        self.by_start.reserve_exact(intervals.len());
        self.by_end.reserve_exact(intervals.len());
        self.build_node(intervals);
        self.nodes.shrink_to_fit();
    }

    // Intervals arrive sorted by start; the median start balances the tree.
    // Each interval belongs to one node, with runs sorted by start and end.
    fn build_node(&mut self, intervals: Vec<AddressInterval>) -> u32 {
        if intervals.is_empty() {
            return NO_NODE;
        }
        let center = intervals[intervals.len() / 2].start;
        let entries = self.by_start.len();
        let mut left = Vec::new();
        let mut right = Vec::new();
        for interval in intervals {
            if interval.end < center {
                left.push(interval);
            } else if interval.start > center {
                right.push(interval);
            } else {
                self.by_start.push((interval.start, interval.index));
                self.by_end.push((interval.end, interval.index));
            }
        }
        self.by_end[entries..].sort_unstable_by(|a, b| b.0.cmp(&a.0));

        let index = self.nodes.len();
        self.nodes.push(AddressLookupNode {
            center,
            entries: entries as u32,
            len: (self.by_start.len() - entries) as u32,
            left: NO_NODE,
            right: NO_NODE,
        });
        let left = self.build_node(left);
        let right = self.build_node(right);
        self.nodes[index].left = left;
        self.nodes[index].right = right;
        index as u32
    }
}
pub(crate) struct TimedAddressInterval {
    pub(crate) start: u64,
    pub(crate) end: u64,
    pub(crate) load: u64,
    pub(crate) unload: Option<u64>,
    pub(crate) index: usize,
}

// A load-time tree prunes subtrees by address and full-unload time.
// The caller still checks partial unloads on each remaining mapping.
pub(crate) struct TimedAddressLookup {
    nodes: Vec<TimedAddressNode>,
}

struct TimedAddressNode {
    interval: TimedAddressInterval,
    min_start: u64,
    max_end: u64,
    min_load: u64,
    max_unload: Option<u64>,
    left: Option<usize>,
    right: Option<usize>,
}

impl TimedAddressLookup {
    pub(crate) fn new(mut intervals: Vec<TimedAddressInterval>) -> Self {
        intervals.sort_unstable_by_key(|interval| (interval.load, interval.index));
        let mut lookup = Self { nodes: Vec::with_capacity(intervals.len()) };
        lookup.build_node(&intervals);
        lookup
    }

    fn build_node(&mut self, intervals: &[TimedAddressInterval]) -> Option<usize> {
        if intervals.is_empty() {
            return None;
        }
        let middle = intervals.len() / 2;
        let interval = &intervals[middle];
        let index = self.nodes.len();
        self.nodes.push(TimedAddressNode {
            interval: TimedAddressInterval {
                start: interval.start,
                end: interval.end,
                load: interval.load,
                unload: interval.unload,
                index: interval.index,
            },
            min_start: interval.start,
            max_end: interval.end,
            min_load: intervals[0].load,
            max_unload: interval.unload,
            left: None,
            right: None,
        });
        let left = self.build_node(&intervals[..middle]);
        let right = self.build_node(&intervals[middle + 1..]);
        for child in [left, right].into_iter().flatten() {
            let min_start = self.nodes[child].min_start;
            let max_end = self.nodes[child].max_end;
            let max_unload = self.nodes[child].max_unload;
            let node = &mut self.nodes[index];
            node.min_start = node.min_start.min(min_start);
            node.max_end = node.max_end.max(max_end);
            node.max_unload = match (node.max_unload, max_unload) {
                (Some(a), Some(b)) => Some(a.max(b)),
                _ => None,
            };
        }
        self.nodes[index].left = left;
        self.nodes[index].right = right;
        Some(index)
    }

    pub(crate) fn visit(&self, address: u64, time: u64, mut visit: impl FnMut(usize)) {
        if !self.nodes.is_empty() {
            self.visit_node(0, address, time, &mut visit);
        }
    }

    fn visit_node(&self, index: usize, address: u64, time: u64, visit: &mut impl FnMut(usize)) {
        let node = &self.nodes[index];
        if address < node.min_start || address > node.max_end || time < node.min_load ||
            node.max_unload.is_some_and(|unload| unload <= time) {
            return;
        }
        let interval = &node.interval;
        let live = match interval.unload {
            Some(unload) => time < unload,
            None => true,
        };
        if interval.start <= address && address <= interval.end && interval.load <= time &&
            live {
            visit(interval.index);
        }
        if let Some(left) = node.left {
            self.visit_node(left, address, time, visit);
        }
        if let Some(right) = node.right {
            self.visit_node(right, address, time, visit);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::mappings::{ExportMapping, ExportMappingLookup};
    use crate::ruwind::UnwindType;

    #[test]
    fn timed_lookup_excludes_expired_generations_and_preserves_open_ranges() {
        let mut intervals = vec![TimedAddressInterval {
            start: 0, end: u64::MAX, load: 0, unload: None, index: 0,
        }];
        for index in 1..=5000 {
            intervals.push(TimedAddressInterval {
                start: 100, end: 199, load: index as u64 * 2,
                unload: Some(index as u64 * 2 + 1), index,
            });
        }
        intervals.push(TimedAddressInterval {
            start: u64::MAX, end: u64::MAX, load: u64::MAX - 1,
            unload: Some(u64::MAX), index: 5001,
        });
        let lookup = TimedAddressLookup::new(intervals);
        for index in [1, 500, 5000] {
            let mut candidates = Vec::new();
            lookup.visit(150, index as u64 * 2, |i| candidates.push(i));
            candidates.sort_unstable();
            assert_eq!(vec![0, index], candidates);
            candidates.clear();
            lookup.visit(150, index as u64 * 2 + 1, |i| candidates.push(i));
            assert_eq!(vec![0], candidates);
        }
        let mut candidates = Vec::new();
        lookup.visit(u64::MAX, u64::MAX - 1, |i| candidates.push(i));
        candidates.sort_unstable();
        assert_eq!(vec![0, 5001], candidates);
        candidates.clear();
        lookup.visit(u64::MAX, u64::MAX, |i| candidates.push(i));
        assert_eq!(vec![0], candidates);
    }

    #[test]
    fn reused_ranges_store_each_interval_once() {
        let mut items = vec![AddressLookupItem::new(0, 0, true)];
        for index in 1..=5000 {
            items.push(AddressLookupItem::new(100, index, true));
            items.push(AddressLookupItem::new(200, index, false));
        }
        items.push(AddressLookupItem::new(200, 5001, true));
        let mut lookup = AddressLookup::default();
        lookup.update(&mut items);

        assert_eq!(5002, lookup.by_start.len());
        let mut inside = lookup.find(100).to_vec();
        inside.sort_unstable();
        assert_eq!((0..=5000).collect::<Vec<_>>(), inside);
        let mut after = lookup.find(200).to_vec();
        after.sort_unstable();
        assert_eq!(vec![0, 5001], after);
        assert_eq!(vec![0], lookup.find(99));
    }

    #[test]
    fn shared_start_distinct_ends_use_linear_storage() {
        const COUNT: u32 = 5000;
        let mut items = Vec::new();
        for index in 0..COUNT {
            items.push(AddressLookupItem::new(100, index, true));
            items.push(AddressLookupItem::new(101 + u64::from(index), index, false));
        }
        items.push(AddressLookupItem::new(u64::MAX - 1, COUNT, true));

        let mut lookup = AddressLookup::default();
        lookup.update(&mut items);
        assert_eq!(COUNT as usize + 1,
            lookup.by_start.len());
        assert_eq!(COUNT as usize + 1,
            lookup.by_end.len());
        assert!(lookup.nodes.len() <= COUNT as usize + 1);

        for address in [0, 99, 100, 101, 2600, 5099, 5100, u64::MAX - 2, u64::MAX - 1, u64::MAX] {
            let mut actual = lookup.find(address).to_vec();
            actual.sort_unstable();
            let mut expected = (0..COUNT)
                .filter(|&index| 100 <= address && address <= 100 + u64::from(index))
                .collect::<Vec<_>>();
            if address >= u64::MAX - 1 {
                expected.push(COUNT);
            }
            assert_eq!(expected, actual, "address {address}");
        }

        lookup.clear();
        assert!(lookup.is_empty());
        assert!(lookup.find(100).is_empty());
    }

    #[test]
    fn interval_tree_matches_ranges_and_boundary_updates() {
        let mut items = Vec::new();
        let mut ranges = Vec::new();
        for index in 0..300u32 {
            let start = u64::from((index * 47) % 181);
            let end = start + u64::from((index * 37) % 91);
            items.push(AddressLookupItem::new(start, index, true));
            items.push(AddressLookupItem::new(end + 1, index, false));
            ranges.push((start, end, index));
        }
        // The same index may be removed and re-added at the same boundary.
        items.extend([
            AddressLookupItem::new(10, 300, true),
            AddressLookupItem::new(20, 300, false),
            AddressLookupItem::new(20, 300, true),
            AddressLookupItem::new(30, 300, false),
            AddressLookupItem::new(10, 301, true),
            AddressLookupItem::new(20, 301, true),
            AddressLookupItem::new(20, 301, false),
            AddressLookupItem::new(20, 302, true),
            AddressLookupItem::new(20, 302, false),
        ]);
        ranges.push((10, 29, 300));
        ranges.push((10, 19, 301));
        let mut lookup = AddressLookup::default();
        lookup.update(&mut items);
        for address in 0..=275 {
            let mut actual = lookup.find(address).to_vec();
            actual.sort_unstable();
            let mut expected = ranges.iter()
                .filter(|&&(start, end, _)| start <= address && address <= end)
                .map(|&(_, _, index)| index)
                .collect::<Vec<_>>();
            expected.sort_unstable();
            assert_eq!(expected, actual, "address {address}");
        }
        assert!(lookup.find(u64::MAX).is_empty());
    }

    #[test]
    fn distinct_end_mappings_match_linear_time_and_filter_selection() {
        let mut lookup = ExportMappingLookup::default();
        for index in 0..5000usize {
            lookup.mappings_mut().push(ExportMapping::new(
                index as u64, 0, 100, 100 + index as u64, 0, false, index + 1,
                UnwindType::Prolog));
        }
        lookup.mappings_mut().push(ExportMapping::new(
            0, 0, u64::MAX - 1, u64::MAX, 0, false, 5001, UnwindType::Prolog));

        for address in [99, 100, 101, 2600, 5099, 5100, u64::MAX - 1, u64::MAX] {
            for time in [Some(0), Some(2500), Some(4999), None] {
                lookup.set_lookup_min_size(usize::MAX);
                let expected = lookup.find_index_where(address, time, |map| map.id() % 3 != 0);
                lookup.set_lookup_min_size(0);
                assert_eq!(expected, lookup.find_index_where(address, time, |map| map.id() % 3 != 0),
                    "address {address}, time {time:?}");
            }
        }
    }
}
