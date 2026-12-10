// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Merged address ranges covered by dynamic kernel symbol generations.

#[derive(Clone, Default)]
pub(crate) struct DynamicKernelRangeIndex {
    /* Each tuple is (start, end, maximum end through this entry). */
    ranges: Vec<(u64, u64, u64)>,
    open: Vec<(u64, u64, u64)>,
}

impl DynamicKernelRangeIndex {
    pub(crate) fn new(
        extents: impl Iterator<Item = (u64, u64)>,
        open_extents: impl Iterator<Item = (u64, u64)>) -> Self {
        Self {
            ranges: Self::make_ranges(extents),
            open: Self::make_ranges(open_extents),
        }
    }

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
