// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Per-trace index from sampled kernel addresses to the dynamic kernel
//! symbol generations that cover them, used to resolve each sample to the
//! generation that was live when it was taken.

use super::DynamicKernelSymbol;

/*
 * Generations containing each sampled address, in generation order, stored
 * as flat runs indexed by the address's position in the sorted address set.
 */
pub(crate) struct DynamicKernelSampleIndex<'a> {
    addrs: &'a [u64],
    offsets: Vec<u32>,
    generations: Vec<u32>,
    /* Latest unload among each run prefix; u64::MAX once any is still open. */
    max_unload: Vec<u64>,
}

impl<'a> DynamicKernelSampleIndex<'a> {
    fn get(&self, address: u64) -> Option<(&[u32], &[u64])> {
        let position = self.addrs.binary_search(&address).ok()?;
        let run = self.offsets[position] as usize..self.offsets[position + 1] as usize;
        if run.is_empty() {
            None
        } else {
            Some((&self.generations[run.clone()], &self.max_unload[run]))
        }
    }

    pub(crate) fn build(
        addrs: &'a [u64],
        generations: &[&DynamicKernelSymbol]) -> Self {
        let range = |generation: &DynamicKernelSymbol| {
            addrs.partition_point(|addr| *addr < generation.start())..
                addrs.partition_point(|addr| *addr <= generation.end())
        };
        let mut offsets = vec![0u32; addrs.len() + 1];
        for generation in generations {
            for position in range(generation) {
                offsets[position + 1] += 1;
            }
        }
        for position in 0..addrs.len() {
            offsets[position + 1] += offsets[position];
        }
        let total = offsets[addrs.len()] as usize;
        let mut next = offsets.clone();
        let mut index = Self {
            addrs,
            offsets,
            generations: vec![0; total],
            max_unload: vec![0; total],
        };
        for (gen_index, generation) in generations.iter().enumerate() {
            let unload = generation.unload_time().unwrap_or(u64::MAX);
            for position in range(generation) {
                let slot = next[position] as usize;
                let max = if slot == index.offsets[position] as usize {
                    unload
                } else {
                    unload.max(index.max_unload[slot - 1])
                };
                index.generations[slot] = gen_index as u32;
                index.max_unload[slot] = max;
                next[position] += 1;
            }
        }
        index
    }

    /*
     * Sets each sample's state to the latest generation live at its time and
     * collects, in generation order, every generation live for any sample.
     */
    pub(crate) fn resolve_live(
        &self,
        ip_times: &[(u64, u64)],
        states: &mut [Option<usize>],
        live: &mut Vec<usize>,
        marks: &mut Vec<bool>,
        generations: &[&DynamicKernelSymbol],
        capture_start_time: u64) {
        live.clear();
        marks.resize(generations.len(), false);
        for (state, (address, time)) in states.iter_mut().zip(ip_times) {
            let Some((candidates, max_unload)) = self.get(*address) else {
                continue;
            };
            /* Generations are ordered by load time, so both bounds are prefixes. */
            let hi = candidates.partition_point(|gen_index| {
                generations[*gen_index as usize].load_time().max(capture_start_time) <= *time
            });
            let lo = max_unload[..hi].partition_point(|unload| *unload != u64::MAX && *unload <= *time);
            for gen_index in &candidates[lo..hi] {
                let gen_index = *gen_index as usize;
                if generations[gen_index].unload_time().map_or(true, |unload| unload > *time) {
                    *state = Some(gen_index);
                    if !marks[gen_index] {
                        marks[gen_index] = true;
                        live.push(gen_index);
                    }
                }
            }
        }
        for gen_index in live.iter() {
            marks[*gen_index] = false;
        }
        live.sort_unstable();
    }
}

pub(crate) fn count_ambiguous_dynamic_kernel_addresses(
    ip_times: &[(u64, u64)],
    states: &[Option<usize>],
    generations: &[&DynamicKernelSymbol],
    emitted: &[usize]) -> u64 {
    let mut starts: Vec<_> = emitted.iter().map(|index| generations[*index].start()).collect();
    let mut ends: Vec<_> = emitted.iter().map(|index| generations[*index].end()).collect();
    starts.sort_unstable();
    ends.sort_unstable();

    let mut count = 0;
    let mut index = 0;
    while index < ip_times.len() {
        let addr = ip_times[index].0;
        let state = states[index];
        let end = index + ip_times[index..].partition_point(|(other, _)| *other == addr);
        let covering = starts.partition_point(|start| *start <= addr) -
            ends.partition_point(|end| *end < addr);
        /* A resolved state already accounts for one emitted covering range. */
        if states[index..end].iter().any(|other| *other != state) ||
            covering > usize::from(state.is_some()) {
            count += 1;
        }
        index = end;
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::DynamicKernelSymbolKind;
    use super::super::lifetimes::SymbolLifetimes;

    const SEC: u64 = 1_000_000_000;
    const BPF_X: u64 = 0xffffffffc0001000;

    #[test]
    fn reused_address_matches_only_samples_in_each_lifetime() {
        let bpf = DynamicKernelSymbolKind::Bpf;
        let mut symbols = SymbolLifetimes::new();
        for generation in 0..1000u64 {
            symbols.register(generation * 100, BPF_X, 64, bpf, generation as usize);
            symbols.unregister(generation * 100 + 50, BPF_X, 64, bpf, generation as usize);
        }
        let ip_times: Vec<_> = (0..100_000).map(|time| (BPF_X, time)).collect();
        let mut states = vec![None; ip_times.len()];
        let generations: Vec<_> = symbols.symbols().iter().collect();
        let index = DynamicKernelSampleIndex::build(&[BPF_X], &generations);
        let mut live = Vec::new();
        index.resolve_live(&ip_times, &mut states, &mut live, &mut Vec::new(), &generations, 0);
        assert_eq!((0..1000).collect::<Vec<_>>(), live);
        for (time, state) in states.iter().enumerate() {
            let expected = if time % 100 < 50 { Some(time / 100) } else { None };
            assert_eq!(expected, *state, "time {time}");
        }
    }

    #[test]
    fn max_time_sample_selects_open_generation() {
        let bpf = DynamicKernelSymbolKind::Bpf;
        let mut symbols = SymbolLifetimes::new();
        symbols.register(10, BPF_X, 64, bpf, 0);
        symbols.unregister(20, BPF_X, 64, bpf, 0);
        symbols.register(30, BPF_X, 64, bpf, 1);
        let ip_times = vec![(BPF_X, u64::MAX)];
        let mut states = vec![None; ip_times.len()];
        let generations: Vec<_> = symbols.symbols().iter().collect();
        let index = DynamicKernelSampleIndex::build(&[BPF_X], &generations);
        let mut live = Vec::new();
        index.resolve_live(&ip_times, &mut states, &mut live, &mut Vec::new(), &generations, 0);
        assert_eq!(vec![1], live);
        assert_eq!(Some(1), states[0]);
    }

    #[test]
    fn ambiguous_address_count_handles_disjoint_and_overlapping_ranges() {
        let bpf = DynamicKernelSymbolKind::Bpf;
        let mut symbols = SymbolLifetimes::new();
        symbols.register(SEC, BPF_X, 64, bpf, 0);
        symbols.unregister(2 * SEC, BPF_X, 64, bpf, 0);
        symbols.register(3 * SEC, BPF_X + 32, 64, bpf, 1);
        symbols.register(SEC, BPF_X + 128, 64, bpf, 2);
        let generations: Vec<_> = symbols.symbols().iter().collect();
        let ips = vec![
            (BPF_X, SEC),
            (BPF_X + 32, SEC),
            (BPF_X + 64, SEC),
            (BPF_X + 128, SEC),
            (BPF_X + 129, SEC),
            (BPF_X + 129, 2 * SEC),
        ];
        let states = vec![Some(0), Some(0), None, Some(2), Some(2), None];
        assert_eq!(3, count_ambiguous_dynamic_kernel_addresses(&ips, &states, &generations, &[0, 1, 2]));
    }
}
