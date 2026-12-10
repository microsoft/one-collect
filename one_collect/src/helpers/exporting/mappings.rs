// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use std::cmp::Ordering;
use std::cmp::Reverse;
use std::cell::OnceCell;
#[cfg(target_os = "linux")]
use std::sync::Arc;

use tracing::{info, trace};

use crate::ruwind::{CodeSection, ModuleKey, UnwindType};

use super::*;
use super::lookup::*;

pub struct ExportMapping {
    time: u64,
    filename_id: usize,
    start: u64,
    end: u64,
    file_offset: u64,
    va_offset: u64,
    anon: bool,
    id: usize,
    unwind_type: UnwindType,
    node: Option<ExportDevNode>,
    symbols: Vec<ExportSymbol>,
    #[cfg(target_os = "linux")]
    pub(crate) projected_kernel: Option<Arc<()>>,
}

impl Clone for ExportMapping {
    fn clone(&self) -> Self {
        Self {
            time: self.time,
            filename_id: self.filename_id,
            start: self.start,
            end: self.end,
            file_offset: self.file_offset,
            va_offset: self.va_offset,
            anon: self.anon,
            id: self.id,
            unwind_type: self.unwind_type,
            node: self.node,
            symbols: self.symbols.clone(),
            #[cfg(target_os = "linux")]
            // Copies inserted by callers are not owned by the kernel projection.
            projected_kernel: None,
        }
    }
}

impl Ord for ExportMapping {
    fn cmp(&self, other: &Self) -> Ordering {
        self.start.cmp(&other.start)
    }
}

impl PartialOrd for ExportMapping {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for ExportMapping {
    fn eq(&self, other: &Self) -> bool {
        self.start == other.start
    }
}

impl Eq for ExportMapping {}

impl CodeSection for ExportMapping {
    fn anon(&self) -> bool { self.anon }

    fn unwind_type(&self) -> UnwindType {
        self.unwind_type
    }

    fn rva(
        &self,
        ip: u64) -> u64 {
        // Convert a runtime IP to the ELF virtual address used by
        // .eh_frame_hdr lookups: subtract the mapping's load address to
        // get the in-mapping offset, add the file offset to land in the
        // ELF file, then apply va_offset (p_vaddr - p_offset of the
        // executable PT_LOAD) to handle binaries whose executable LOAD
        // segment is not file-offset aligned with its virtual address.
        // For other binary types and anonymous mappings va_offset is 0,
        // so the final term is a no-op.
        (ip - self.start) + self.file_offset + self.va_offset
    }

    fn key(&self) -> ModuleKey {
        match &self.node {
            Some(node) => {
                ModuleKey::new(
                    node.dev(),
                    node.ino())
            },
            None => {
                ModuleKey::new(
                    0,
                    0)
            }
        }
    }
}

impl ExportMapping {
    pub fn new(
        time: u64,
        filename_id: usize,
        start: u64,
        end: u64,
        file_offset: u64,
        anon: bool,
        id: usize,
        unwind_type: UnwindType) -> Self {
        Self {
            time,
            filename_id,
            start,
            end,
            file_offset,
            va_offset: 0,
            anon,
            id,
            unwind_type,
            node: None,
            symbols: Vec::new(),
            #[cfg(target_os = "linux")]
            projected_kernel: None,
        }
    }

    pub fn va_offset(&self) -> u64 { self.va_offset }

    pub fn set_va_offset(&mut self, va_offset: u64) {
        self.va_offset = va_offset;
    }

    pub fn set_node(
        &mut self,
        node: ExportDevNode) {
        self.node = Some(node);
    }

    pub fn time(&self) -> u64 { self.time }

    pub fn time_mut(&mut self) -> &mut u64 { &mut self.time }

    pub fn filename_id(&self) -> usize { self.filename_id }

    pub fn start(&self) -> u64 { self.start }

    pub fn end(&self) -> u64 { self.end }

    pub fn end_mut(&mut self) -> &mut u64 { &mut self.end }

    pub fn len(&self) -> u64 { self.end - self.start }

    pub fn file_offset(&self) -> u64 { self.file_offset }

    pub fn anon(&self) -> bool { self.anon }

    pub fn node(&self) -> &Option<ExportDevNode> { &self.node }

    pub fn id(&self) -> usize { self.id }

    pub fn symbols(&self) -> &Vec<ExportSymbol> { &self.symbols }

    pub fn symbols_mut(&mut self) -> &mut Vec<ExportSymbol> { &mut self.symbols }

    pub fn add_symbol(
        &mut self,
        symbol: ExportSymbol) {
        self.symbols.push(symbol);
    }

    pub fn contains_ip(
        &self,
        ip: u64) -> bool {
        ip >= self.start && ip <= self.end
    }

    pub fn file_to_va_range(
        &self,
        mut file_start: u64,
        mut file_end: u64) -> Option<(u64, u64)> {
        let map_file_start = self.file_offset();
        let map_file_end = map_file_start + self.len();

        // If the map is anonymous or kernel the input addresses are already a va range.
        if self.anon() || self.start() >= KERNEL_START {
            return Some((file_start, file_end))
        }

        // Bail fast if file start/end are not within mapping at all.
        if file_end < map_file_start || file_start > map_file_end {
            return None
        }

        // Ensure start is within mapping.
        if file_start < map_file_start {
            file_start = map_file_start;
        }

        // Ensure end is within mapping.
        if file_end > map_file_end {
            file_end = map_file_end;
        }

        // Calc length of target file range within mapping.
        let file_len = file_end - file_start;

        // Calc offset within mapping by file range.
        let file_offset = file_start - map_file_start;

        // VA start is the file offset in addition to va start.
        let va_offset_start = file_offset + self.start();

        // VA end is the VA start in addition to the file range length.
        let va_offset_end = va_offset_start + file_len;

        Some((va_offset_start, va_offset_end))
    }

    pub fn add_matching_symbols(
        &mut self,
        unique_ips: &mut Vec<u64>,
        sym_reader: &mut impl ExportSymbolReader,
        strings: &mut InternedStrings) {
        let initial_symbol_count = self.symbols.len();
        unique_ips.sort();
        sym_reader.reset();

        // When more than one symbol source is unioned onto the same mapping
        // (e.g. ELF symtab/dynsym followed by the Go gopclntab), a function
        // present in multiple sources must not be added twice. We detect this
        // transparently: if the mapping already holds symbols from an earlier
        // source, we de-duplicate by start address against them (and against
        // symbols added during this pass); the first source to add a given
        // start wins. Single-source callers add onto an empty mapping and take
        // this cost only when the scenario actually requires it.
        let mut seen: Option<std::collections::HashSet<u64>> = if initial_symbol_count > 0 {
            Some(self.symbols.iter().map(|s| s.start()).collect())
        } else {
            None
        };

        loop {
            if !sym_reader.next() {
                break;
            }

            let mut add_sym = false;

            if let Some((start_ip, end_ip)) = self.file_to_va_range(
                sym_reader.start(), sym_reader.end()) {

                match unique_ips.binary_search(&start_ip) {
                    Ok(_) => {
                        add_sym = true;
                    },
                    Err(i) => {
                        let addr = *unique_ips.get(i).unwrap_or(&0u64);
                        if unique_ips.len() > i && addr <= end_ip {
                            add_sym = true;
                        }
                    }
                }

                // Skip duplicates (by start address) when de-duplicating across
                // unioned symbol sources.
                if add_sym {
                    if let Some(seen) = seen.as_mut() {
                        if !seen.insert(start_ip) {
                            add_sym = false;
                        }
                    }
                }

                if add_sym {
                    let demangled_name = sym_reader.demangle();
                    let demangled_name = match &demangled_name {
                        Some(n) => n.as_str(),
                        None => sym_reader.name()
                    };

                    // Add the symbol.
                    let symbol = ExportSymbol::new(
                        strings.to_id(demangled_name),
                        start_ip,
                        end_ip);

                    trace!("Adding symbol to mapping: mapping_id={}, name={}, start={:#x}, end={:#x}", 
                        self.id, demangled_name, start_ip, end_ip);
                    self.add_symbol(symbol);
                }
            }
        }
        
        let added_symbols = self.symbols.len() - initial_symbol_count;
        if added_symbols > 0 {
            info!("Added symbols to mapping: mapping_id={}, start={:#x}, added_count={}", 
                self.id, self.start, added_symbols);
        }
    }
}

pub struct ExportMappingLookup {
    lookup: Writable<AddressLookup>,
    timed_lookup: OnceCell<Option<TimedAddressLookup>>,
    mappings: Vec<ExportMapping>,
    min_lookup: usize,
}

impl Default for ExportMappingLookup {
    fn default() -> Self {
        Self {
            lookup: Writable::new(AddressLookup::default()),
            timed_lookup: OnceCell::new(),
            mappings: Vec::new(),
            min_lookup: 16,
        }
    }
}

impl Clone for ExportMappingLookup {
    fn clone(&self) -> Self {
        Self {
            lookup: Writable::new(AddressLookup::default()),
            timed_lookup: OnceCell::new(),
            mappings: self.mappings.clone(),
            min_lookup: self.min_lookup,
        }
    }
}

impl ExportMappingLookup {
    pub fn set_lookup_min_size(
        &mut self,
        min_lookup: usize) {
        self.min_lookup = min_lookup;
    }

    pub fn mappings_mut(&mut self) -> &mut Vec<ExportMapping> {
        /* Mutations must clear lookup */
        self.lookup.borrow_mut().clear();
        self.invalidate_timed_lookup();

        &mut self.mappings
    }

    pub(crate) fn add_symbol(&mut self, index: usize, symbol: ExportSymbol) {
        self.mappings[index].add_symbol(symbol);
    }

    pub(crate) fn invalidate_timed_lookup(&mut self) {
        self.timed_lookup = OnceCell::new();
    }

    pub fn sort_mappings_by_time(&mut self) {
        self.mappings_mut().sort_by_key(|mapping| {
            (mapping.time(), Reverse(mapping.end().saturating_sub(mapping.start())), mapping.id())
        });
    }

    pub fn mappings(&self) -> &Vec<ExportMapping> { &self.mappings }

    fn build_lookup(&self) {
        let mut items = Vec::new();

        for (i, mapping) in self.mappings.iter().enumerate() {
            let index = i as u32;

            items.push(
                AddressLookupItem::new(
                    mapping.start(),
                    index,
                    true));

            /* Mapping ends are inclusive, so stop covering after end */
            if let Some(end) = mapping.end().checked_add(1) {
                items.push(
                    AddressLookupItem::new(
                        end,
                        index,
                        false));
            }
        }

        self.lookup.borrow_mut().update(&mut items);
    }

    /*
     * Picks between two mappings that both contain an address at a time.
     * The most recently loaded mapping wins. When both were loaded at the
     * same time, the narrower one is more specific (e.g. dynamic kernel code
     * vs. the whole kernel image) and wins; if they are the same size, the
     * mapping with the higher ID wins. Exact ties use the first vector entry.
     */
    fn is_better(
        candidate: &ExportMapping,
        existing: &ExportMapping) -> bool {
        if candidate.time() != existing.time() {
            return candidate.time() > existing.time();
        }

        let candidate_size = candidate.end() - candidate.start();
        let existing_size = existing.end() - existing.start();

        if candidate_size != existing_size {
            return candidate_size < existing_size;
        }

        candidate.id() > existing.id()
    }

    fn is_better_index(&self, candidate: usize, existing: usize) -> bool {
        let candidate_map = &self.mappings[candidate];
        let existing_map = &self.mappings[existing];
        Self::is_better(candidate_map, existing_map) ||
            (candidate < existing && !Self::is_better(existing_map, candidate_map))
    }

    pub fn find_index(
        &self,
        address: u64,
        time: Option<u64>) -> Option<usize> {
        self.find_index_where(address, time, |_| true)
    }

    pub(crate) fn find_index_where_timed(
        &self,
        address: u64,
        time: u64,
        mut full_unload: impl FnMut(&ExportMapping) -> Option<u64>,
        mut include: impl FnMut(&ExportMapping) -> bool) -> Option<usize> {
        let lookup = self.timed_lookup.get_or_init(|| {
            /* Avoid allocating intervals unless a timed tree will be used */
            let unloaded = self.mappings.iter()
                .filter(|mapping| full_unload(mapping).is_some())
                .take(self.min_lookup)
                .count();
            if unloaded < self.min_lookup {
                return None;
            }
            let intervals = self.mappings.iter().enumerate().map(|(index, mapping)| {
                TimedAddressInterval {
                    start: mapping.start(),
                    end: mapping.end(),
                    load: mapping.time(),
                    unload: full_unload(mapping),
                    index,
                }
            }).collect();
            Some(TimedAddressLookup::new(intervals))
        });
        let Some(lookup) = lookup else {
            return self.find_index_where(address, Some(time), include);
        };
        let mut best: Option<usize> = None;
        lookup.visit(address, time, |index| {
            let candidate = &self.mappings[index];
            if include(candidate) {
                match best {
                    None => best = Some(index),
                    Some(old) if self.is_better_index(index, old) => {
                        best = Some(index);
                    },
                    _ => {},
                }
            }
        });
        best
    }

    pub fn find_index_where(
        &self,
        address: u64,
        time: Option<u64>,
        mut include: impl FnMut(&ExportMapping) -> bool) -> Option<usize> {
        let time = match time {
            Some(time) => { time },
            None => { u64::MAX },
        };

        let mut best: Option<usize> = None;

        if self.mappings.len() >= self.min_lookup {
            /* Many items, ensure a lookup and use it */
            if self.lookup.borrow().is_empty() {
                /* Refresh lookup */
                self.build_lookup();
            }

            self.lookup.borrow().visit(address, |index| {
                let map = &self.mappings[index as usize];

                if map.contains_ip(address) && map.time() <= time && include(map) {
                    let index = index as usize;
                    if best.map_or(true, |existing| self.is_better_index(index, existing)) {
                        best = Some(index);
                    }
                }
            });
        } else {
            /* Minimal items, no lookup, scan range */
            for (index, map) in self.mappings.iter().enumerate() {
                if map.contains_ip(address) && map.time() <= time && include(map) {
                    if best.map_or(true, |existing| self.is_better_index(index, existing)) {
                        best = Some(index);
                    }
                }
            }
        }

        best
    }

    pub fn find(
        &self,
        address: u64,
        time: Option<u64>) -> Option<&ExportMapping> {
        match self.find_index(address, time) {
            Some(index) => { Some(&self.mappings[index]) },
            None => { None },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new_map(
        time: u64,
        start: u64,
        end: u64,
        id: usize) -> ExportMapping {
        ExportMapping::new(time, 0, start, end, 0, false, id, UnwindType::Prolog)
    }

    #[test]
    fn filtered_lookup_allows_nested_lookup() {
        for count in [15, 16] {
            let mut mappings = ExportMappingLookup::default();
            for index in 0..count {
                mappings.mappings_mut().push(new_map(0, index * 10, index * 10 + 9, index as usize));
            }
            let found = mappings.find_index_where(5, Some(0), |_| {
                mappings.find(15, Some(0)).is_some()
            });
            assert_eq!(Some(0), found, "{count} mappings");
        }
    }

    #[test]
    fn adding_symbol_preserves_timed_mapping_index() {
        let mut mappings = ExportMappingLookup::default();
        for id in 0..16 {
            mappings.mappings_mut().push(new_map(id as u64, 0, 99, id));
        }
        assert_eq!(Some(15), mappings.find_index_where_timed(10, 20, |_| Some(30), |_| true));
        let cached = mappings.timed_lookup.get().unwrap().as_ref().unwrap() as *const _;
        mappings.add_symbol(15, ExportSymbol::new(42, 10, 19));
        assert_eq!(Some(15), mappings.find_index_where_timed(10, 20, |_| Some(30), |_| true));
        assert_eq!(cached, mappings.timed_lookup.get().unwrap().as_ref().unwrap() as *const _);
        assert_eq!(42, mappings.mappings()[15].symbols()[0].name_id());
    }

    // Mock implementation of ExportSymbolReader for testing
    struct MockSymbolReader {
        symbols: Vec<(u64, u64, String)>, // (start, end, name)
        current_idx: usize,
        reset_called: bool,
    }

    impl MockSymbolReader {
        fn new(symbols: Vec<(u64, u64, String)>) -> Self {
            Self {
                symbols,
                current_idx: 0,
                reset_called: false,
            }
        }
    }

    impl ExportSymbolReader for MockSymbolReader {
        fn reset(&mut self) {
            self.current_idx = 0;
            self.reset_called = true;
        }

        fn next(&mut self) -> bool {
            if self.current_idx < self.symbols.len() {
                self.current_idx += 1;
                true
            } else {
                false
            }
        }

        fn start(&self) -> u64 {
            if self.current_idx > 0 && self.current_idx <= self.symbols.len() {
                self.symbols[self.current_idx - 1].0
            } else {
                0
            }
        }

        fn end(&self) -> u64 {
            if self.current_idx > 0 && self.current_idx <= self.symbols.len() {
                self.symbols[self.current_idx - 1].1
            } else {
                0
            }
        }

        fn name(&self) -> &str {
            if self.current_idx > 0 && self.current_idx <= self.symbols.len() {
                &self.symbols[self.current_idx - 1].2
            } else {
                ""
            }
        }

        fn demangle(&mut self) -> Option<String> {
            // No demangling in the mock implementation
            None
        }
    }



    #[test]
    fn add_matching_symbols_test() {
        let start = 4096;
        let end = start + 4096;
        let file_offset = 1024;

        let mut mapping = ExportMapping::new(0, 0, start, end, file_offset, false, 0, UnwindType::Prolog);

        // Create test symbols (file offsets and names)
        // File offsets will be converted to VAs: VA = file_offset - 1024 + 4096
        let symbols = vec![
            // Symbol 1: file 1024-1100 -> VA 4096-4172
            (1024, 1100, "symbol_at_start".to_string()),
            
            // Symbol 2: file 1150-1250 -> VA 4222-4322  
            (1150, 1250, "symbol_middle_1".to_string()),
            
            // Symbol 3: file 1300-1400 -> VA 4372-4472
            (1300, 1400, "symbol_middle_2".to_string()),
            
            // Symbol 4: file 1500-1600 -> VA 4572-4672
            (1500, 1600, "symbol_middle_3".to_string()),
            
            // Symbol 5: file 1700-1800 -> VA 4772-4872
            (1700, 1800, "symbol_middle_4".to_string()),

            // Symbol 6: file 1828-1927 -> VA 4900-4999.
            (1828, 1927, "symbol_at_end".to_string()),

            // Symbol 7: file 4900-5020 -> VA 7972-8092 (near end of mapping)
            (4900, 5020, "symbol_near_end".to_string()),
            
            // Symbol that shouldn't match (outside mapping range)
            (6000, 6100, "symbol_out_of_range".to_string()),
        ];

        let mut sym_reader = MockSymbolReader::new(symbols);
        let mut strings = InternedStrings::new(32);
        
        // Create 20 unique IPs for comprehensive testing
        let mut unique_ips = vec![
            // Test beginning of symbols
            4096,  // Start of symbol_at_start
            4222,  // Start of symbol_middle_1
            4372,  // Start of symbol_middle_2
            
            // Test end of symbols  
            4172,  // End of symbol_at_start
            4322,  // End of symbol_middle_1
            4472,  // End of symbol_middle_2
            
            // Test middle of symbols
            4136,  // Middle of symbol_at_start (4096-4172)
            4272,  // Middle of symbol_middle_1 (4222-4322)
            4422,  // Middle of symbol_middle_2 (4372-4472)
            4622,  // Middle of symbol_middle_3 (4572-4672)
            4822,  // Middle of symbol_middle_4 (4772-4872)
            8032,  // Middle of symbol_near_end (7972-8092)
            
            // Test boundaries
            4572,  // Start of symbol_middle_3
            4672,  // End of symbol_middle_3
            4772,  // Start of symbol_middle_4
            4872,  // End of symbol_middle_4
            7972,  // Start of symbol_near_end
            8092,  // End of symbol_near_end

            // symbol_at_end (4900-4999), is only reachable via its last byte.
            4999,

            // Test non-matching IPs
            4200,  // Between symbols
            8500,  // Beyond all symbols
        ];

        // Call the function being tested
        mapping.add_matching_symbols(&mut unique_ips, &mut sym_reader, &mut strings);

        // Verify results - should have 7 matching symbols
        assert_eq!(7, mapping.symbols().len(), "Should have added 7 symbols");
        
        // Verify that reset was called on the reader
        assert!(sym_reader.reset_called, "Expected reset() to be called");

        // Check that unique_ips was sorted
        assert!(unique_ips.windows(2).all(|w| w[0] <= w[1]), "Expected unique_ips to be sorted");

        // Verify the symbols are in the expected order (should be sorted by start address)
        let expected_symbols = vec![
            ("symbol_at_start", 4096, 4172),
            ("symbol_middle_1", 4222, 4322),
            ("symbol_middle_2", 4372, 4472),
            ("symbol_middle_3", 4572, 4672),
            ("symbol_middle_4", 4772, 4872),
            ("symbol_at_end", 4900, 4999),
            ("symbol_near_end", 7972, 8092),
        ];

        for (i, (expected_name, expected_start, expected_end)) in expected_symbols.iter().enumerate() {
            assert_eq!(*expected_start, mapping.symbols()[i].start(), 
                "Symbol {} should start at {}", i, expected_start);
            assert_eq!(*expected_end, mapping.symbols()[i].end(), 
                "Symbol {} should end at {}", i, expected_end);
            assert_eq!(*expected_name, strings.from_id(mapping.symbols()[i].name_id()).unwrap(), 
                "Symbol {} should be '{}'", i, expected_name);
        }
    }

    #[test]
    fn add_matching_symbols_dedup_test() {
        // Unions two symbol sources (e.g. ELF symtab then Go pclntab) into one
        // mapping. Functions that appear in both (same start) must not be
        // duplicated; the first source wins. Distinct functions are all kept.
        // Dedup is transparent: calling add_matching_symbols a second time on a
        // mapping that already has symbols de-duplicates automatically.
        let start = 4096;
        let end = start + 4096;
        let file_offset = 1024;

        let mut mapping = ExportMapping::new(0, 0, start, end, file_offset, false, 0, UnwindType::Prolog);
        let mut strings = InternedStrings::new(32);

        // VA = file - 1024 + 4096. IPs chosen to hit each symbol's start.
        let mut unique_ips = vec![4096u64, 4222, 4372];

        // Source A (e.g. symtab): two symbols.
        let source_a = vec![
            (1024u64, 1100u64, "shared_func".to_string()),   // VA 4096-4172
            (1150, 1250, "only_in_a".to_string()),           // VA 4222-4322
        ];
        let mut reader_a = MockSymbolReader::new(source_a);
        mapping.add_matching_symbols(&mut unique_ips, &mut reader_a, &mut strings);
        assert_eq!(2, mapping.symbols().len(), "source A adds 2");

        // Source B (e.g. pclntab): re-lists shared_func (same start) plus a new one.
        let source_b = vec![
            (1024u64, 1100u64, "shared_func".to_string()),   // duplicate start -> skipped
            (1300, 1400, "only_in_b".to_string()),           // VA 4372-4472 -> added
        ];
        let mut reader_b = MockSymbolReader::new(source_b);
        mapping.add_matching_symbols(&mut unique_ips, &mut reader_b, &mut strings);

        // Total should be 3 (shared_func once, only_in_a, only_in_b).
        assert_eq!(3, mapping.symbols().len(), "duplicate start must be deduped");

        let names: Vec<&str> = mapping.symbols().iter()
            .map(|s| strings.from_id(s.name_id()).unwrap())
            .collect();
        assert!(names.contains(&"shared_func"));
        assert!(names.contains(&"only_in_a"));
        assert!(names.contains(&"only_in_b"));
    }

    #[test]
    fn lookup_inclusive_end_inside_wider_mapping() {
        let mut lookup = ExportMappingLookup::default();

        /* Narrow mapping nested in a wider one, e.g. BPF code in vmlinux */
        lookup.mappings_mut().push(new_map(0, 0, 4095, 1));
        lookup.mappings_mut().push(new_map(10, 1024, 2047, 2));

        for min_size in [usize::MAX, 0] {
            lookup.set_lookup_min_size(min_size);
            assert_eq!(2, lookup.find(1024, Some(10)).unwrap().id());
            assert_eq!(2, lookup.find(2047, Some(10)).unwrap().id());
            assert_eq!(1, lookup.find(2048, Some(10)).unwrap().id());
            assert_eq!(1, lookup.find(2047, Some(9)).unwrap().id());
        }
    }

    #[test]
    fn lookup_preserves_mapping_at_max_address() {
        let mut lookup = ExportMappingLookup::default();
        lookup.mappings_mut().push(new_map(0, 0, u64::MAX, 1));
        lookup.mappings_mut().push(new_map(0, 1, u64::MAX - 1, 2));
        for min_size in [usize::MAX, 0] {
            lookup.set_lookup_min_size(min_size);
            assert_eq!(2, lookup.find(u64::MAX - 1, None).unwrap().id());
            assert_eq!(1, lookup.find(u64::MAX, None).unwrap().id());
        }
    }

    #[test]
    fn indexed_lookup_selects_reused_ranges_by_time_and_filter() {
        let mut lookup = ExportMappingLookup::default();
        for id in 1..=32 {
            lookup.mappings_mut().push(new_map(id as u64 * 10, 100, 199, id));
        }
        lookup.mappings_mut().push(new_map(0, 200, u64::MAX, 33));

        assert_eq!(None, lookup.find_index(99, Some(100)));
        assert_eq!(10, lookup.find(100, Some(100)).unwrap().id());
        assert_eq!(10, lookup.find(199, Some(109)).unwrap().id());
        let index = lookup.find_index_where(100, Some(100), |map| map.id() != 10).unwrap();
        assert_eq!(9, lookup.mappings()[index].id());
        assert_eq!(33, lookup.find(200, Some(100)).unwrap().id());
        assert_eq!(33, lookup.find(u64::MAX, Some(100)).unwrap().id());
    }

    #[test]
    fn exact_ties_select_first_mapping_in_all_lookup_modes() {
        let mut lookup = ExportMappingLookup::default();
        lookup.mappings_mut().push(new_map(10, 100, 199, 1));
        lookup.mappings_mut().push(new_map(10, 90, 189, 1));

        for min_size in [usize::MAX, 0] {
            lookup.set_lookup_min_size(min_size);
            lookup.invalidate_timed_lookup();
            for time in [None, Some(10)] {
                assert_eq!(Some(0), lookup.find_index(100, time));
                assert_eq!(Some(1), lookup.find_index_where(100, time, |map| map.start() == 90));
            }
            assert_eq!(Some(0), lookup.find_index_where_timed(100, 10, |_| Some(20), |_| true));
            assert_eq!(Some(1), lookup.find_index_where_timed(100, 10, |_| Some(20), |map| map.start() == 90));
        }

        lookup.invalidate_timed_lookup();
        assert_eq!(Some(1), lookup.find_index_where_timed(
            100, 20, |map| Some(if map.start() == 100 { 20 } else { 30 }), |_| true));
    }

    #[test]
    fn lookup() {        let mappings = vec!(
            new_map(0, 0, 1023, 1),
            new_map(0, 2048, 3071, 3),
            new_map(0, 1024, 2047, 2),
            new_map(100, 128, 255, 4),
        );

        let mut lookup = ExportMappingLookup::default();

        for mapping in mappings {
            lookup.mappings_mut().push(mapping);
        }

        /* No Time: Linear */
        lookup.set_lookup_min_size(usize::MAX);
        assert_eq!(1, lookup.find(0, None).unwrap().id());
        assert_eq!(2, lookup.find(1024, None).unwrap().id());
        assert_eq!(3, lookup.find(2048, None).unwrap().id());
        assert_eq!(4, lookup.find(128, None).unwrap().id());

        /* No Time: Lookup */
        lookup.set_lookup_min_size(0);
        assert_eq!(1, lookup.find(0, None).unwrap().id());
        assert_eq!(2, lookup.find(1024, None).unwrap().id());
        assert_eq!(3, lookup.find(2048, None).unwrap().id());
        assert_eq!(4, lookup.find(128, None).unwrap().id());

        /* Time: Linear */
        lookup.set_lookup_min_size(usize::MAX);
        assert_eq!(1, lookup.find(0, Some(0)).unwrap().id());
        assert_eq!(2, lookup.find(1024, Some(0)).unwrap().id());
        assert_eq!(3, lookup.find(2048, Some(0)).unwrap().id());
        assert_eq!(1, lookup.find(128, Some(0)).unwrap().id());
        assert_eq!(4, lookup.find(128, Some(100)).unwrap().id());

        /* Time: Lookup */
        lookup.set_lookup_min_size(0);
        assert_eq!(1, lookup.find(0, Some(0)).unwrap().id());
        assert_eq!(2, lookup.find(1024, Some(0)).unwrap().id());
        assert_eq!(3, lookup.find(2048, Some(0)).unwrap().id());
        assert_eq!(1, lookup.find(128, Some(0)).unwrap().id());
        assert_eq!(4, lookup.find(128, Some(100)).unwrap().id());

        lookup.mappings_mut().push(new_map(200, 0, 3071, 5));

        lookup.set_lookup_min_size(usize::MAX);

        /* No Time: Large span Linear */
        assert_eq!(5, lookup.find(0, None).unwrap().id());
        assert_eq!(5, lookup.find(1024, None).unwrap().id());
        assert_eq!(5, lookup.find(2048, None).unwrap().id());
        assert_eq!(5, lookup.find(128, None).unwrap().id());

        /* Time: Large span Linear */
        assert_eq!(1, lookup.find(0, Some(0)).unwrap().id());
        assert_eq!(2, lookup.find(1024, Some(0)).unwrap().id());
        assert_eq!(3, lookup.find(2048, Some(0)).unwrap().id());
        assert_eq!(1, lookup.find(128, Some(0)).unwrap().id());
        assert_eq!(4, lookup.find(128, Some(100)).unwrap().id());

        assert_eq!(5, lookup.find(0, Some(200)).unwrap().id());
        assert_eq!(5, lookup.find(1024, Some(200)).unwrap().id());
        assert_eq!(5, lookup.find(2048, Some(200)).unwrap().id());
        assert_eq!(5, lookup.find(128, Some(200)).unwrap().id());
        assert_eq!(5, lookup.find(128, Some(200)).unwrap().id());

        lookup.set_lookup_min_size(0);

        /* No Time: Large span Lookup */
        assert_eq!(5, lookup.find(0, None).unwrap().id());
        assert_eq!(5, lookup.find(1024, None).unwrap().id());
        assert_eq!(5, lookup.find(2048, None).unwrap().id());
        assert_eq!(5, lookup.find(128, None).unwrap().id());

        /* Time: Large span Lookup */
        assert_eq!(1, lookup.find(0, Some(0)).unwrap().id());
        assert_eq!(2, lookup.find(1024, Some(0)).unwrap().id());
        assert_eq!(3, lookup.find(2048, Some(0)).unwrap().id());
        assert_eq!(1, lookup.find(128, Some(0)).unwrap().id());
        assert_eq!(4, lookup.find(128, Some(100)).unwrap().id());

        assert_eq!(5, lookup.find(0, Some(200)).unwrap().id());
        assert_eq!(5, lookup.find(1024, Some(200)).unwrap().id());
        assert_eq!(5, lookup.find(2048, Some(200)).unwrap().id());
        assert_eq!(5, lookup.find(128, Some(200)).unwrap().id());
        assert_eq!(5, lookup.find(128, Some(200)).unwrap().id());
    }

    #[test]
    fn file_to_va() {
        let start = 4096;
        let end = start + 4096;
        let file_offset = 1024;

        let mapping = ExportMapping::new(0, 0, start, end, file_offset, false, 0, UnwindType::Prolog);

        /* Simple in range case: start */
        let va_range = mapping.file_to_va_range(1024, 1096).unwrap();
        assert_eq!((start, start + 72), va_range);

        /* Simple in range case: middle */
        let va_range = mapping.file_to_va_range(1096, 2048).unwrap();
        assert_eq!((start + 72, start + 72 + 952), va_range);

        /* Entirely out of range cases */
        assert!(mapping.file_to_va_range(end, end+1).is_none());
        assert!(mapping.file_to_va_range(0, 1023).is_none());

        /* Partial start case */
        let va_range = mapping.file_to_va_range(956, 1096).unwrap();
        assert_eq!((start, start + 72), va_range);

        /* Partial end case */
        let va_range = mapping.file_to_va_range(1096, 9216).unwrap();
        assert_eq!((start + 72, end), va_range);
    }
}
