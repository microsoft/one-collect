// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use std::fs::File;
use std::cell::OnceCell;
use std::collections::HashSet;

use tracing::debug;

use crate::intern::InternedCallstacks;

use crate::ruwind::{CodeSection, Unwindable};

use super::*;
use super::os::OSExportProcess;
use super::mappings::ExportMappingLookup;
use super::symbols::*;

#[derive(Clone, Copy, PartialEq)]
pub enum MetricValue {
    Count(u64),
    Duration(u64),
    Bytes(u64),
    Span(usize),
}

impl MetricValue {
    pub fn try_get_value_closure(
        metric_type: &str,
        data_type: &str) -> Option<Box<dyn FnMut(&[u8]) -> anyhow::Result<MetricValue>>> {
        let signed;
        let size;

        match data_type {
            "char" | "s8" | "i8" => {
                signed = true;
                size = 1;
            },

            "unsigned char" | "u8" => {
                signed = false;
                size = 1;
            },

            "short" | "s16" | "i16" => {
                signed = true;
                size = 2;
            },

            "unsigned short" | "u16" => {
                signed = false;
                size = 2;
            },

            "int" | "s32" | "i32" => {
                signed = true;
                size = 4;
            },

            "unsigned int" | "u32" => {
                signed = false;
                size = 4;
            },

            "long" | "s64" | "i64" => {
                signed = true;
                size = 8;
            },

            "unsigned long" | "u64" => {
                signed = false;
                size = 8;
            },

            _ => { return None; },
        }

        match metric_type {
            "count" => {
                match size {
                    1 => {
                        if signed {
                            Some(Box::new(|data| {
                                let i = i8::from_ne_bytes(data[0..1].try_into()?);
                                if i > 0 {
                                    Ok(MetricValue::Count(i as u64))
                                } else {
                                    Ok(MetricValue::Count(0))
                                }
                            }))
                        } else {
                            Some(Box::new(|data| {
                                Ok(MetricValue::Count(
                                    u8::from_ne_bytes(data[0..1].try_into()?) as u64))
                            }))
                        }
                    },

                    2 => {
                        if signed {
                            Some(Box::new(|data| {
                                let i = i16::from_ne_bytes(data[0..2].try_into()?);
                                if i > 0 {
                                    Ok(MetricValue::Count(i as u64))
                                } else {
                                    Ok(MetricValue::Count(0))
                                }
                            }))
                        } else {
                            Some(Box::new(|data| {
                                Ok(MetricValue::Count(
                                    u16::from_ne_bytes(data[0..2].try_into()?) as u64))
                            }))
                        }
                    },

                    4 => {
                        if signed {
                            Some(Box::new(|data| {
                                let i = i32::from_ne_bytes(data[0..4].try_into()?);
                                if i > 0 {
                                    Ok(MetricValue::Count(i as u64))
                                } else {
                                    Ok(MetricValue::Count(0))
                                }
                            }))
                        } else {
                            Some(Box::new(|data| {
                                Ok(MetricValue::Count(
                                    u32::from_ne_bytes(data[0..4].try_into()?) as u64))
                            }))
                        }
                    },

                    8 => {
                        if signed {
                            Some(Box::new(|data| {
                                let i = i64::from_ne_bytes(data[0..8].try_into()?);
                                if i > 0 {
                                    Ok(MetricValue::Count(i as u64))
                                } else {
                                    Ok(MetricValue::Count(0))
                                }
                            }))
                        } else {
                            Some(Box::new(|data| {
                                Ok(MetricValue::Count(
                                    u64::from_ne_bytes(data[0..8].try_into()?) as u64))
                            }))
                        }
                    },

                    _ => { None },
                }
            },

            "duration" => {
                match size {
                    1 => {
                        if signed {
                            Some(Box::new(|data| {
                                let i = i8::from_ne_bytes(data[0..1].try_into()?);
                                if i > 0 {
                                    Ok(MetricValue::Duration(i as u64))
                                } else {
                                    Ok(MetricValue::Duration(0))
                                }
                            }))
                        } else {
                            Some(Box::new(|data| {
                                Ok(MetricValue::Count(
                                    u8::from_ne_bytes(data[0..1].try_into()?) as u64))
                            }))
                        }
                    },

                    2 => {
                        if signed {
                            Some(Box::new(|data| {
                                let i = i16::from_ne_bytes(data[0..2].try_into()?);
                                if i > 0 {
                                    Ok(MetricValue::Duration(i as u64))
                                } else {
                                    Ok(MetricValue::Duration(0))
                                }
                            }))
                        } else {
                            Some(Box::new(|data| {
                                Ok(MetricValue::Duration(
                                    u16::from_ne_bytes(data[0..2].try_into()?) as u64))
                            }))
                        }
                    },

                    4 => {
                        if signed {
                            Some(Box::new(|data| {
                                let i = i32::from_ne_bytes(data[0..4].try_into()?);
                                if i > 0 {
                                    Ok(MetricValue::Duration(i as u64))
                                } else {
                                    Ok(MetricValue::Duration(0))
                                }
                            }))
                        } else {
                            Some(Box::new(|data| {
                                Ok(MetricValue::Duration(
                                    u32::from_ne_bytes(data[0..4].try_into()?) as u64))
                            }))
                        }
                    },

                    8 => {
                        if signed {
                            Some(Box::new(|data| {
                                let i = i64::from_ne_bytes(data[0..8].try_into()?);
                                if i > 0 {
                                    Ok(MetricValue::Duration(i as u64))
                                } else {
                                    Ok(MetricValue::Duration(0))
                                }
                            }))
                        } else {
                            Some(Box::new(|data| {
                                Ok(MetricValue::Duration(
                                    u64::from_ne_bytes(data[0..8].try_into()?) as u64))
                            }))
                        }
                    },

                    _ => { None },
                }
            },

            "bytes" => {
                match size {
                    1 => {
                        if signed {
                            Some(Box::new(|data| {
                                let i = i8::from_ne_bytes(data[0..1].try_into()?);
                                if i > 0 {
                                    Ok(MetricValue::Bytes(i as u64))
                                } else {
                                    Ok(MetricValue::Bytes(0))
                                }
                            }))
                        } else {
                            Some(Box::new(|data| {
                                Ok(MetricValue::Count(
                                    u8::from_ne_bytes(data[0..1].try_into()?) as u64))
                            }))
                        }
                    },

                    2 => {
                        if signed {
                            Some(Box::new(|data| {
                                let i = i16::from_ne_bytes(data[0..2].try_into()?);
                                if i > 0 {
                                    Ok(MetricValue::Bytes(i as u64))
                                } else {
                                    Ok(MetricValue::Bytes(0))
                                }
                            }))
                        } else {
                            Some(Box::new(|data| {
                                Ok(MetricValue::Bytes(
                                    u16::from_ne_bytes(data[0..2].try_into()?) as u64))
                            }))
                        }
                    },

                    4 => {
                        if signed {
                            Some(Box::new(|data| {
                                let i = i32::from_ne_bytes(data[0..4].try_into()?);
                                if i > 0 {
                                    Ok(MetricValue::Bytes(i as u64))
                                } else {
                                    Ok(MetricValue::Bytes(0))
                                }
                            }))
                        } else {
                            Some(Box::new(|data| {
                                Ok(MetricValue::Bytes(
                                    u32::from_ne_bytes(data[0..4].try_into()?) as u64))
                            }))
                        }
                    },

                    8 => {
                        if signed {
                            Some(Box::new(|data| {
                                let i = i64::from_ne_bytes(data[0..8].try_into()?);
                                if i > 0 {
                                    Ok(MetricValue::Bytes(i as u64))
                                } else {
                                    Ok(MetricValue::Bytes(0))
                                }
                            }))
                        } else {
                            Some(Box::new(|data| {
                                Ok(MetricValue::Bytes(
                                    u64::from_ne_bytes(data[0..8].try_into()?) as u64))
                            }))
                        }
                    },

                    _ => { None },
                }
            },

            _ => { None },
        }
    }
}

#[derive(Clone, Copy)]
pub struct ExportProcessSample {
    time: u64,
    value: MetricValue,
    cpu: u16,
    kind: u16,
    tid: u32,
    ip: u64,

    /*
     * Never expect more than millions of these:
     * Callers expect these to be usize for ease of use.
     * However, we never expect this to get into the billions.
     * We can save space by casting in and out of this struct
     * safely from usize to u32 and back.
     */
    callstack_id: u32,
    record_id: u32,
    attributes_id: u32,
}

impl ExportProcessSample {
    pub fn new(
        time: u64,
        value: MetricValue,
        cpu: u16,
        kind: u16,
        tid: u32,
        ip: u64,
        callstack_id: usize) -> Self {
        let callstack_id = callstack_id as u32;

        Self {
            time,
            value,
            cpu,
            kind,
            tid,
            ip,
            callstack_id,
            record_id: 0,
            attributes_id: 0,
        }
    }

    pub fn time_mut(&mut self) -> &mut u64 { &mut self.time }

    pub fn value_mut(&mut self) -> &mut MetricValue { &mut self.value }

    pub fn time(&self) -> u64 { self.time }

    pub fn value(&self) -> MetricValue { self.value }

    pub fn cpu(&self) -> u16 { self.cpu }

    pub fn kind(&self) -> u16 { self.kind }

    pub fn tid(&self) -> u32 { self.tid }

    pub fn ip(&self) -> u64 { self.ip }

    pub fn callstack_id(&self) -> usize { self.callstack_id as usize }

    pub fn record_id(&self) -> usize { self.record_id as usize }

    pub fn has_record(&self) -> bool { self.record_id != 0 }

    pub fn attach_record(
        &mut self,
        record_id: usize) {
        self.record_id = record_id as u32;
    }

    pub fn attributes_id(&self) -> usize { self.attributes_id as usize }

    pub fn has_attributes(&self) -> bool { self.attributes_id != 0 }

    pub fn attach_attributes(
        &mut self,
        attributes_id: usize) {
        self.attributes_id = attributes_id as u32;
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ExportMappingUnload {
    time: u64,
    id: usize,
    start: u64,
    end: u64,
    #[cfg(target_os = "linux")]
    projected_kernel: bool,
}

impl PartialEq for ExportMappingUnload {
    fn eq(&self, other: &Self) -> bool {
        self.time == other.time && self.id == other.id &&
            self.start == other.start && self.end == other.end
    }
}

impl Eq for ExportMappingUnload {}

impl ExportMappingUnload {
    pub fn new(
        time: u64,
        id: usize,
        start: u64,
        end: u64) -> Self {
        Self {
            time, id, start, end,
            #[cfg(target_os = "linux")]
            projected_kernel: false,
        }
    }

    pub fn time(&self) -> u64 { self.time }

    pub fn id(&self) -> usize { self.id }

    pub fn start(&self) -> u64 { self.start }

    pub fn end(&self) -> u64 { self.end }
}

const EXPORT_PROCESS_FLAG_CREATED: u8 = 1 << 0;
const EXPORT_PROCESS_FLAG_EXITED: u8 = 1 << 1;
const EXPORT_PROCESS_FLAG_CREATE_REPORTED: u8 = 1 << 2;

pub struct ExportProcessReplay<'a> {
    process: &'a ExportProcess,
    current_time: u64,
    sample_index: usize,
    mapping_index: usize,
    mapping_unload_index: usize,
    flags: u8,
}

impl<'a> ExportProcessReplay<'a> {
    fn new(process: &'a ExportProcess) -> Self {
        let mut replay = Self {
            process,
            current_time: u64::MAX,
            sample_index: 0,
            mapping_index: 0,
            mapping_unload_index: 0,
            flags: 0,
        };

        /* Pre-advance to ensure accurate state */
        replay.advance();

        replay
    }

    pub fn process(&self) -> &'a ExportProcess { self.process }

    pub fn time(&self) -> u64 { self.current_time }

    /*
     * Several replay steps can share a time. Create is reported on the
     * first; unloads precede mappings and samples; exit is reported on
     * the last.
     */
    pub fn created_event(&self) -> bool {
        if self.flags & EXPORT_PROCESS_FLAG_CREATE_REPORTED != 0 {
            return false;
        }

        if let Some(time) = self.process.create_time_qpc {
            if time == self.current_time {
                return true;
            }
        }

        false
    }

    pub fn exited_event(&self) -> bool {
        if let Some(time) = self.process.exit_time_qpc {
            if time == self.current_time {
                return !self.more_at_current_time();
            }
        }

        false
    }

    pub fn sample_event(&self) -> Option<&'a ExportProcessSample> {
        if self.mapping_unload_event().is_some() ||
           self.mapping_event().is_some() {
            return None;
        }

        if let Some(sample) = self.try_get_sample() {
            if sample.time() == self.current_time {
                return Some(sample);
            }
        }

        None
    }

    fn more_at_current_time(&self) -> bool {
        let at_time = |time: Option<u64>| time == Some(self.current_time);

        if self.mapping_unload_event().is_some() {
            return at_time(
                self.process.mapping_unloads.get(self.mapping_unload_index + 1)
                    .map(|unload| unload.time())) ||
                at_time(self.try_get_mapping().map(|mapping| mapping.time())) ||
                at_time(self.try_get_sample().map(|sample| sample.time()));
        }

        if self.mapping_event().is_some() {
            return at_time(self.process.mappings().get(self.mapping_index + 1).map(|m| m.time())) ||
                at_time(self.try_get_mapping_unload().map(|unload| unload.time())) ||
                at_time(self.try_get_sample().map(|s| s.time()));
        }

        if self.sample_event().is_some() {
            return at_time(self.process.samples().get(self.sample_index + 1).map(|s| s.time()));
        }

        false
    }

    pub fn mapping_unload_event(&self) -> Option<&'a ExportMappingUnload> {
        if let Some(unload) = self.try_get_mapping_unload() {
            if unload.time() == self.current_time &&
               !self.same_time_load_pending(unload.id()) {
                return Some(unload);
            }
        }

        None
    }

    fn same_time_load_pending(
        &self,
        id: usize) -> bool {
        self.process.mappings()[self.mapping_index.min(self.process.mappings().len())..]
            .iter()
            .take_while(|mapping| mapping.time() == self.current_time)
            .any(|mapping| mapping.id() == id)
    }

    pub fn mapping_event(&self) -> Option<&'a ExportMapping> {
        if self.mapping_unload_event().is_some() {
            return None;
        }

        if let Some(mapping) = self.try_get_mapping() {
            if mapping.time() == self.current_time {
                return Some(mapping);
            }
        }

        None
    }

    pub(crate) fn try_get_sample(&self) -> Option<&'a ExportProcessSample> {
        self.process.samples().get(self.sample_index)
    }

    pub(crate) fn try_get_mapping(&self) -> Option<&'a ExportMapping> {
        self.process.mappings().get(self.mapping_index)
    }

    pub(crate) fn try_get_mapping_unload(&self) -> Option<&'a ExportMappingUnload> {
        self.process.mapping_unloads.get(self.mapping_unload_index)
    }

    pub(crate) const fn done(&self) -> bool { self.current_time == u64::MAX }

    pub(crate) fn advance(&mut self) {
        if self.created_event() {
            self.flags |= EXPORT_PROCESS_FLAG_CREATE_REPORTED;
        }

        /* Advance index by time */
        let sample = self.sample_event().is_some();
        let mapping = self.mapping_event().is_some();
        let unload = self.mapping_unload_event().is_some();

        if sample {
            self.sample_index += 1;
        }

        if mapping {
            self.mapping_index += 1;
        }

        if unload {
            self.mapping_unload_index += 1;
        }

        /* Reset to find the earliest time */
        self.current_time = u64::MAX;

        /* Advance current time to earliest event */
        if let Some(sample) = self.try_get_sample() {
            if sample.time() < self.current_time {
                self.current_time = sample.time();
            }
        }

        if let Some(mapping) = self.try_get_mapping() {
            if mapping.time() < self.current_time {
                self.current_time = mapping.time();
            }
        }

        if let Some(unload) = self.try_get_mapping_unload() {
            if unload.time() < self.current_time {
                self.current_time = unload.time();
            }
        }

        /* Take into account process states */
        if self.flags & EXPORT_PROCESS_FLAG_CREATED == 0 {
            if let Some(time) = self.process.create_time_qpc {
                if time < self.current_time {
                    self.current_time = time;
                }
            } else {
                /* No time, so just set flags */
                self.flags |= EXPORT_PROCESS_FLAG_CREATED;
            }
        }

        if self.flags & EXPORT_PROCESS_FLAG_EXITED == 0 {
            if let Some(time) = self.process.exit_time_qpc {
                if time < self.current_time {
                    self.current_time = time;
                }
            } else {
                /* No time, so just set flags */
                self.flags |= EXPORT_PROCESS_FLAG_EXITED;
            }
        }

        /* Update flags (Must be done later to allow exit/create inversion) */
        if self.created_event() {
            self.flags |= EXPORT_PROCESS_FLAG_CREATED;
        }

        if self.exited_event() {
            self.flags |= EXPORT_PROCESS_FLAG_EXITED;
        }
    }
}

pub struct ExportProcess {
    pid: u32,
    comm_id: Option<usize>,
    ns_pid: Option<u32>,
    pub(crate) os: OSExportProcess,
    samples: Vec<ExportProcessSample>,
    mappings: ExportMappingLookup,
    mapping_unloads: Vec<ExportMappingUnload>,
    mapping_unloads_by_id: HashMap<usize, Vec<ExportMappingUnload>>,
    #[cfg(target_os = "linux")]
    kernel_projection_owner: std::sync::Arc<()>,
    anon_maps: bool,
    create_time_qpc: Option<u64>,
    exit_time_qpc: Option<u64>,
    dyn_symbols: Vec<ExportTimeSymbol>,
    user_ips: OnceCell<Vec<u64>>,
    user_page_map: OnceCell<SymbolPageMap>,
}

pub trait ExportProcessOSHooks {
    fn os_open_file(
        &self,
        path: &Path) -> anyhow::Result<File>;

    fn system_page_mask(&self) -> u64;

    fn system_page_size(&self) -> u64;
}

impl Unwindable for ExportProcess {
    fn find<'a>(
        &'a self,
        ip: u64) -> Option<&'a dyn CodeSection> {
        self.find_section(ip)
    }
}

impl ExportProcess {
    fn allocate_dynamic_mapping_id(
        &self,
        map_index: &mut usize,
        used: &mut HashSet<usize>) -> usize {
        while used.contains(map_index) {
            *map_index += 1;
        }
        let id = *map_index;
        *map_index += 1;
        used.insert(id);
        id
    }

    fn clip_symbol_to_mapping(
        symbol: &ExportSymbol,
        mapping: &ExportMapping) -> Option<ExportSymbol> {
        let start = symbol.start().max(mapping.start());
        let end = symbol.end().min(mapping.end());
        (start <= end).then(|| ExportSymbol::new(symbol.name_id(), start, end))
    }

    pub fn new(pid: u32) -> Self {
        Self {
            pid,
            ns_pid: None,
            comm_id: None,
            os: OSExportProcess::new(),
            samples: Vec::new(),
            mappings: ExportMappingLookup::default(),
            mapping_unloads: Vec::new(),
            mapping_unloads_by_id: HashMap::new(),
            #[cfg(target_os = "linux")]
            kernel_projection_owner: std::sync::Arc::new(()),
            anon_maps: false,
            create_time_qpc: None,
            exit_time_qpc: None,
            dyn_symbols: Vec::new(),
            user_ips: OnceCell::new(),
            user_page_map: OnceCell::new(),
        }
    }

    /*
     * Need to keep this crate local, since we need to ensure things
     * are properly sorted before calling this method. Rust doesn't
     * seem to have a &mut self that can be later changed to &self
     * from within a method. We need to find a better pattern if there
     * is a need to call this directly on a single process instead
     * of using ExportMachine::replay_by_time().
     */
    pub(crate) fn to_replay(&self) -> ExportProcessReplay<'_> {
        ExportProcessReplay::new(&self)
    }

    pub fn open_file(
        &self,
        path: &Path) -> anyhow::Result<File> {
        self.os_open_file(path)
    }

    fn find_section(
        &self,
        ip: u64) -> Option<&dyn CodeSection> {
        match self.find_mapping(ip, None) {
            Some(mapping) => { Some(mapping) },
            None => { None },
        }
    }

    pub fn find_mapping(
        &self,
        ip: u64,
        time: Option<u64>) -> Option<&ExportMapping> {
        let index = self.find_mapping_index(ip, time)?;
        self.mappings.mappings().get(index)
    }

    fn find_mapping_index(
        &self,
        ip: u64,
        time: Option<u64>) -> Option<usize> {
        let time = time.unwrap_or(u64::MAX);
        let is_live = |mapping: &ExportMapping| {
            !self.mapping_unloads_by_id.get(&mapping.id()).is_some_and(|unloads| {
                unloads.iter().any(|unload| {
                    unload.start() <= ip &&
                    ip <= unload.end() &&
                    unload.time() <= time
                })
            })
        };
        if self.mapping_unloads.is_empty() {
            self.mappings.find_index_where(ip, Some(time), is_live)
        } else {
            self.mappings.find_index_where_timed(ip, time, |mapping| {
                self.mapping_unloads_by_id.get(&mapping.id()).and_then(|unloads| {
                    unloads.iter()
                        .filter(|unload| unload.start() <= mapping.start() &&
                            unload.end() >= mapping.end())
                        .map(|unload| unload.time())
                        .min()
                })
            }, is_live)
        }
    }

    pub fn add_mapping(
        &mut self,
        mapping: ExportMapping) {
        #[cfg(target_os = "linux")]
        let mapping = {
            let mut mapping = mapping;
            mapping.projected_kernel = None;
            mapping
        };
        self.insert_mapping(mapping);
    }

    fn insert_mapping(&mut self, mapping: ExportMapping) {
        if mapping.anon() {
            self.anon_maps = true;
        }

        self.mappings.mappings_mut().push(mapping);
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn add_kernel_mapping(&mut self, mut mapping: ExportMapping) {
        mapping.projected_kernel = Some(self.kernel_projection_owner.clone());
        self.insert_mapping(mapping);
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn clear_kernel_mappings(&mut self) {
        let owner = &self.kernel_projection_owner;
        let is_owned = |mapping: &ExportMapping| mapping.projected_kernel.as_ref()
            .is_some_and(|projection| std::sync::Arc::ptr_eq(projection, owner));
        if !self.mappings.mappings().iter().any(&is_owned) &&
            !self.mapping_unloads.iter().any(|unload| unload.projected_kernel) {
            return;
        }
        self.mappings.mappings_mut().retain(|mapping| !is_owned(mapping));
        self.mapping_unloads.retain(|unload| !unload.projected_kernel);
        self.mapping_unloads_by_id.clear();
        for unload in &self.mapping_unloads {
            self.mapping_unloads_by_id.entry(unload.id()).or_default().push(*unload);
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn add_kernel_mapping_unload(&mut self, mut unload: ExportMappingUnload) {
        unload.projected_kernel = true;
        self.insert_mapping_unload(unload);
    }

    pub fn add_mapping_unload(
        &mut self,
        unload: ExportMappingUnload) {
        #[cfg(target_os = "linux")]
        let unload = ExportMappingUnload { projected_kernel: false, ..unload };
        self.insert_mapping_unload(unload);
    }

    fn insert_mapping_unload(&mut self, unload: ExportMappingUnload) {
        self.mappings.invalidate_timed_lookup();
        self.mapping_unloads_by_id.entry(unload.id()).or_default().push(unload);
        self.mapping_unloads.push(unload);
    }

    pub fn needs_dynamic_symbol(
        &self,
        symbol: &DynamicSymbol,
        callstacks: &InternedCallstacks) -> bool {
        if symbol.has_flag(SYM_FLAG_MUST_MATCH) {
            /* Only build the map once until new samples come in */
            let page_map = self.user_page_map.get_or_init(|| {
                let mut page_map = SymbolPageMap::new(256);

                for addr in self.cached_user_ips(callstacks, None) {
                    page_map.mark_ip(*addr);
                }

                page_map
            });

            /* Check map to determine if we need the symbol */
            if !page_map.seen_range(symbol.start(), symbol.end()) {
                return false;
            }
        }

        true
    }

    pub fn add_dynamic_symbol(
        &mut self,
        symbol: ExportTimeSymbol) {
        self.dyn_symbols.push(symbol);
    }

    // Clip synthetic page mappings to the gap containing the symbol.
    fn dynamic_mapping_bounds(
        &self,
        address: u64,
        time: u64,
        mut start: u64,
        mut end: u64) -> Option<(u64, u64)> {
        if self.mapping_unloads.is_empty() {
            return Some((start, end));
        }

        for mapping in self.mappings.mappings() {
            if mapping.time() > time || mapping.end() < start || mapping.start() > end {
                continue;
            }
            let mut live = vec![(mapping.start().max(start), mapping.end().min(end))];
            if let Some(unloads) = self.mapping_unloads_by_id.get(&mapping.id()) {
                for unload in unloads.iter().filter(|unload| unload.time() <= time) {
                    let mut remaining = Vec::new();
                    for (left, right) in live {
                        if unload.end() < left || unload.start() > right {
                            remaining.push((left, right));
                        } else {
                            if left < unload.start() {
                                remaining.push((left, unload.start() - 1));
                            }
                            if unload.end() < right {
                                remaining.push((unload.end() + 1, right));
                            }
                        }
                    }
                    live = remaining;
                }
            }
            for (left, right) in live {
                if right < address {
                    start = start.max(right + 1);
                } else if left > address {
                    end = end.min(left - 1);
                } else {
                    return None;
                }
            }
        }
        Some((start, end))
    }

    pub fn add_dynamic_symbol_mappings(
        &mut self,
        map_index: &mut usize) {
        let mut used_mapping_ids: HashSet<_> = self.mappings.mappings().iter()
            .map(|mapping| mapping.id())
            .chain(self.mapping_unloads.iter().map(|unload| unload.id()))
            .collect();
        self.add_dynamic_symbol_mappings_with_used_ids(map_index, &mut used_mapping_ids);
    }

    pub(crate) fn add_dynamic_symbol_mappings_with_used_ids(
        &mut self,
        map_index: &mut usize,
        used_mapping_ids: &mut HashSet<usize>) {
        /* Sort by symbol address range */
        self.dyn_symbols.sort_by(|a,b| {
            b.symbol().start().cmp(&a.symbol().start())
        });

        /* We will add dynamic mappings at a page boundary */
        let mut dyn_mappings: Vec<ExportMapping> = Vec::new();
        let mut fallback_symbols = Vec::new();
        let mut fallback_symbol_times = HashMap::new();
        let page_mask = self.system_page_mask();
        let page_size = self.system_page_size();

        /* Mutably drain without references */
        while !self.dyn_symbols.is_empty() {
            /* SAFETY: Checked non-empty already */
            let dyn_symbol = self.dyn_symbols.pop().unwrap();
            let time = dyn_symbol.time();
            let symbol = dyn_symbol.symbol();

            /* Link mappings */
            match self.find_mapping_index(
                symbol.start(),
                Some(time)) {
                Some(index) => {
                    /* Already mapped region, simply add */
                    self.mappings.add_symbol(index, symbol);
                },
                None => {
                    if !self.mapping_unloads.is_empty() {
                        fallback_symbols.push((time, symbol.clone()));
                    }
                    if let Some(mapping) = dyn_mappings.iter_mut().find(|mapping| {
                        mapping.contains_ip(symbol.start()) &&
                            symbol.end() <= mapping.end() &&
                            mapping.time() <= time
                    }) {
                        if !self.mapping_unloads.is_empty() {
                            let key = (mapping.id(), symbol.name_id(), symbol.start(), symbol.end());
                            fallback_symbol_times.entry(key)
                                .and_modify(|first: &mut u64| *first = (*first).min(time))
                                .or_insert(time);
                        }
                        mapping.add_symbol(symbol);
                        continue;
                    }
                    let page_start = symbol.start() & page_mask;
                    let page_end = (symbol.end() & page_mask).saturating_add(page_size - 1);
                    let (start, end) = self.dynamic_mapping_bounds(
                        symbol.start(), time, page_start, page_end)
                        .expect("unmapped symbol must have an uncovered range");
                    /* Not found, check our in-progress maps */
                    let mut found = false;

                    for mapping in &mut dyn_mappings {
                        if mapping.contains_ip(symbol.start()) {
                            let new_time = mapping.time().min(time);
                            let new_start = mapping.start();
                            let new_end = mapping.end().max(end);
                            if self.dynamic_mapping_bounds(
                                symbol.start(), new_time, new_start, new_end)
                                != Some((new_start, new_end)) {
                                continue;
                            }
                            /* Update time and add symbol */
                            *mapping.time_mut() = new_time;

                            /* Extend out to next page if needed */
                            *mapping.end_mut() = new_end;

                            if let Some(symbol) = Self::clip_symbol_to_mapping(&symbol, mapping) {
                                if !self.mapping_unloads.is_empty() {
                                    let key = (mapping.id(), symbol.name_id(), symbol.start(), symbol.end());
                                    fallback_symbol_times.entry(key)
                                        .and_modify(|first: &mut u64| *first = (*first).min(time))
                                        .or_insert(time);
                                }
                                mapping.add_symbol(symbol);
                            }

                            /* No more checking */
                            found = true;
                            break;
                        }
                    }

                    /* Add a new mapping if needed */
                    if !found {
                        let mapping_id = self.allocate_dynamic_mapping_id(map_index, used_mapping_ids);
                        let mut mapping = ExportMapping::new(
                            time,
                            0,
                            start,
                            end,
                            0,
                            true,
                            mapping_id,
                            UnwindType::Prolog);

                        if let Some(symbol) = Self::clip_symbol_to_mapping(&symbol, &mapping) {
                            if !self.mapping_unloads.is_empty() {
                                let key = (mapping.id(), symbol.name_id(), symbol.start(), symbol.end());
                                fallback_symbol_times.entry(key)
                                    .and_modify(|first: &mut u64| *first = (*first).min(time))
                                    .or_insert(time);
                            }
                            mapping.add_symbol(symbol);
                        }

                        dyn_mappings.push(mapping);
                    }
                }
            }
        }

        // Later fallback overlays must retain earlier fallback symbols they cover.
        if !fallback_symbols.is_empty() {
            // Process each time group before later overlays so inherited names
            // keep their prior mapping's precedence as well as their load time.
            let mut order: Vec<_> = (0..dyn_mappings.len()).collect();
            order.sort_by_key(|&index| dyn_mappings[index].time());
            let mut earlier_mappings: Vec<ExportMapping> = Vec::new();
            let mut first = 0;
            while first < order.len() {
                let mapping_time = dyn_mappings[order[first]].time();
                let mut end = first + 1;
                while end < order.len() && dyn_mappings[order[end]].time() == mapping_time {
                    end += 1;
                }
                for &index in &order[first..end] {
                    let mapping = &mut dyn_mappings[index];
                    let mut existing: std::collections::HashSet<_> = mapping.symbols().iter()
                        .map(|symbol| (symbol.name_id(), symbol.start(), symbol.end()))
                        .collect();
                    for earlier in &earlier_mappings {
                        for symbol in earlier.symbols() {
                            let key = (earlier.id(), symbol.name_id(), symbol.start(), symbol.end());
                            let Some(&symbol_time) = fallback_symbol_times.get(&key) else { continue };
                            if symbol_time > mapping_time {
                                continue;
                            }
                            if let Some(clipped) = Self::clip_symbol_to_mapping(symbol, mapping) {
                                let key = (mapping.id(), clipped.name_id(), clipped.start(), clipped.end());
                                fallback_symbol_times.entry(key)
                                    .and_modify(|first: &mut u64| *first = (*first).min(symbol_time))
                                    .or_insert(symbol_time);
                                if existing.insert((clipped.name_id(), clipped.start(), clipped.end())) {
                                    mapping.add_symbol(clipped);
                                }
                            }
                        }
                    }
                    for (time, symbol) in &fallback_symbols {
                        if *time <= mapping_time {
                            if let Some(clipped) = Self::clip_symbol_to_mapping(symbol, mapping) {
                                let key = (mapping.id(), clipped.name_id(), clipped.start(), clipped.end());
                                fallback_symbol_times.entry(key)
                                    .and_modify(|first: &mut u64| *first = (*first).min(*time))
                                    .or_insert(*time);
                                if existing.insert((clipped.name_id(), clipped.start(), clipped.end())) {
                                    mapping.add_symbol(clipped);
                                }
                            }
                        }
                    }
                }
                let mut completed: Vec<_> = order[first..end].iter()
                    .map(|&index| dyn_mappings[index].clone()).collect();
                completed.sort_by_key(|mapping| (
                    mapping.end() - mapping.start(),
                    std::cmp::Reverse(mapping.id())));
                completed.append(&mut earlier_mappings);
                earlier_mappings = completed;
                first = end;
            }

            // A symbol registered after an overlay that omits it becomes
            // visible over its own extent from its registration time.
            let mut successors: Vec<ExportMapping> = Vec::new();
            let mut by_time: Vec<_> = fallback_symbols.iter().collect();
            by_time.sort_by_key(|(time, _)| *time);
            for (time, symbol) in by_time {
                let mut pieces = Vec::new();
                for mapping in dyn_mappings.iter().chain(successors.iter()) {
                    if mapping.time() >= *time {
                        continue;
                    }
                    let Some(clipped) = Self::clip_symbol_to_mapping(symbol, mapping) else { continue };
                    // Earlier visible symbols keep precedence over overlapping later ones.
                    if !mapping.symbols().iter().any(|existing| {
                        existing.start() <= clipped.end() && clipped.start() <= existing.end()
                    }) {
                        pieces.push(clipped);
                    }
                }
                for clipped in pieces {
                    let Some((start, end)) = self.dynamic_mapping_bounds(
                        clipped.start(), *time, clipped.start(), clipped.end()) else { continue };
                    if successors.iter().any(|mapping| mapping.time() == *time &&
                        mapping.start() == start && mapping.end() == end &&
                        mapping.symbols()[0].name_id() == clipped.name_id()) {
                        continue;
                    }
                    let mapping_id = self.allocate_dynamic_mapping_id(map_index, used_mapping_ids);
                    let mut mapping = ExportMapping::new(
                        *time, 0, start, end, 0, true, mapping_id, UnwindType::Prolog);
                    if let Some(clipped) = Self::clip_symbol_to_mapping(&clipped, &mapping) {
                        mapping.add_symbol(clipped);
                        successors.push(mapping);
                    }
                }
            }
            dyn_mappings.append(&mut successors);
        }

        /* Add any dynamic mappings */
        if !dyn_mappings.is_empty() {
            self.mappings_mut().extend_from_slice(&dyn_mappings);
        }
    }

    pub fn add_sample(
        &mut self,
        sample: ExportProcessSample) {
        self.samples.push(sample);

        /* Invalidate sample-derived caches. */
        self.user_ips = OnceCell::new();
        self.user_page_map = OnceCell::new();
    }

    pub fn set_comm_id(
        &mut self,
        comm_id: usize) {
        self.comm_id = Some(comm_id);
    }

    pub fn set_create_time_qpc(
        &mut self,
        qpc: u64) {
        self.create_time_qpc = Some(qpc);
    }

    pub fn set_exit_time_qpc(
        &mut self,
        qpc: u64) {
        self.exit_time_qpc = Some(qpc);
    }

    pub fn sort_samples_by_time(&mut self) {
        self.samples.sort_by(|a, b| a.time.cmp(&b.time));
    }

    pub fn sort_mappings_by_time(&mut self) {
        self.mappings.sort_mappings_by_time();
    }

    pub fn sort_mapping_unloads_by_time(&mut self) {
        if self.mapping_unloads.is_empty() {
            return;
        }

        /*
         * At equal times, unloads of prior mappings replay before loads,
         * but an unload of a mapping loaded at that same time must follow
         * its load, so order those last.
         */
        let loads: std::collections::HashSet<(usize, u64)> = self.mappings()
            .iter()
            .map(|mapping| (mapping.id(), mapping.time()))
            .collect();

        self.mapping_unloads.sort_by_key(|unload| {
            (unload.time(), loads.contains(&(unload.id(), unload.time())))
        });
    }

    pub fn pid(&self) -> u32 { self.pid }

    pub fn ns_pid(&self) -> Option<u32> { self.ns_pid }

    pub fn ns_pid_mut(&mut self) -> &mut Option<u32> { &mut self.ns_pid }

    pub fn comm_id(&self) -> Option<usize> { self.comm_id }

    pub fn create_time_qpc(&self) -> Option<u64> { self.create_time_qpc }

    pub fn exit_time_qpc(&self) -> Option<u64> { self.exit_time_qpc }

    pub fn samples(&self) -> &Vec<ExportProcessSample> { &self.samples }

    pub fn mappings(&self) -> &Vec<ExportMapping> { self.mappings.mappings() }

    pub fn mappings_mut(&mut self) -> &mut Vec<ExportMapping> { self.mappings.mappings_mut() }

    pub fn mapping_unloads(&self) -> &[ExportMappingUnload] {
        &self.mapping_unloads
    }

    pub fn has_anon_mappings(&self) -> bool { self.anon_maps }

    pub fn get_unique_kernel_ips(
        &self,
        addrs: &mut HashSet<u64>,
        frames: &mut Vec<u64>,
        callstacks: &InternedCallstacks) {
        addrs.clear();
        frames.clear();

        for sample in &self.samples {
            /* Skip user mode samples */
            if sample.ip() < KERNEL_START {
                continue;
            }

            addrs.insert(sample.ip());

            if callstacks.from_id(
                sample.callstack_id(),
                frames).is_ok() {
                for frame in frames.iter() {
                    /* Stop on first user-mode frame */
                    if *frame < KERNEL_START {
                        break;
                    }

                    addrs.insert(*frame);
                }
            }
        }
    }

    /// Collects `(address, sample time)` for every kernel frame accepted by
    /// `filter`, sorted and deduplicated.
    pub fn get_kernel_ip_times(
        &self,
        filter: impl Fn(u64) -> bool,
        ip_times: &mut Vec<(u64, u64)>,
        frames: &mut Vec<u64>,
        callstacks: &InternedCallstacks) {
        ip_times.clear();
        frames.clear();

        for sample in &self.samples {
            if sample.ip() < KERNEL_START {
                continue;
            }

            let time = sample.time();

            if filter(sample.ip()) {
                ip_times.push((sample.ip(), time));
            }

            if callstacks.from_id(
                sample.callstack_id(),
                frames).is_ok() {
                for frame in frames.iter() {
                    if *frame < KERNEL_START {
                        break;
                    }

                    if filter(*frame) {
                        ip_times.push((*frame, time));
                    }
                }
            }
        }

        ip_times.sort_unstable();
        ip_times.dedup();
    }

    pub fn add_matching_anon_symbols(
        &mut self,
        addrs: &mut HashSet<u64>,
        frames: &mut Vec<u64>,
        sym_reader: &mut impl ExportSymbolReader,
        callstacks: &InternedCallstacks,
        strings: &mut InternedStrings) {
        addrs.clear();
        frames.clear();

        let pid = self.pid();
        for map_index in 0..self.mappings().len() {
            let map = &self.mappings()[map_index];
            if !map.anon() {
                continue;
            }

            addrs.clear();
            addrs.extend(self.cached_user_ips(callstacks, Some(map)));

            if addrs.is_empty() {
                debug!("add_matching_anon_symbols: no unique IPs in anonymous mapping: pid={}, mapping_start={:#x}",
                    pid, map.start());
                continue;
            }

            frames.clear();
            for addr in addrs.iter() {
                frames.push(*addr);
            }

            self.mappings_mut()[map_index].add_matching_symbols(
                frames,
                sym_reader,
                strings);
        }
    }

    /* Share one sample scan across symbol readers and restrict each mapping by binary search. */
    pub(crate) fn cached_user_ips(
        &self,
        callstacks: &InternedCallstacks,
        mapping: Option<&ExportMapping>) -> &[u64] {
        let ips = self.user_ips.get_or_init(|| {
            let mut addrs = HashSet::new();
            let mut frames = Vec::new();
            Self::get_unique_user_ips(
                &self.samples,
                &mut addrs,
                &mut frames,
                callstacks,
                None);

            let mut ips: Vec<_> = addrs.into_iter().collect();
            ips.sort_unstable();
            ips
        });

        match mapping {
            Some(mapping) => {
                let start = ips.partition_point(|ip| *ip < mapping.start());
                let end = ips[start..].partition_point(|ip| *ip <= mapping.end()) + start;
                &ips[start..end]
            },
            None => ips,
        }
    }

    pub fn get_unique_user_ips(
        samples: &[ExportProcessSample],
        addrs: &mut HashSet<u64>,
        frames: &mut Vec<u64>,
        callstacks: &InternedCallstacks,
        mapping: Option<&ExportMapping>) {
        addrs.clear();
        frames.clear();

        for sample in samples {
            /* Only add user frames */
            if sample.ip() < KERNEL_START {
                match mapping {
                    Some(mapping) => {
                        if mapping.contains_ip(sample.ip()) {
                            addrs.insert(sample.ip());
                        }
                    },
                    None => { addrs.insert(sample.ip()); }
                }
            }

            if callstacks.from_id(
                sample.callstack_id(),
                frames).is_ok() {
                for frame in frames.iter() {
                    /* Only add user frames */
                    if *frame < KERNEL_START {
                        match mapping {
                            Some(mapping) => {
                                if mapping.contains_ip(*frame) {
                                    addrs.insert(*frame);
                                }
                            },
                            None => { addrs.insert(*frame); }
                        }
                    }
                }
            }
        }
    }

    pub fn fork(
        &self,
        pid: u32) -> Self { 
        let mut fork = Self::new(pid);

        fork.comm_id = self.comm_id;
        fork.mappings = self.mappings.clone();
        #[cfg(target_os = "linux")]
        for (inherited, original) in fork.mappings.mappings_mut().iter_mut().zip(self.mappings.mappings()) {
            if original.projected_kernel.as_ref().is_some_and(|projection|
                std::sync::Arc::ptr_eq(projection, &self.kernel_projection_owner)) {
                inherited.projected_kernel = Some(fork.kernel_projection_owner.clone());
            }
        }
        fork.mapping_unloads = self.mapping_unloads.clone();
        fork.mapping_unloads_by_id = self.mapping_unloads_by_id.clone();
        fork.os = self.os.clone();

        fork
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cached_user_ips_preserve_mapping_matches() {
        let mut proc = ExportProcess::new(1);
        let mut callstacks = InternedCallstacks::new(8);
        let stack = callstacks.to_id(&[KERNEL_START, 30, 10, 30, 0, KERNEL_START - 1]);
        proc.add_sample(ExportProcessSample::new(
            0, MetricValue::Count(1), 0, 0, 1, 20, stack));
        proc.add_sample(ExportProcessSample::new(
            1, MetricValue::Count(1), 0, 0, 1, KERNEL_START, stack));
        proc.add_sample(ExportProcessSample::new(
            2, MetricValue::Count(1), 0, 0, 1, 40, u32::MAX as usize));

        assert_eq!(proc.cached_user_ips(&callstacks, None),
            &[0, 10, 20, 30, 40, KERNEL_START - 1]);
        let cached = proc.user_ips.get().unwrap().as_ptr();
        let mut addrs = HashSet::new();
        let mut frames = Vec::new();
        for (start, end) in [
            (0, 0), (0, 10), (10, 30), (11, 29), (30, 40), (41, 50),
            (KERNEL_START - 1, u64::MAX), (KERNEL_START, u64::MAX),
        ] {
            let map = new_mapping(0, start, end, 0);
            ExportProcess::get_unique_user_ips(
                proc.samples(), &mut addrs, &mut frames, &callstacks, Some(&map));
            let mut expected: Vec<_> = addrs.iter().copied().collect();
            expected.sort_unstable();
            assert_eq!(proc.cached_user_ips(&callstacks, Some(&map)), expected);
            assert_eq!(proc.user_ips.get().unwrap().as_ptr(), cached);
        }
    }

    #[test]
    fn cached_user_ips_match_legacy_scan_randomized() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };

        /* Clustered user addresses near zero and the kernel boundary, plus kernel addresses. */
        let random_ip = |r: u64| match r % 4 {
            0 => r >> 52,
            1 => KERNEL_START - 1 - ((r >> 50) % 64),
            2 => KERNEL_START + ((r >> 50) % 64),
            _ => 0x1000_0000 + ((r >> 40) % 0x10000),
        };

        for _ in 0..200 {
            let mut proc = ExportProcess::new(1);
            let mut callstacks = InternedCallstacks::new(64);
            let stack_count = (next() % 32) as usize;
            let stacks: Vec<_> = (0..stack_count).map(|_| {
                let frames: Vec<_> = (0..next() % 24).map(|_| random_ip(next())).collect();
                callstacks.to_id(&frames)
            }).collect();

            for time in 0..next() % 256 {
                let stack = if stacks.is_empty() || next() % 16 == 0 {
                    u32::MAX as usize
                } else {
                    stacks[(next() % stacks.len() as u64) as usize]
                };
                proc.add_sample(ExportProcessSample::new(
                    time, MetricValue::Count(1), 0, 0, 1, random_ip(next()), stack));
            }

            let mut addrs = HashSet::new();
            let mut frames = Vec::new();
            for _ in 0..32 {
                let (a, b) = (random_ip(next()), random_ip(next()));
                let map = new_mapping(0, a.min(b), a.max(b), 0);
                ExportProcess::get_unique_user_ips(
                    proc.samples(), &mut addrs, &mut frames, &callstacks, Some(&map));
                let mut expected: Vec<_> = addrs.iter().copied().collect();
                expected.sort_unstable();
                assert_eq!(proc.cached_user_ips(&callstacks, Some(&map)), expected);
            }

            ExportProcess::get_unique_user_ips(
                proc.samples(), &mut addrs, &mut frames, &callstacks, None);
            let mut expected: Vec<_> = addrs.into_iter().collect();
            expected.sort_unstable();
            assert_eq!(proc.cached_user_ips(&callstacks, None), expected);
        }
    }

    #[test]
    fn cached_user_ips_invalidated_with_samples() {
        let mut proc = ExportProcess::new(1);
        let mut callstacks = InternedCallstacks::new(8);
        let mut symbol = DynamicSymbol::new(0, 1, 0x1000, 0x10ff, "sampled");
        symbol.set_flag(SYM_FLAG_MUST_MATCH);
        assert!(!proc.needs_dynamic_symbol(&symbol, &callstacks));
        assert!(proc.cached_user_ips(&callstacks, None).is_empty());

        let stack = callstacks.to_id(&[0x1000]);
        proc.add_sample(ExportProcessSample::new(
            0, MetricValue::Count(1), 0, 0, 1, 0x2000, stack));
        assert!(proc.user_ips.get().is_none());
        assert!(proc.user_page_map.get().is_none());
        assert_eq!(proc.cached_user_ips(&callstacks, None), &[0x1000, 0x2000]);
        assert!(proc.needs_dynamic_symbol(&symbol, &callstacks));

        proc.add_sample(ExportProcessSample::new(
            1, MetricValue::Count(1), 0, 0, 1, 0x3000, stack));
        assert_eq!(proc.cached_user_ips(&callstacks, None), &[0x1000, 0x2000, 0x3000]);

        let fork = proc.fork(2);
        assert!(fork.cached_user_ips(&callstacks, None).is_empty());
    }

    fn new_mapping(
        time: u64,
        start: u64,
        end: u64,
        id: usize) -> ExportMapping {
        let mut map = ExportMapping::new(time, 0, start, end, 0, false, id, UnwindType::Prolog);
        map.set_node(ExportDevNode::from_parts(0, 0, id as u64));
        map
    }

    #[test]
    fn find_section() {
        let mut proc = ExportProcess::new(1);
        proc.add_mapping(new_mapping(0, 0, 1023, 1));
        proc.add_mapping(new_mapping(0, 1024, 2047, 2));
        proc.add_mapping(new_mapping(0, 2048, 3071, 3));

        /* Find should work properly */
        let found = proc.find_section(0);
        assert!(found.is_some());
        let found = found.unwrap();
        assert_eq!(1, found.key().ino);

        let found = proc.find_section(512);
        assert!(found.is_some());
        let found = found.unwrap();
        assert_eq!(1, found.key().ino);

        let found = proc.find_section(1024);
        assert!(found.is_some());
        let found = found.unwrap();
        assert_eq!(2, found.key().ino);

        let found = proc.find_section(2000);
        assert!(found.is_some());
        let found = found.unwrap();
        assert_eq!(2, found.key().ino);

        let found = proc.find_section(2048);
        assert!(found.is_some());
        let found = found.unwrap();
        assert_eq!(3, found.key().ino);

        let found = proc.find_section(3071);
        assert!(found.is_some());
        let found = found.unwrap();
        assert_eq!(3, found.key().ino);

        /* Outside all should find none */
        assert!(proc.find_section(3072).is_none());

        /* Should always find latest mapping */
        proc.add_mapping(new_mapping(200, 0, 1023, 4));

        let found = proc.find_section(0);
        assert!(found.is_some());
        let found = found.unwrap();
        assert_eq!(4, found.key().ino);

        proc.add_mapping(new_mapping(100, 10, 1023, 5));

        let found = proc.find_section(10);
        assert!(found.is_some());
        let found = found.unwrap();
        assert_eq!(4, found.key().ino);

        let found = proc.find_section(0);
        assert!(found.is_some());
        let found = found.unwrap();
        assert_eq!(4, found.key().ino);

        proc.add_mapping(new_mapping(300, 20, 1023, 6));

        let found = proc.find_section(0);
        assert!(found.is_some());
        let found = found.unwrap();
        assert_eq!(4, found.key().ino);

        let found = proc.find_section(20);
        assert!(found.is_some());
        let found = found.unwrap();
        assert_eq!(6, found.key().ino);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fallback_symbol_is_clipped_to_its_mapping_gap() {
        let mut process = ExportProcess::new(1);
        let page = process.system_page_size();
        let start = 2 * page;
        let mid = start + page / 2;
        let end = start + page - 1;
        process.add_mapping(new_mapping(5, mid, end, 7));
        process.add_mapping_unload(ExportMappingUnload::new(20, 7, mid, end));
        process.dyn_symbols.push(ExportTimeSymbol::new(
            5, ExportSymbol::new(1, start, end)));

        process.add_dynamic_symbol_mappings(&mut 0);

        let mapping = process.find_mapping(start, Some(5)).unwrap();
        assert_eq!((start, mid - 1), (mapping.start(), mapping.end()));
        assert_eq!((start, mid - 1),
            (mapping.symbols()[0].start(), mapping.symbols()[0].end()));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn later_fallback_mapping_inherits_clipped_earlier_symbol() {
        let mut process = ExportProcess::new(1);
        let page = process.system_page_size();
        let first = 2 * page;
        let second = 3 * page;
        process.add_mapping(new_mapping(1, first, first + page / 2 - 1, 7));
        process.add_mapping(new_mapping(1, second, second + page / 2 - 1, 8));
        process.add_mapping_unload(ExportMappingUnload::new(5, 7, first, first + page / 2 - 1));
        process.add_mapping_unload(ExportMappingUnload::new(5, 8, second, second + page / 2 - 1));
        process.dyn_symbols.push(ExportTimeSymbol::new(
            2, ExportSymbol::new(1, second - page / 16, second + page - 1)));
        process.dyn_symbols.push(ExportTimeSymbol::new(
            10, ExportSymbol::new(2, second, second + page - 1)));

        process.add_dynamic_symbol_mappings(&mut 0);

        let mapping = process.find_mapping(second, Some(10)).unwrap();
        assert!(mapping.symbols().iter().any(|symbol| {
            symbol.name_id() == 1 && symbol.start() == second && symbol.end() == second + page - 1
        }));
    }

    #[test]
    fn fallback_overlay_preserves_previously_visible_symbol_over_old_tail() {
        let mut process = ExportProcess::new(1);
        let page = process.system_page_size();
        process.add_mapping(new_mapping(0, page, 2 * page - 1, 7));
        process.add_mapping_unload(ExportMappingUnload::new(5, 7, page, 2 * page - 1));
        process.add_mapping(new_mapping(0, 2 * page, 3 * page - 1, 8));
        process.add_mapping_unload(ExportMappingUnload::new(9, 8, 2 * page, 3 * page - 1));
        process.add_dynamic_symbol(time_symbol(2, 1, page - 100, page + 50));
        process.add_dynamic_symbol(time_symbol(6, 2, page + 10, page + 30));
        process.add_dynamic_symbol(time_symbol(10, 3, page + 100, 2 * page + 10));
        process.add_dynamic_symbol_mappings(&mut 0);

        for time in [6, 10] {
            let ip = page + 20;
            let mapping = process.find_mapping(ip, Some(time)).unwrap();
            let symbol = mapping.symbols().iter()
                .find(|symbol| symbol.start() <= ip && ip <= symbol.end()).unwrap();
            assert_eq!(2, symbol.name_id(), "time {time}");
        }
        let mapping = process.find_mapping(page + 40, Some(10)).unwrap();
        let symbol = mapping.symbols().iter()
            .find(|symbol| symbol.start() <= page + 40 && page + 40 <= symbol.end()).unwrap();
        assert_eq!(1, symbol.name_id());
    }

    #[test]
    fn fallback_overlay_preserves_inherited_winner_across_multiple_overlays() {
        let mut process = ExportProcess::new(1);
        let page = process.system_page_size();
        process.add_mapping(new_mapping(0, page, 2 * page - 1, 7));
        process.add_mapping_unload(ExportMappingUnload::new(5, 7, page, 2 * page - 1));
        process.add_mapping(new_mapping(0, 2 * page, 3 * page - 1, 8));
        process.add_mapping_unload(ExportMappingUnload::new(7, 8, 2 * page, 3 * page - 1));
        process.add_mapping(new_mapping(0, 3 * page, 4 * page - 1, 9));
        process.add_mapping_unload(ExportMappingUnload::new(11, 9, 3 * page, 4 * page - 1));
        process.add_dynamic_symbol(time_symbol(2, 1, page - 100, page + 50));
        process.add_dynamic_symbol(time_symbol(6, 2, page + 10, page + 11));
        process.add_dynamic_symbol(time_symbol(10, 3, page + 20, page + 30));
        process.add_dynamic_symbol(time_symbol(8, 4, page + 80, 2 * page + 10));
        process.add_dynamic_symbol(time_symbol(12, 5, page + 100, 3 * page + 10));
        process.add_dynamic_symbol_mappings(&mut 0);

        for time in [8, 12] {
            let ip = page + 20;
            let mapping = process.find_mapping(ip, Some(time)).unwrap();
            let symbol = mapping.symbols().iter()
                .find(|symbol| symbol.start() <= ip && ip <= symbol.end()).unwrap();
            assert_eq!(1, symbol.name_id(), "time {time}");
        }
    }

    #[test]
    fn fallback_overlay_respects_equal_time_and_caller_mapping_winners() {
        let mut process = ExportProcess::new(1);
        let page = process.system_page_size();
        process.add_mapping(new_mapping(0, page, 2 * page - 1, 10));
        process.add_mapping_unload(ExportMappingUnload::new(1, 10, page, 2 * page - 1));
        process.add_mapping(new_mapping(2, 2 * page, 3 * page - 1, 7));
        process.add_mapping_unload(ExportMappingUnload::new(5, 7, 2 * page, 3 * page - 1));
        process.add_mapping(new_mapping(0, 3 * page, 4 * page - 1, 8));
        process.add_mapping_unload(ExportMappingUnload::new(11, 8, 3 * page, 4 * page - 1));
        let mut caller = new_mapping(13, page + 20, page + 30, 9);
        caller.add_symbol(ExportSymbol::new(6, page + 20, page + 30));
        process.add_mapping(caller);
        process.add_mapping_unload(ExportMappingUnload::new(16, 9, page + 20, page + 30));
        process.add_dynamic_symbol(time_symbol(0, 7, page - 100, page + 30));
        process.add_dynamic_symbol(time_symbol(2, 1, page + 10, page + 11));
        process.add_dynamic_symbol(time_symbol(6, 2, page + 20, 2 * page + 10));
        process.add_dynamic_symbol(time_symbol(1, 3, page + 31, page + 32));
        process.add_dynamic_symbol(time_symbol(12, 4, page + 100, 3 * page + 10));
        process.add_dynamic_symbol(time_symbol(1, 5, 2 * page + 20, 2 * page + 21));
        process.add_dynamic_symbol_mappings(&mut 0);

        let equal_time: Vec<_> = process.mappings().iter()
            .filter(|mapping| mapping.time() == 1 && mapping.contains_ip(page + 20))
            .collect();
        assert_eq!(2, equal_time.len());
        for (time, expected) in [(6, 7), (12, 7), (13, 6), (16, 7)] {
            let ip = page + 20;
            let mapping = process.find_mapping(ip, Some(time)).unwrap();
            let symbol = mapping.symbols().iter()
                .find(|symbol| symbol.start() <= ip && ip <= symbol.end()).unwrap();
            assert_eq!(expected, symbol.name_id(), "time {time}");
        }
    }

    #[test]
    fn fallback_overlay_does_not_inherit_future_symbol_from_older_mapping() {
        let mut process = ExportProcess::new(1);
        let page = process.system_page_size();
        process.add_mapping(new_mapping(0, 2 * page, 3 * page - 1, 8));
        process.add_mapping_unload(ExportMappingUnload::new(9, 8, 2 * page, 3 * page - 1));
        process.add_dynamic_symbol(time_symbol(2, 1, page + 10, page + 11));
        process.add_dynamic_symbol(time_symbol(15, 2, page + 20, page + 21));
        process.add_dynamic_symbol(time_symbol(10, 3, page + 100, 2 * page + 10));
        process.add_dynamic_symbol_mappings(&mut 0);

        let ip = page + 20;
        let mapping = process.find_mapping(ip, Some(10)).unwrap();
        assert_eq!(10, mapping.time());
        assert!(!mapping.symbols().iter().any(|symbol| symbol.start() <= ip && ip <= symbol.end()));

        let mapping = process.find_mapping(ip, Some(15)).unwrap();
        assert!(mapping.symbols().iter().any(|symbol| {
            symbol.name_id() == 2 && symbol.start() <= ip && ip <= symbol.end()
        }));
        let mapping = process.find_mapping(page + 100, Some(15)).unwrap();
        assert!(mapping.symbols().iter().any(|symbol| symbol.name_id() == 3));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fallback_mapping_id_skips_existing_mapping_and_unload_ids() {
        let mut process = ExportProcess::new(1);
        process.add_mapping(new_mapping(0, 0x1000, 0x1fff, 0));
        process.add_mapping_unload(ExportMappingUnload::new(10, 0, 0x1000, 0x1fff));
        process.dyn_symbols.push(ExportTimeSymbol::new(
            5, ExportSymbol::new(1, 0x2000, 0x20ff)));

        process.add_dynamic_symbol_mappings(&mut 0);

        let mapping = process.find_mapping(0x2000, Some(5)).unwrap();
        assert_ne!(0, mapping.id());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fallback_mapping_id_skips_ids_used_by_another_process() {
        let mut existing_process = ExportProcess::new(1);
        existing_process.add_mapping(new_mapping(0, 0x1000, 0x1fff, 0));
        existing_process.add_mapping_unload(ExportMappingUnload::new(10, 0, 0x1000, 0x1fff));

        let mut process = ExportProcess::new(2);
        process.add_mapping(new_mapping(0, 0x3000, 0x3fff, 5));
        process.add_mapping_unload(ExportMappingUnload::new(10, 5, 0x3000, 0x3fff));
        process.dyn_symbols.push(ExportTimeSymbol::new(
            5, ExportSymbol::new(1, 0x2000, 0x20ff)));

        let mut used_mapping_ids: HashSet<_> = existing_process.mappings().iter()
            .map(|mapping| mapping.id())
            .chain(existing_process.mapping_unloads().iter().map(|unload| unload.id()))
            .collect();
        used_mapping_ids.extend(process.mappings().iter().map(|mapping| mapping.id()));
        used_mapping_ids.extend(process.mapping_unloads().iter().map(|unload| unload.id()));

        let mut index = 0;
        process.add_dynamic_symbol_mappings_with_used_ids(&mut index, &mut used_mapping_ids);

        assert_eq!(1, process.find_mapping(0x2000, Some(5)).unwrap().id());
    }

    #[test]
    fn find_mapping_for_time() {
        let mut proc = ExportProcess::new(1);

        proc.add_mapping(new_mapping(0, 0, 1023, 1));
        proc.add_mapping(new_mapping(0, 1024, 2047, 2));
        proc.add_mapping(new_mapping(0, 2048, 3071, 3));

        /* Find should work properly */
        let found = proc.find_mapping(0, Some(0));
        assert!(found.is_some());
        let found = found.unwrap();
        assert_eq!(1, found.key().ino);

        let found = proc.find_mapping(512, Some(0));
        assert!(found.is_some());
        let found = found.unwrap();
        assert_eq!(1, found.key().ino);

        let found = proc.find_mapping(1024, Some(0));
        assert!(found.is_some());
        let found = found.unwrap();
        assert_eq!(2, found.key().ino);

        let found = proc.find_mapping(2000, Some(0));
        assert!(found.is_some());
        let found = found.unwrap();
        assert_eq!(2, found.key().ino);

        let found = proc.find_mapping(2048, Some(0));
        assert!(found.is_some());
        let found = found.unwrap();
        assert_eq!(3, found.key().ino);

        let found = proc.find_mapping(3071, Some(0));
        assert!(found.is_some());
        let found = found.unwrap();
        assert_eq!(3, found.key().ino);

        /* Outside all should find none */
        assert!(proc.find_mapping(3072, Some(0)).is_none());

        /* Find at times before and after should work */
        proc.add_mapping(new_mapping(200, 0, 1023, 5));
        proc.add_mapping(new_mapping(100, 10, 1023, 4));
        proc.add_mapping(new_mapping(300, 20, 1023, 6));

        let found = proc.find_mapping(0, Some(0));
        assert!(found.is_some());
        let found = found.unwrap();
        assert_eq!(1, found.key().ino);

        let found = proc.find_mapping(10, Some(100));
        assert!(found.is_some());
        let found = found.unwrap();
        assert_eq!(4, found.key().ino);

        let found = proc.find_mapping(0, Some(200));
        assert!(found.is_some());
        let found = found.unwrap();
        assert_eq!(5, found.key().ino);

        let found = proc.find_mapping(20, Some(1024));
        assert!(found.is_some());
        let found = found.unwrap();
        assert_eq!(6, found.key().ino);
    }

    #[test]
    fn find_mapping_after_partial_unload_keeps_other_ranges_live() {
        let mut proc = ExportProcess::new(1);
        proc.add_mapping(new_mapping(0, 0, 99, 1));
        proc.add_mapping(new_mapping(10, 20, 79, 2));
        proc.add_mapping_unload(ExportMappingUnload::new(20, 2, 40, 59));

        assert_eq!(2, proc.find_mapping(30, Some(20)).unwrap().id());
        assert_eq!(1, proc.find_mapping(50, Some(20)).unwrap().id());
        assert_eq!(2, proc.find_mapping(60, Some(20)).unwrap().id());
        assert_eq!(2, proc.find_mapping(50, Some(19)).unwrap().id());
        let fork = proc.fork(2);
        assert_eq!(1, fork.find_mapping(50, Some(20)).unwrap().id());
        assert_eq!(2, fork.find_mapping(50, Some(19)).unwrap().id());
    }

    #[test]
    fn timed_mapping_index_matches_address_lookup_and_tracks_mutations() {
        let mut proc = ExportProcess::new(1);
        proc.add_mapping(new_mapping(0, 0, 999, 0));
        for id in 1..=64 {
            let load = id as u64 * 2;
            proc.add_mapping(new_mapping(load, 100, 199, id));
            proc.add_mapping_unload(ExportMappingUnload::new(load + 1, id, 100, 199));
        }
        proc.add_mapping(new_mapping(40, 120, 180, 100));
        proc.add_mapping_unload(ExportMappingUnload::new(50, 100, 135, 150));
        proc.add_mapping(new_mapping(u64::MAX - 2, u64::MAX - 1, u64::MAX, 101));
        proc.add_mapping_unload(ExportMappingUnload::new(u64::MAX, 101, u64::MAX - 1, u64::MAX));

        for ip in [0, 99, 100, 119, 120, 134, 135, 150, 151, 180, 181, 199, 200, 999, 1000, u64::MAX] {
            for time in [Some(0), Some(39), Some(40), Some(49), Some(50), Some(51),
                Some(127), Some(128), Some(u64::MAX - 1), None] {
                let at = time.unwrap_or(u64::MAX);
                let expected = proc.mappings.find_index_where(ip, Some(at), |mapping| {
                    !proc.mapping_unloads_by_id.get(&mapping.id()).is_some_and(|unloads| {
                        unloads.iter().any(|unload| unload.start() <= ip &&
                            ip <= unload.end() && unload.time() <= at)
                    })
                }).map(|index| proc.mappings()[index].id());
                assert_eq!(expected, proc.find_mapping(ip, time).map(|mapping| mapping.id()),
                    "ip={ip}, time={time:?}");
            }
        }

        assert_eq!(100, proc.find_mapping(175, Some(140)).unwrap().id());
        proc.add_mapping_unload(ExportMappingUnload::new(130, 100, 120, 180));
        assert_eq!(0, proc.find_mapping(175, Some(140)).unwrap().id());
        proc.add_mapping(new_mapping(150, 175, 175, 102));
        assert_eq!(102, proc.find_mapping(175, Some(160)).unwrap().id());
        proc.sort_mappings_by_time();
        assert_eq!(102, proc.find_mapping(175, Some(160)).unwrap().id());
        assert_eq!(102, proc.fork(2).find_mapping(175, Some(160)).unwrap().id());

        proc.add_mapping(new_mapping(170, 170, 180, 200));
        proc.add_mapping(new_mapping(170, 171, 181, 200));
        let expected = proc.mappings.find_index_where(175, Some(170), |_| true).unwrap();
        assert_eq!(proc.mappings()[expected].start(),
            proc.find_mapping(175, Some(170)).unwrap().start());
    }

    #[test]
    fn find_mapping_after_full_unload_reveals_underlying_mapping() {
        let mut proc = ExportProcess::new(1);
        proc.add_mapping(new_mapping(0, 0, 99, 1));
        proc.add_mapping(new_mapping(10, 20, 79, 2));
        proc.add_mapping_unload(ExportMappingUnload::new(20, 2, 20, 79));

        assert_eq!(2, proc.find_mapping(50, Some(19)).unwrap().id());
        assert_eq!(1, proc.find_mapping(50, Some(20)).unwrap().id());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn copied_kernel_mapping_and_unload_become_caller_owned() {
        let mut source = ExportProcess::new(1);
        source.add_kernel_mapping(new_mapping(0, 0, 99, 1));
        source.add_kernel_mapping_unload(ExportMappingUnload::new(20, 1, 0, 99));
        let copied = source.mapping_unloads()[0];

        let mut dest = ExportProcess::new(2);
        dest.add_mapping(source.mappings()[0].clone());
        dest.add_mapping_unload(copied);
        dest.add_kernel_mapping(new_mapping(0, 100, 199, 2));
        dest.add_kernel_mapping_unload(ExportMappingUnload::new(20, 2, 100, 199));
        dest.clear_kernel_mappings();

        assert_eq!(1, dest.mapping_unloads().len());
        assert_eq!(1, dest.find_mapping(50, Some(19)).unwrap().id());
        assert!(dest.find_mapping(50, Some(20)).is_none());
        assert!(dest.find_mapping(150, Some(10)).is_none());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn mutable_mapping_clones_are_caller_owned_even_after_fork() {
        let mut source = ExportProcess::new(1);
        source.add_kernel_mapping(new_mapping(0, 0, 99, 1));
        source.add_kernel_mapping_unload(ExportMappingUnload::new(20, 1, 0, 99));
        let copied = source.mappings_mut()[0].clone();
        source.mappings_mut().push(copied.clone());

        let mut dest = ExportProcess::new(2);
        dest.mappings_mut().push(copied);
        let mut fork = source.fork(3);

        for process in [&mut source, &mut dest, &mut fork] {
            process.clear_kernel_mappings();
            assert_eq!(1, process.mappings().len());
            assert!(process.mapping_unloads().is_empty());
            assert_eq!(1, process.find_mapping(50, Some(20)).unwrap().id());
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn moved_kernel_mapping_is_not_owned_by_the_destination() {
        let mut source = ExportProcess::new(1);
        source.add_kernel_mapping(new_mapping(0, 0, 99, 1));
        let moved = source.mappings_mut().remove(0);

        let mut dest = ExportProcess::new(1);
        dest.mappings_mut().push(moved);
        dest.add_kernel_mapping(new_mapping(0, 100, 199, 2));
        let mut fork = dest.fork(3);

        for process in [&mut dest, &mut fork] {
            process.clear_kernel_mappings();
            assert_eq!(1, process.mappings().len());
            assert_eq!(Some(1), process.find_mapping(50, Some(10)).map(|mapping| mapping.id()));
        }
    }

    #[test]
    fn sort_samples_by_time() {
        let mut proc = ExportProcess::new(1);

        let first = ExportProcessSample::new(0, MetricValue::Count(0), 0, 0, 0, 0, 0);
        let second = ExportProcessSample::new(1, MetricValue::Count(0), 0, 0, 0, 0, 0);
        let third = ExportProcessSample::new(2, MetricValue::Count(0), 0, 0, 0, 0, 0);
        let forth = ExportProcessSample::new(3, MetricValue::Count(0), 0, 0, 0, 0, 0);

        proc.add_sample(forth);
        proc.add_sample(second);
        proc.add_sample(first);
        proc.add_sample(third);

        proc.sort_samples_by_time();

        for (i,sample) in proc.samples().iter().enumerate() {
            assert_eq!(i as u64, sample.time());
        }
    }

    #[test]
    fn replay_orders_events_at_same_time() {
        let mut proc = ExportProcess::new(1);

        proc.set_create_time_qpc(10);
        proc.set_exit_time_qpc(10);
        proc.add_sample(ExportProcessSample::new(10, MetricValue::Count(0), 0, 0, 0, 0, 0));
        proc.add_sample(ExportProcessSample::new(10, MetricValue::Count(0), 0, 0, 0, 0, 0));
        proc.add_mapping(new_mapping(10, 10, 19, 1));
        proc.add_mapping(new_mapping(10, 20, 29, 2));

        proc.sort_samples_by_time();
        proc.sort_mappings_by_time();

        let mut replay = proc.to_replay();
        let mut steps = Vec::new();

        while !replay.done() {
            assert_eq!(10, replay.time());

            steps.push((
                replay.created_event(),
                replay.mapping_event().is_some(),
                replay.sample_event().is_some(),
                replay.exited_event()));

            replay.advance();
        }

        assert_eq!(
            vec![
                (true, true, false, false),
                (false, true, false, false),
                (false, false, true, false),
                (false, false, true, true),
            ],
            steps);
    }

    #[test]
    fn replay_orders_unloads_before_mappings_and_samples() {
        let mut proc = ExportProcess::new(1);

        proc.set_create_time_qpc(10);
        proc.set_exit_time_qpc(10);
        proc.add_mapping_unload(ExportMappingUnload::new(10, 1, 10, 19));
        proc.add_mapping(new_mapping(10, 10, 19, 2));
        proc.add_sample(ExportProcessSample::new(10, MetricValue::Count(0), 0, 0, 0, 0, 0));
        proc.sort_mapping_unloads_by_time();
        proc.sort_mappings_by_time();
        proc.sort_samples_by_time();

        let mut replay = proc.to_replay();
        let mut steps = Vec::new();

        while !replay.done() {
            assert_eq!(10, replay.time());

            steps.push((
                replay.created_event(),
                replay.mapping_unload_event().is_some(),
                replay.mapping_event().is_some(),
                replay.sample_event().is_some(),
                replay.exited_event()));

            replay.advance();
        }

        assert_eq!(
            vec![
                (true, true, false, false, false),
                (false, false, true, false, false),
                (false, false, false, true, true),
            ],
            steps);
    }

    #[test]
    fn replay_orders_same_time_load_before_its_unload() {
        let mut proc = ExportProcess::new(1);

        /* Prior mapping 1 unloads at 10 and is replaced by mapping 2. */
        proc.add_mapping(new_mapping(5, 10, 19, 1));
        /* Mapping 3 loads and unloads at 10; its unload is added first. */
        proc.add_mapping_unload(ExportMappingUnload::new(10, 3, 30, 39));
        proc.add_mapping_unload(ExportMappingUnload::new(10, 1, 10, 19));
        proc.add_mapping(new_mapping(10, 30, 39, 3));
        proc.add_mapping(new_mapping(10, 10, 19, 2));
        proc.sort_mappings_by_time();
        proc.sort_mapping_unloads_by_time();

        let mut replay = proc.to_replay();
        let mut steps = Vec::new();

        while !replay.done() {
            if replay.time() == 10 {
                if let Some(unload) = replay.mapping_unload_event() {
                    steps.push(("unload", unload.id()));
                } else if let Some(mapping) = replay.mapping_event() {
                    steps.push(("load", mapping.id()));
                }
            }

            replay.advance();
        }

        assert_eq!(
            vec![("unload", 1), ("load", 2), ("load", 3), ("unload", 3)],
            steps);
    }

    #[test]
    fn replay_equal_time_overlays_match_mapping_lookup() {
        let mut proc = ExportProcess::new(1);
        proc.add_mapping(new_mapping(5, 0, 999, 1));
        proc.add_mapping_unload(ExportMappingUnload::new(10, 1, 0, 999));
        proc.add_mapping(new_mapping(10, 20, 79, 3));
        proc.add_mapping(new_mapping(10, 20, 79, 4));
        proc.add_mapping(new_mapping(10, 0, 99, 8));
        proc.add_mapping_unload(ExportMappingUnload::new(10, 4, 20, 79));
        proc.add_sample(ExportProcessSample::new(10, MetricValue::Count(0), 0, 0, 0, 0, 0));
        proc.sort_samples_by_time();
        proc.sort_mappings_by_time();
        proc.sort_mapping_unloads_by_time();

        let expected = proc.find_mapping(30, Some(10)).unwrap().id();
        assert_eq!(3, expected);
        let mut replay = proc.to_replay();
        let mut active = Vec::new();
        let mut steps = Vec::new();
        while !replay.done() {
            if let Some(unload) = replay.mapping_unload_event() {
                active.retain(|id| *id != unload.id());
                if replay.time() == 10 {
                    steps.push(("unload", unload.id()));
                }
            }
            if let Some(mapping) = replay.mapping_event() {
                if mapping.contains_ip(30) {
                    active.push(mapping.id());
                }
                if replay.time() == 10 {
                    steps.push(("load", mapping.id()));
                }
            }
            if replay.sample_event().is_some() {
                assert_eq!(Some(&expected), active.last());
            }
            replay.advance();
        }
        assert_eq!(vec![("unload", 1), ("load", 8), ("load", 3),
            ("load", 4), ("unload", 4)], steps);
    }

    #[test]
    fn to_replay() {
        let mut proc = ExportProcess::new(1);

        proc.set_create_time_qpc(0);

        proc.add_mapping(new_mapping(10, 10, 19, 1));
        let first = ExportProcessSample::new(11, MetricValue::Count(0), 0, 0, 0, 0, 0);

        proc.add_mapping(new_mapping(20, 20, 29, 2));
        let second = ExportProcessSample::new(21, MetricValue::Count(0), 0, 0, 0, 0, 0);

        let third = ExportProcessSample::new(29, MetricValue::Count(0), 0, 0, 0, 0, 0);
        proc.add_mapping(new_mapping(30, 30, 39, 3));
        let forth = ExportProcessSample::new(35, MetricValue::Count(0), 0, 0, 0, 0, 0);

        proc.set_exit_time_qpc(40);

        proc.add_sample(forth);
        proc.add_sample(second);
        proc.add_sample(first);
        proc.add_sample(third);

        proc.sort_samples_by_time();
        proc.sort_mappings_by_time();

        /*
         * Perfect case: Expected order of create, etc.
         */
        let mut replay = proc.to_replay();

        /* Time: 0 */
        assert!(!replay.done());
        assert_eq!(0, replay.time());
        assert!(replay.created_event());
        assert!(!replay.exited_event());
        assert!(replay.sample_event().is_none());
        assert!(replay.mapping_event().is_none());
        replay.advance();

        /* Time: 10 */
        assert!(!replay.done());
        assert_eq!(10, replay.time());
        assert!(!replay.created_event());
        assert!(!replay.exited_event());
        assert!(replay.sample_event().is_none());
        assert!(replay.mapping_event().is_some());
        replay.advance();

        /* Time: 11 */
        assert!(!replay.done());
        assert_eq!(11, replay.time());
        assert!(!replay.created_event());
        assert!(!replay.exited_event());
        assert!(replay.sample_event().is_some());
        assert!(replay.mapping_event().is_none());
        replay.advance();

        /* Time: 20 */
        assert!(!replay.done());
        assert_eq!(20, replay.time());
        assert!(!replay.created_event());
        assert!(!replay.exited_event());
        assert!(replay.sample_event().is_none());
        assert!(replay.mapping_event().is_some());
        replay.advance();

        /* Time: 21 */
        assert!(!replay.done());
        assert_eq!(21, replay.time());
        assert!(!replay.created_event());
        assert!(!replay.exited_event());
        assert!(replay.sample_event().is_some());
        assert!(replay.mapping_event().is_none());
        replay.advance();

        /* Time: 29 */
        assert!(!replay.done());
        assert_eq!(29, replay.time());
        assert!(!replay.created_event());
        assert!(!replay.exited_event());
        assert!(replay.sample_event().is_some());
        assert!(replay.mapping_event().is_none());
        replay.advance();

        /* Time: 30 */
        assert!(!replay.done());
        assert_eq!(30, replay.time());
        assert!(!replay.created_event());
        assert!(!replay.exited_event());
        assert!(replay.sample_event().is_none());
        assert!(replay.mapping_event().is_some());
        replay.advance();

        /* Time: 35 */
        assert!(!replay.done());
        assert_eq!(35, replay.time());
        assert!(!replay.created_event());
        assert!(!replay.exited_event());
        assert!(replay.sample_event().is_some());
        assert!(replay.mapping_event().is_none());
        replay.advance();

        /* Time: 40 */
        assert!(!replay.done());
        assert_eq!(40, replay.time());
        assert!(!replay.created_event());
        assert!(replay.exited_event());
        assert!(replay.sample_event().is_none());
        assert!(replay.mapping_event().is_none());
        replay.advance();

        /* Time: 41 + */
        assert!(replay.done());

        /*
         * Unexpected case: Samples, create, exit, mappings
         */
        let mut proc = ExportProcess::new(1);

        proc.add_mapping(new_mapping(0, 10, 19, 1));
        let first = ExportProcessSample::new(1, MetricValue::Count(0), 0, 0, 0, 0, 0);
        proc.add_sample(first);

        proc.set_create_time_qpc(10);

        let second = ExportProcessSample::new(11, MetricValue::Count(0), 0, 0, 0, 0, 0);
        proc.add_sample(second);

        proc.set_exit_time_qpc(40);

        let third = ExportProcessSample::new(41, MetricValue::Count(0), 0, 0, 0, 0, 0);
        proc.add_sample(third);

        proc.sort_samples_by_time();
        proc.sort_mappings_by_time();

        let mut replay = proc.to_replay();

        /* Time: 0 */
        assert!(!replay.done());
        assert_eq!(0, replay.time());
        assert!(!replay.created_event());
        assert!(!replay.exited_event());
        assert!(replay.sample_event().is_none());
        assert!(replay.mapping_event().is_some());
        replay.advance();

        /* Time: 1 */
        assert!(!replay.done());
        assert_eq!(1, replay.time());
        assert!(!replay.created_event());
        assert!(!replay.exited_event());
        assert!(replay.sample_event().is_some());
        assert!(replay.mapping_event().is_none());
        replay.advance();

        /* Time: 10 */
        assert!(!replay.done());
        assert_eq!(10, replay.time());
        assert!(replay.created_event());
        assert!(!replay.exited_event());
        assert!(replay.sample_event().is_none());
        assert!(replay.mapping_event().is_none());
        replay.advance();

        /* Time: 11 */
        assert!(!replay.done());
        assert_eq!(11, replay.time());
        assert!(!replay.created_event());
        assert!(!replay.exited_event());
        assert!(replay.sample_event().is_some());
        assert!(replay.mapping_event().is_none());
        replay.advance();

        /* Time: 40 */
        assert!(!replay.done());
        assert_eq!(40, replay.time());
        assert!(!replay.created_event());
        assert!(replay.exited_event());
        assert!(replay.sample_event().is_none());
        assert!(replay.mapping_event().is_none());
        replay.advance();

        /* Time: 41 */
        assert!(!replay.done());
        assert_eq!(41, replay.time());
        assert!(!replay.created_event());
        assert!(!replay.exited_event());
        assert!(replay.sample_event().is_some());
        assert!(replay.mapping_event().is_none());
        replay.advance();

        /* Time: 42 + */
        assert!(replay.done());

        /*
         * Weird case: exit, create, sample
         */
        let mut proc = ExportProcess::new(1);

        proc.set_exit_time_qpc(0);
        proc.set_create_time_qpc(10);

        let first = ExportProcessSample::new(11, MetricValue::Count(0), 0, 0, 0, 0, 0);
        proc.add_sample(first);

        proc.sort_samples_by_time();
        proc.sort_mappings_by_time();

        let mut replay = proc.to_replay();

        /* Time: 0 */
        assert!(!replay.done());
        assert_eq!(0, replay.time());
        assert!(!replay.created_event());
        assert!(replay.exited_event());
        assert!(replay.sample_event().is_none());
        assert!(replay.mapping_event().is_none());
        replay.advance();

        /* Time: 10 */
        assert!(!replay.done());
        assert_eq!(10, replay.time());
        assert!(replay.created_event());
        assert!(!replay.exited_event());
        assert!(replay.sample_event().is_none());
        assert!(replay.mapping_event().is_none());
        replay.advance();

        /* Time: 11 */
        assert!(!replay.done());
        assert_eq!(11, replay.time());
        assert!(!replay.created_event());
        assert!(!replay.exited_event());
        assert!(replay.sample_event().is_some());
        assert!(replay.mapping_event().is_none());
        replay.advance();

        /* Time: 12 + */
        assert!(replay.done());
    }

    fn time_symbol(
        time: u64,
        name_id: usize,
        start: u64,
        end: u64) -> ExportTimeSymbol {
        ExportTimeSymbol::new(
            time,
            ExportSymbol::new(
                name_id,
                start,
                end))
    }

    #[test]
    fn try_get_value_closure() {
        /* Valid Cases */
        let mut closure = MetricValue::try_get_value_closure("count", "i8").unwrap();
        assert!(MetricValue::Count(2) == closure(&2i8.to_ne_bytes()).unwrap());
        assert!(MetricValue::Count(0) == closure(&(-2i8).to_ne_bytes()).unwrap());

        let mut closure = MetricValue::try_get_value_closure("count", "s8").unwrap();
        assert!(MetricValue::Count(2) == closure(&2i8.to_ne_bytes()).unwrap());
        assert!(MetricValue::Count(0) == closure(&(-2i8).to_ne_bytes()).unwrap());

        let mut closure = MetricValue::try_get_value_closure("count", "char").unwrap();
        assert!(MetricValue::Count(2) == closure(&2i8.to_ne_bytes()).unwrap());
        assert!(MetricValue::Count(0) == closure(&(-2i8).to_ne_bytes()).unwrap());

        let mut closure = MetricValue::try_get_value_closure("count", "u8").unwrap();
        assert!(MetricValue::Count(2) == closure(&2u8.to_ne_bytes()).unwrap());

        let mut closure = MetricValue::try_get_value_closure("count", "unsigned char").unwrap();
        assert!(MetricValue::Count(2) == closure(&2u8.to_ne_bytes()).unwrap());

        let mut closure = MetricValue::try_get_value_closure("count", "i16").unwrap();
        assert!(MetricValue::Count(2) == closure(&2i16.to_ne_bytes()).unwrap());
        assert!(MetricValue::Count(0) == closure(&(-2i16).to_ne_bytes()).unwrap());

        let mut closure = MetricValue::try_get_value_closure("count", "s16").unwrap();
        assert!(MetricValue::Count(2) == closure(&2i16.to_ne_bytes()).unwrap());
        assert!(MetricValue::Count(0) == closure(&(-2i16).to_ne_bytes()).unwrap());

        let mut closure = MetricValue::try_get_value_closure("count", "short").unwrap();
        assert!(MetricValue::Count(2) == closure(&2i16.to_ne_bytes()).unwrap());
        assert!(MetricValue::Count(0) == closure(&(-2i16).to_ne_bytes()).unwrap());

        let mut closure = MetricValue::try_get_value_closure("count", "u16").unwrap();
        assert!(MetricValue::Count(2) == closure(&2u16.to_ne_bytes()).unwrap());

        let mut closure = MetricValue::try_get_value_closure("count", "unsigned short").unwrap();
        assert!(MetricValue::Count(2) == closure(&2u16.to_ne_bytes()).unwrap());

        let mut closure = MetricValue::try_get_value_closure("count", "i32").unwrap();
        assert!(MetricValue::Count(2) == closure(&2i32.to_ne_bytes()).unwrap());
        assert!(MetricValue::Count(0) == closure(&(-2i32).to_ne_bytes()).unwrap());

        let mut closure = MetricValue::try_get_value_closure("count", "s32").unwrap();
        assert!(MetricValue::Count(2) == closure(&2i32.to_ne_bytes()).unwrap());
        assert!(MetricValue::Count(0) == closure(&(-2i32).to_ne_bytes()).unwrap());

        let mut closure = MetricValue::try_get_value_closure("count", "int").unwrap();
        assert!(MetricValue::Count(2) == closure(&2i32.to_ne_bytes()).unwrap());
        assert!(MetricValue::Count(0) == closure(&(-2i32).to_ne_bytes()).unwrap());

        let mut closure = MetricValue::try_get_value_closure("count", "u32").unwrap();
        assert!(MetricValue::Count(2) == closure(&2u32.to_ne_bytes()).unwrap());

        let mut closure = MetricValue::try_get_value_closure("count", "unsigned int").unwrap();
        assert!(MetricValue::Count(2) == closure(&2u32.to_ne_bytes()).unwrap());

        let mut closure = MetricValue::try_get_value_closure("count", "i64").unwrap();
        assert!(MetricValue::Count(2) == closure(&2i64.to_ne_bytes()).unwrap());
        assert!(MetricValue::Count(0) == closure(&(-2i64).to_ne_bytes()).unwrap());

        let mut closure = MetricValue::try_get_value_closure("count", "s64").unwrap();
        assert!(MetricValue::Count(2) == closure(&2i64.to_ne_bytes()).unwrap());
        assert!(MetricValue::Count(0) == closure(&(-2i64).to_ne_bytes()).unwrap());

        let mut closure = MetricValue::try_get_value_closure("count", "long").unwrap();
        assert!(MetricValue::Count(2) == closure(&2i64.to_ne_bytes()).unwrap());
        assert!(MetricValue::Count(0) == closure(&(-2i64).to_ne_bytes()).unwrap());

        let mut closure = MetricValue::try_get_value_closure("count", "u64").unwrap();
        assert!(MetricValue::Count(2) == closure(&2u64.to_ne_bytes()).unwrap());

        let mut closure = MetricValue::try_get_value_closure("count", "unsigned long").unwrap();
        assert!(MetricValue::Count(2) == closure(&2u64.to_ne_bytes()).unwrap());

        /* Invalid */
        assert!(MetricValue::try_get_value_closure("invalid", "unsigned long").is_none());
        assert!(MetricValue::try_get_value_closure("count", "invalid").is_none());

        /* Sanity other types */
        let mut closure = MetricValue::try_get_value_closure("bytes", "u64").unwrap();
        assert!(MetricValue::Bytes(2) == closure(&2u64.to_ne_bytes()).unwrap());

        let mut closure = MetricValue::try_get_value_closure("duration", "u64").unwrap();
        assert!(MetricValue::Duration(2) == closure(&2u64.to_ne_bytes()).unwrap());
    }

    #[test]
    fn add_dynamic_symbol_mappings() {
        let mut proc = ExportProcess::new(1);
        let page = proc.system_page_size();

        /* First page */
        proc.add_dynamic_symbol(time_symbol(0, 0, 0, 1024));

        /* Second page */
        proc.add_dynamic_symbol(time_symbol(0, 1, page, page + 1));
        proc.add_dynamic_symbol(time_symbol(0, 2, page + 2, page + 3));
        proc.add_dynamic_symbol(time_symbol(0, 3, page + 4, page + 5));

        /* Third page */
        proc.add_dynamic_symbol(time_symbol(0, 4, 2 * page, 2 * page + 1));
        proc.add_dynamic_symbol(time_symbol(0, 5, 2 * page + 2, 2 * page + 3));

        let mut index = 0;
        proc.add_dynamic_symbol_mappings(&mut index);

        assert_eq!(3, proc.mappings().len());

        /* First page */
        let found = proc.find_mapping(256, None);
        assert!(found.is_some());
        let found = found.unwrap();
        assert_eq!(0, found.start());
        assert_eq!(page - 1, found.end());

        assert_eq!(1, found.symbols().len());

        /* Second page */
        let found = proc.find_mapping(page + 1, None);
        assert!(found.is_some());
        let found = found.unwrap();
        assert_eq!(page, found.start());
        assert_eq!(2 * page - 1, found.end());

        let found = proc.find_mapping(page + 2, None);
        assert!(found.is_some());
        let found = found.unwrap();
        assert_eq!(page, found.start());
        assert_eq!(2 * page - 1, found.end());

        let found = proc.find_mapping(page + 4, None);
        assert!(found.is_some());
        let found = found.unwrap();
        assert_eq!(page, found.start());
        assert_eq!(2 * page - 1, found.end());

        assert_eq!(3, found.symbols().len());

        /* Third page */
        let found = proc.find_mapping(2 * page, None);
        assert!(found.is_some());
        let found = found.unwrap();
        assert_eq!(2 * page, found.start());
        assert_eq!(3 * page - 1, found.end());

        let found = proc.find_mapping(2 * page + 2, None);
        assert!(found.is_some());
        let found = found.unwrap();
        assert_eq!(2 * page, found.start());
        assert_eq!(3 * page - 1, found.end());

        assert_eq!(2, found.symbols().len());
    }

    #[test]
    fn dynamic_symbol_after_unload_gets_a_live_mapping() {
        let mut proc = ExportProcess::new(1);
        proc.add_mapping(new_mapping(0, 0, 4095, 1));
        proc.add_mapping_unload(ExportMappingUnload::new(20, 1, 0, 4095));
        proc.add_dynamic_symbol(time_symbol(30, 42, 100, 120));

        let mut index = 2;
        proc.add_dynamic_symbol_mappings(&mut index);

        let old = proc.find_mapping(100, Some(19)).unwrap();
        assert_eq!(1, old.id());
        assert!(old.symbols().is_empty());
        let current = proc.find_mapping(100, Some(30)).unwrap();
        assert_eq!(2, current.id());
        assert_eq!(42, current.symbols()[0].name_id());
    }

    #[test]
    fn dynamic_fallback_stays_inside_unloaded_gap() {
        let mut proc = ExportProcess::new(1);
        proc.add_mapping(new_mapping(0, 0, 4095, 1));
        proc.add_mapping_unload(ExportMappingUnload::new(20, 1, 1000, 1999));
        proc.add_mapping(new_mapping(25, 1500, 1599, 2));
        proc.add_dynamic_symbol(time_symbol(40, 42, 1100, 1200));
        proc.add_dynamic_symbol(time_symbol(30, 43, 1300, 1700));
        proc.add_dynamic_symbol(time_symbol(30, 44, 1700, 2100));

        let mut index = 3;
        proc.add_dynamic_symbol_mappings(&mut index);

        assert_eq!(1, proc.find_mapping(1100, Some(19)).unwrap().id());
        assert_eq!(1, proc.find_mapping(999, Some(40)).unwrap().id());
        let first = proc.find_mapping(1100, Some(40)).unwrap();
        assert_eq!((1000, 1499, 30), (first.start(), first.end(), first.time()));
        assert_eq!(2, first.symbols().len());
        assert_eq!(2, proc.find_mapping(1500, Some(40)).unwrap().id());
        let second = proc.find_mapping(1700, Some(40)).unwrap();
        assert_eq!((1600, 1999), (second.start(), second.end()));
        assert_eq!(1, proc.find_mapping(2000, Some(40)).unwrap().id());
    }

    #[test]
    fn overlapping_fallbacks_keep_earlier_symbols_without_backdating() {
        let mut proc = ExportProcess::new(1);
        proc.add_mapping(new_mapping(0, 0, 1499, 1));
        proc.add_mapping_unload(ExportMappingUnload::new(20, 1, 1000, 1499));
        proc.add_dynamic_symbol(time_symbol(30, 42, 1100, 1200));
        proc.add_dynamic_symbol(time_symbol(10, 43, 1501, 1510));
        let mut index = 2;
        proc.add_dynamic_symbol_mappings(&mut index);

        assert_eq!(1, proc.find_mapping(1100, Some(10)).unwrap().id());
        let earlier = proc.find_mapping(1501, Some(10)).unwrap();
        assert!(earlier.symbols().iter().any(|symbol| symbol.name_id() == 43));
        assert!(!earlier.symbols().iter().any(|symbol| symbol.name_id() == 42));
        let later = proc.find_mapping(1501, Some(30)).unwrap();
        assert!(later.symbols().iter().any(|symbol| symbol.name_id() == 43));
        assert!(later.symbols().iter().any(|symbol| symbol.name_id() == 42));
    }
}
