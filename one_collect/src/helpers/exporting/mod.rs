// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use std::collections::{HashMap, HashSet};
use std::collections::hash_map::{Values, ValuesMut};
use std::time::Duration;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::Writable;
use crate::event::{Event, EventData};
use crate::intern::{InternedStrings, InternedCallstacks};

#[cfg(feature = "scripting")]
pub mod scripting;

#[cfg(feature = "scripting")]
pub use scripting::ScriptedUniversalExporter;

use crate::helpers::callstack::CallstackHelper;

use modulemetadata::ModuleMetadata;
use pe_file::PEModuleMetadata;
use process::MetricValue::{self, Span};
use crate::ruwind::UnwindType;
use chrono::{DateTime, Utc};

mod lookup;

pub mod record;
use record::ExportRecordType;
use record::ExportRecordData;
use record::ExportRecord;

pub mod attributes;
use attributes::ExportAttributes;
use attributes::ExportAttributePair;
use attributes::ExportAttributeWalker;
use attributes::VersionOpCodeAttributeSource;
use attributes::TraceContextAttributeSource;
use attributes::ActivityIdAttributeSource;
use attributes::CgroupAttributeSource;

pub mod span;
use span::ExportSpan;

pub mod os;
use os::OSExportMachine;
use os::OSExportSampler;
use os::OSExportSettings;

/* Make it easy for callers to use public OS extensions */
#[cfg(target_os = "linux")]
pub use os::linux::ExportSettingsLinuxExt;

pub const KERNEL_START:u64 = 0xFFFF800000000000;
pub const KERNEL_END:u64 = 0xFFFFFFFFFFFFFFFF;

const NANOS_IN_SEC:u64 = 1000000000;

pub type ExportDevNode = crate::unwind::ModuleKey;

pub mod graph;
pub mod formats;
pub mod modulemetadata;
pub mod pe_file;

pub mod universal;
use modulemetadata::ModuleMetadataLookup;

pub use universal::{
    UniversalExporter,
};

pub mod symbols;
pub use symbols::{
    ExportSymbolReader,
    KernelSymbolReader,
    ExportSymbol,
    DynamicSymbol,
};

pub mod process;
pub use process::{
    ExportProcess,
    ExportProcessSample,
    ExportProcessReplay,
    ExportMappingUnload,
};

pub mod mappings;
pub use mappings::{
    ExportMapping,
};

pub mod kernel_dynamic;
pub use kernel_dynamic::{
    KernelDynamicSymbol,
    KernelDynamicSymbolKind,
    KernelDynamicSymbolStats,
    KernelDynamicSymbols,
};

#[derive(Default)]
#[allow(dead_code)]
struct ExportCSwitch {
    start_time: u64,
    sample: Option<ExportProcessSample>,
}

#[derive(Default)]
struct ExportProxy {
    errors: Vec<anyhow::Error>,
    events: HashMap<usize, Event>,
}

impl ExportProxy {
    fn proxy_event_data(
        &mut self,
        event_id: usize,
        full_data: &[u8],
        event_data: &[u8]) {
        if let Some(event) = self.events.get_mut(&event_id) {
            self.errors.clear();

            event.process(
                full_data,
                event_data,
                &mut self.errors);

            /* Log errors, if any */
            for error in &self.errors {
                eprintln!("Error: Event '{}': {}", event.name(), error);
            }
        }
    }

    fn add_event(
        &mut self,
        event: Event) {
        if let Some(proxy_id) = event.get_proxy_id() {
            self.events.insert(proxy_id, event);
        }
    }
}

struct ExportSampler {
    exporter: Writable<ExportMachine>,
    attribute_sources: Writable<Vec<Box<dyn ExportAttributeSource>>>,
    frames: Vec<u64>,
    os: OSExportSampler,
    disable_callstacks: bool,
    version_override: Option<u16>,
    id_override: Option<usize>,
    op_code_override: Option<u16>,
    span_id_override: Option<[u8; 8]>,
    trace_id_override: Option<[u8; 16]>,
    activity_id_override: Option<[u8; 16]>,
    related_activity_id_override: Option<[u8; 16]>,
}

pub trait ExportSamplerOSHooks {
    fn os_event_callstack(
        &mut self,
        data: &EventData) -> anyhow::Result<()>;

    fn os_event_time(
        &self,
        data: &EventData) -> anyhow::Result<u64>;

    fn os_event_pid(
        &self,
        data: &EventData) -> anyhow::Result<u32>;

    fn os_event_tid(
        &self,
        data: &EventData) -> anyhow::Result<u32>;

    fn os_event_cpu(
        &self,
        data: &EventData) -> anyhow::Result<u16>;

    fn os_event_version(
        &self,
        data: &EventData) -> anyhow::Result<Option<u16>>;

    fn os_event_id(
        &self,
        data: &EventData) -> anyhow::Result<Option<usize>>;

    fn os_event_op_code(
        &self,
        data: &EventData) -> anyhow::Result<Option<u16>>;

    fn os_event_span_id(
        &self,
        data: &EventData) -> anyhow::Result<Option<[u8; 8]>>;

    fn os_event_trace_id(
        &self,
        data: &EventData) -> anyhow::Result<Option<[u8; 16]>>;

    fn os_event_activity_id(
        &self,
        data: &EventData) -> anyhow::Result<Option<[u8; 16]>>;

    fn os_event_related_activity_id(
        &self,
        data: &EventData) -> anyhow::Result<Option<[u8; 16]>>;

    fn os_event_cgroup(
        &self,
        _data: &EventData) -> anyhow::Result<Option<u64>> {
        Ok(None)
    }
}

impl ExportSampler {
    fn new(
        exporter: &Writable<ExportMachine>,
        os: OSExportSampler) -> Self {
        let attribute_sources = exporter.borrow_mut().attribute_sources.clone();

        Self {
            exporter: exporter.clone(),
            attribute_sources,
            os,
            frames: Vec::new(),
            version_override: None,
            id_override: None,
            op_code_override: None,
            span_id_override: None,
            trace_id_override: None,
            activity_id_override: None,
            related_activity_id_override: None,
            disable_callstacks: false,
        }
    }

    const fn override_version(
        &mut self,
        version: Option<u16>) {
        self.version_override = version;
    }

    #[allow(dead_code)]
    const fn override_id(
        &mut self,
        id: Option<usize>) {
        self.id_override = id;
    }

    const fn override_op_code(
        &mut self,
        op_code: Option<u16>) {
        self.op_code_override = op_code;
    }

    const fn override_span_id(
        &mut self,
        span_id: Option<[u8; 8]>) {
        self.span_id_override = span_id;
    }

    const fn override_trace_id(
        &mut self,
        trace_id: Option<[u8; 16]>) {
        self.trace_id_override = trace_id;
    }

    const fn override_activity_id(
        &mut self,
        activity_id: Option<[u8; 16]>) {
        self.activity_id_override = activity_id;
    }

    const fn override_related_activity_id(
        &mut self,
        related_activity_id: Option<[u8; 16]>) {
        self.related_activity_id_override = related_activity_id;
    }

    fn version(
        &self,
        data: &EventData) -> anyhow::Result<Option<u16>> {
        match self.version_override {
            Some(version) => Ok(Some(version)),
            None => self.os_event_version(data),
        }
    }

    fn id(
        &self,
        data: &EventData) -> anyhow::Result<Option<usize>> {
        match self.id_override {
            Some(id) => Ok(Some(id)),
            None => self.os_event_id(data),
        }
    }

    fn op_code(
        &self,
        data: &EventData) -> anyhow::Result<Option<u16>> {
        match self.op_code_override {
            Some(op_code) => Ok(Some(op_code)),
            None => self.os_event_op_code(data),
        }
    }

    fn span_id(
        &self,
        data: &EventData) -> anyhow::Result<Option<[u8; 8]>> {
        match self.span_id_override {
            Some(span_id) => Ok(Some(span_id)),
            None => self.os_event_span_id(data),
        }
    }

    fn trace_id(
        &self,
        data: &EventData) -> anyhow::Result<Option<[u8; 16]>> {
        match self.trace_id_override {
            Some(trace_id) => Ok(Some(trace_id)),
            None => self.os_event_trace_id(data),
        }
    }

    fn activity_id(
        &self,
        data: &EventData) -> anyhow::Result<Option<[u8; 16]>> {
        match self.activity_id_override {
            Some(activity_id) => Ok(Some(activity_id)),
            None => self.os_event_activity_id(data),
        }
    }

    fn related_activity_id(
        &self,
        data: &EventData) -> anyhow::Result<Option<[u8; 16]>> {
        match self.related_activity_id_override {
            Some(related_activity_id) => Ok(Some(related_activity_id)),
            None => self.os_event_related_activity_id(data),
        }
    }

    fn attribute_sources(&self) -> Writable<Vec<Box<dyn ExportAttributeSource>>> {
        self.attribute_sources.clone()
    }

    fn make_sample(
        &mut self,
        data: &EventData,
        value: MetricValue,
        tid: u32,
        kind: u16) -> anyhow::Result<ExportProcessSample> {
        self.frames.clear();

        /* OS Specific callstack hook */
        self.os_event_callstack(data)?;

        /* If we disable callstacks, limit to IP */
        if self.disable_callstacks {
            self.frames.truncate(1);
        }

        let time = self.os_event_time(data)?;
        let cpu = self.os_event_cpu(data)?;

        let sample = self.exporter.borrow_mut().make_sample(
            time,
            value,
            tid,
            cpu,
            kind,
            &self.frames);

        Ok(sample)
    }

    fn add_custom_sample(
        &mut self,
        pid: u32,
        sample: ExportProcessSample) -> anyhow::Result<()> {
        self.exporter.borrow_mut().add_custom_sample(pid, sample)
    }

    fn add_custom_sample_with_record(
        &mut self,
        pid: u32,
        sample: ExportProcessSample,
        record_type: u16,
        record_data: &[u8]) -> anyhow::Result<()> {
        self.exporter.borrow_mut().add_custom_sample_with_record(
            pid,
            sample,
            record_type,
            record_data)
    }

    fn add_span(
        &mut self,
        span: ExportSpan) -> anyhow::Result<MetricValue> {
        Ok(self.exporter.borrow_mut().span_to_value(span))
    }

    pub(crate) fn label_attribute(
        &mut self,
        name: &str,
        label: &str) -> ExportAttributePair {
        self.exporter.borrow_mut().label_attribute(name, label)
    }

    pub(crate) fn value_attribute(
        &mut self,
        name: &str,
        value: u64) -> ExportAttributePair {
        self.exporter.borrow_mut().value_attribute(name, value)
    }

    pub(crate) fn record_type(
        &mut self,
        record_type: ExportRecordType) -> u16 {
        self.exporter.borrow_mut().record_type(record_type)
    }

    pub(crate) fn record_data(
        &mut self,
        record_type_id: u16,
        data: &[u8]) ->usize {
        self.exporter.borrow_mut().record_data(record_type_id, data)
    }

    pub(crate) fn kind(
        &mut self,
        kind: &str) -> u16 {
        self.exporter.borrow_mut().sample_kind(kind)
    }

    fn push_unique_attributes(
        &mut self,
        attributes: ExportAttributes) -> usize {
        self.exporter.borrow_mut().push_unique_attributes(attributes)
    }
}

pub struct ExportBuiltContext<'a> {
    exporter: &'a mut ExportMachine,
    session: &'a mut os::Session,
    event: &'a Event,
    sample_kind: Option<u16>,
    record_type: Option<u16>,
}

impl<'a> ExportBuiltContext<'a> {
    const fn new(
        exporter: &'a mut ExportMachine,
        event: &'a Event,
        session: &'a mut os::Session) -> Self {
        Self {
            exporter,
            session,
            event,
            sample_kind: None,
            record_type: None,
        }
    }

    const fn take_sample_kind(&mut self) -> Option<u16> { self.sample_kind.take() }

    const fn take_record_type(&mut self) -> Option<u16> { self.record_type.take() }

    pub fn event(&self) -> &Event { self.event }

    pub fn exporter_mut(&mut self) -> &mut ExportMachine { self.exporter }

    pub fn session_mut(&mut self) -> &mut os::Session { self.session }

    pub fn use_event_for_kind(
        &mut self,
        record: bool) {
        let kind = self.set_sample_kind(self.event.name());

        if record {
            self.set_record_type(
                ExportRecordType::from_event(
                    kind,
                    self.event));
        }
    }

    pub fn duration_to_qpc(
        &self,
        duration: Duration) -> u64 {
        let ns = duration.as_nanos() as f64;
        let freq = ExportMachine::qpc_freq();
        let ns_per_tick = freq as f64 / NANOS_IN_SEC as f64;

        (ns * ns_per_tick).floor() as u64
    }

    pub fn set_sample_kind(
        &mut self,
        kind: &str) -> u16 {
        let kind = self.exporter.sample_kind(kind);

        self.sample_kind = Some(kind);

        kind
    }

    pub fn set_record_type(
        &mut self,
        record_type: ExportRecordType) {
        let record_type = self.exporter.record_type(record_type);

        self.record_type = Some(record_type);
    }
}

pub struct ExportSampleBuilder<'a> {
    context: &'a ExportTraceContext<'a>,
    kind: u16,
    tid: Option<u32>,
    pid: Option<u32>,
    record_type: u16,
    record_data: Option<&'a [u8]>,
    attributes_id: Option<usize>,
    event_data: Option<std::ops::Range<usize>>,
}

impl<'a> ExportSampleBuilder<'a> {
    pub fn with_tid(
        &mut self,
        tid: u32) -> &mut Self {
        self.tid = Some(tid);
        self
    }

    pub fn with_pid(
        &mut self,
        pid: u32) -> &mut Self {
        self.pid = Some(pid);
        self
    }

    pub fn with_kind(
        &mut self,
        kind: u16) -> &mut Self {
        self.kind = kind;
        self
    }

    pub fn with_record_type(
        &mut self,
        record_type: u16) -> &mut Self {
        self.record_type = record_type;
        self
    }

    pub fn with_record_data(
        &mut self,
        record_data: &'a [u8]) -> &mut Self {
        self.record_data = Some(record_data);
        self
    }

    pub fn with_record_event_data(
        &mut self,
        range: std::ops::Range<usize>) -> &mut Self {
        self.event_data = Some(range);
        self
    }

    pub fn with_record_all_event_data(
        &mut self) -> &mut Self {
        let event_data_len = self.context.data.event_data().len();

        self.with_record_event_data(0..event_data_len)
    }

    pub fn with_attributes(
        &mut self,
        attributes_id: Option<usize>) -> &mut Self {
        if let Some(attributes_id) = attributes_id {
            self.attributes_id = Some(attributes_id);
        }

        self
    }

    pub fn record_data(&self) -> Option<(u16, &'a [u8])> {
        match self.record_data {
            Some(record_data) => {
                Some((self.record_type, record_data))
            },
            None => {
                match &self.event_data {
                    Some(range) => {
                        Some((
                            self.record_type,
                            &self.context.data.event_data()[range.start..range.end]))
                    },
                    None => None,
                }
            },
        }
    }

    pub fn tid(&self) -> anyhow::Result<u32> {
        match self.tid {
            Some(tid) => Ok(tid),
            None => self.context.tid(),
        }
    }

    pub fn pid(&self) -> anyhow::Result<u32> {
        match self.pid {
            Some(pid) => Ok(pid),
            None => self.context.pid(),
        }
    }

    pub fn save_span(
        &self,
        span: ExportSpan) -> anyhow::Result<()> {
        let span = self.context.sampler.borrow_mut().add_span(span)?;

        self.save_value(span)
    }

    pub fn save_value(
        &self,
        value: MetricValue) -> anyhow::Result<()> {
        let tid = self.tid()?;
        let pid = self.pid()?;

        let mut sampler = self.context.sampler.borrow_mut();

        let mut sample = sampler.make_sample(
            self.context.data,
            value,
            tid,
            self.kind)?;

        if let Some(attributes_id) = self.attributes_id {
            sample.attach_attributes(attributes_id);
        }

        match self.record_data() {
            Some((record_type, record_data)) => {
                sampler.add_custom_sample_with_record(
                    pid,
                    sample,
                    record_type,
                    record_data)
            },
            None => {
                sampler.add_custom_sample(
                    pid,
                    sample)
            }
        }
    }
}

pub trait ExportAttributeSource {
    fn initialize(
        &mut self,
        machine: &mut ExportMachine);

    fn add_attributes(
        &mut self,
        trace: &mut ExportTraceContext,
        attributes: &mut ExportAttributes) -> anyhow::Result<()>;
}

pub type BoxedExportTraceAttributesHook = Box<dyn FnMut(&mut ExportTraceContext, usize) -> anyhow::Result<usize>>;

pub struct ExportTraceContext<'a> {
    sampler: Writable<ExportSampler>,
    proxy: Writable<ExportProxy>,
    sample_kind: u16,
    record_type: u16,
    data: &'a EventData<'a>,
}

impl<'a> ExportTraceContext<'a> {
    const fn new(
        sampler: Writable<ExportSampler>,
        proxy: Writable<ExportProxy>,
        sample_kind: u16,
        record_type: u16,
        data: &'a EventData) -> Self {
        Self {
            sampler,
            proxy,
            sample_kind,
            record_type,
            data,
        }
    }

    pub fn data(&self) -> &'a EventData<'_> { self.data }

    pub fn cpu(&self) -> anyhow::Result<u16> {
        self.sampler.borrow().os_event_cpu(self.data)
    }

    pub fn time(&self) -> anyhow::Result<u64> {
        self.sampler.borrow().os_event_time(self.data)
    }

    pub fn pid(&self) -> anyhow::Result<u32> {
        self.sampler.borrow().os_event_pid(self.data)
    }

    pub fn tid(&self) -> anyhow::Result<u32> {
        self.sampler.borrow().os_event_tid(self.data)
    }

    pub fn id(&self) -> anyhow::Result<Option<usize>> {
        self.sampler.borrow().id(self.data)
    }

    pub fn op_code(&self) -> anyhow::Result<Option<u16>> {
        self.sampler.borrow().op_code(self.data)
    }

    pub fn version(&self) -> anyhow::Result<Option<u16>> {
        self.sampler.borrow().version(self.data)
    }

    pub fn span_id(&self) -> anyhow::Result<Option<[u8; 8]>> {
        self.sampler.borrow().span_id(self.data)
    }

    pub fn trace_id(&self) -> anyhow::Result<Option<[u8; 16]>> {
        self.sampler.borrow().trace_id(self.data)
    }

    pub fn activity_id(&self) -> anyhow::Result<Option<[u8; 16]>> {
        self.sampler.borrow().activity_id(self.data)
    }

    pub fn related_activity_id(&self) -> anyhow::Result<Option<[u8; 16]>> {
        self.sampler.borrow().related_activity_id(self.data)
    }

    pub fn cgroup(&self) -> anyhow::Result<Option<u64>> {
        self.sampler.borrow().os_event_cgroup(self.data)
    }

    pub fn record_type(
        &mut self,
        record_type: ExportRecordType) -> u16 {
        self.sampler.borrow_mut().record_type(record_type)
    }

    pub fn record_data(
        &mut self,
        record_type_id: u16,
        data: &[u8]) -> usize {
        self.sampler.borrow_mut().record_data(record_type_id, data)
    }

    pub fn kind(
        &mut self,
        kind: &str) -> u16 {
        self.sampler.borrow_mut().kind(kind)
    }

    pub fn proxy_data(
        &mut self,
        event_id: usize,
        full_data: &[u8],
        event_data: &[u8]) {
        self.proxy.borrow_mut().proxy_event_data(
            event_id,
            full_data,
            event_data);
    }

    pub fn proxy_event_data(
        &mut self,
        event_id: usize,
        range: std::ops::Range<usize>) {
        self.proxy_data(
            event_id,
            self.data.full_data(),
            &self.data.event_data()[range]);
    }

    pub fn override_version(
        &mut self,
        version: Option<u16>) {
        self.sampler.borrow_mut().override_version(version);
    }

    pub fn override_callstacks(
        &mut self,
        disable_callstacks: bool) {
        self.sampler.borrow_mut().disable_callstacks = disable_callstacks;
    }

    pub fn override_op_code(
        &mut self,
        op_code: Option<u16>) {
        self.sampler.borrow_mut().override_op_code(op_code);
    }

    pub fn override_trace_id(
        &mut self,
        trace_id: Option<[u8; 16]>) {
        self.sampler.borrow_mut().override_trace_id(trace_id);
    }

    pub fn override_span_id(
        &mut self,
        span_id: Option<[u8; 8]>) {
        self.sampler.borrow_mut().override_span_id(span_id);
    }

    pub fn override_activity_id(
        &mut self,
        activity_id: Option<[u8; 16]>) {
        self.sampler.borrow_mut().override_activity_id(activity_id);
    }

    pub fn override_related_activity_id(
        &mut self,
        related_activity_id: Option<[u8; 16]>) {
        self.sampler.borrow_mut().override_related_activity_id(related_activity_id);
    }

    pub fn default_attributes(&mut self) -> anyhow::Result<Option<usize>> {
        let sources = self.sampler.borrow().attribute_sources();
        let mut attributes = ExportAttributes::default();

        for source in sources.borrow_mut().iter_mut() {
            source.add_attributes(self, &mut attributes)?;
        }

        let associated_ids = attributes.associated_ids();
        let new_attributes = attributes.attributes();

        let attribute_id = if !new_attributes.is_empty() || associated_ids.len() > 1 {
            /*
             * Multiple items, always save new attributes:
             * At some point we could look at caching these if needed. Many
             * of the attributes are likely very unique (IE: ActivityId, SpanId).
             * It's unknown right now if caching is a good idea or not.
             */
            Some(self.sampler.borrow_mut().push_unique_attributes(attributes))
        } else if associated_ids.len() == 1 {
            /* Only single association, just use that directly */
            Some(associated_ids[0])
        } else {
            /* No associations */
            None
        };

        Ok(attribute_id)
    }

    pub fn sample_builder(&mut self) -> ExportSampleBuilder<'_> {
        ExportSampleBuilder {
            context: self,
            tid: None,
            pid: None,
            kind: self.sample_kind,
            record_type: self.record_type,
            record_data: None,
            attributes_id: None,
            event_data: None,
        }
    }

    pub fn label_attribute(
        &mut self,
        name: &str,
        label: &str) -> ExportAttributePair {
        self.sampler.borrow_mut().label_attribute(name, label)
    }

    pub fn value_attribute(
        &mut self,
        name: &str,
        value: u64) -> ExportAttributePair {
        self.sampler.borrow_mut().value_attribute(name, value)
    }

    pub fn push_unique_attributes(
        &mut self,
        attributes: ExportAttributes) -> usize {
        self.sampler.borrow_mut().push_unique_attributes(attributes)
    }
}

type BoxedBuiltCallback = Box<dyn FnMut(&mut ExportBuiltContext) -> anyhow::Result<()>>;
type BoxedTraceCallback = Box<dyn FnMut(&mut ExportTraceContext) -> anyhow::Result<()>>;

struct ExportEventCallback {
    event: Option<Event>,
    built: BoxedBuiltCallback,
    trace: BoxedTraceCallback,
}

impl ExportEventCallback {
    fn new(
        event: Event,
        built: impl FnMut(&mut ExportBuiltContext) -> anyhow::Result<()> + 'static,
        trace: impl FnMut(&mut ExportTraceContext) -> anyhow::Result<()> + 'static) -> Self {
        Self {
            event: Some(event),
            built: Box::new(built),
            trace: Box::new(trace),
        }
    }
}

pub struct ExportSampleFilterContext<'a> {
    kinds: &'a Vec<String>,
    spans: &'a Vec<ExportSpan>,
    record_types: &'a Vec<ExportRecordType>,
    record_type_id: u16,
    record_data: Option<&'a [u8]>,
    strings: &'a InternedStrings,
    attributes: &'a Vec<ExportAttributes>,
    proc: &'a ExportProcess,
    sample: &'a ExportProcessSample,
}

impl<'a> ExportSampleFilterContext<'a> {
    fn run_hooks(
        &self,
        hooks: &Vec<Box<dyn Fn(&ExportSampleFilterContext) -> ExportFilterAction>>) -> bool {
        for hook in hooks {
            match hook(&self) {
                ExportFilterAction::Keep => { },
                ExportFilterAction::Drop => { return false; },
            }
        }

        return true;
    }

    pub fn sample(&self) -> &ExportProcessSample { self.sample }

    pub fn sample_span(&self) -> Option<&ExportSpan> {
        if let MetricValue::Span(id) = self.sample.value() {
            if id < self.spans.len() {
                return Some(&self.spans[id]);
            }
        }

        None
    }

    pub fn span_name(
        &self,
        span: &ExportSpan) -> &str {
        span.name(self.strings)
    }

    pub fn pid(&self) -> u32 { self.proc.pid() }

    pub fn cgroup_id(&self) -> u64 {
        let attributes_id = self.sample.attributes_id();
        if attributes_id == 0 {
            return 0;
        }

        let cgroup_name_id = match self.strings.find_id("CGroup") {
            Some(id) => id,
            None => return 0,
        };

        /* Walk the attributes tree for this sample */
        let mut seen = HashSet::new();
        let mut stack = vec![attributes_id];

        while let Some(id) = stack.pop() {
            if !seen.insert(id) {
                continue;
            }

            if id >= self.attributes.len() {
                continue;
            }

            let attrs = &self.attributes[id];

            for pair in attrs.attributes() {
                if pair.name() == cgroup_name_id {
                    if let Some(value) = pair.value() {
                        return value;
                    }
                }
            }

            for associated_id in attrs.associated_ids() {
                stack.push(*associated_id);
            }
        }

        0
    }

    pub fn sample_record_data(&self) -> Option<ExportRecordData<'_>> {
        if self.record_data.is_none() {
            return None;
        }

        Some(ExportRecordData::new(
            self.record_type_id,
            &self.record_types[self.record_type_id as usize],
            &self.record_data.unwrap()))
    }

    pub fn sample_kind_str(&self) -> &str {
        let kind = self.sample.kind() as usize;

        if kind >= self.kinds.len() {
            return "Unknown";
        }

        &self.kinds[kind]
    }

    pub fn comm_name(&self) -> &str {
        match self.proc.comm_id() {
            Some(id) => {
                match self.strings.from_id(id) {
                    Ok(name) => { name },
                    Err(_) => { "Unknown" },
                }
            },
            None => { "Unknown" },
        }
    }
}

/*
 * NOTE:
 * Macros are required for situations where we need to do common operations
 * upon a mutable ref, but there is already a mutable ref taken. This requires
 * the operation to be done within the same function/scope. Therefore, it is
 * only achievable either code copies or macros. Macros are much better than
 * several copies of the same code scattered throughout.
 */
macro_rules! filter_sample_ret_on_drop {
    ($self: expr, $proc:expr, $sample:expr, $record_type_id:expr, $record_data:expr) => {
        if !$self.sample_hooks.is_empty() {
            let context = ExportSampleFilterContext {
                kinds: &$self.kinds,
                strings: &$self.strings,
                record_types: &$self.record_types,
                record_type_id: $record_type_id,
                record_data: $record_data,
                spans: &$self.spans,
                attributes: &$self.attributes,
                proc: $proc,
                sample: $sample,
            };

            if !context.run_hooks(&$self.sample_hooks) {
                return Ok(());
            }
        }
    }
}

macro_rules! create_record {
    ($self: expr, $record_type:expr, $record_data:expr) => {
        {
            /*
             * Add record data to global data slice:
             * Instead of having many vecs (IE: each process) we keep
             * a single vec that can grow naturally to accomodate the
             * system wide view of records with minimal allocations.
             */
            let record_id = $self.records.len();
            let offset = $self.record_data.len();
            let len = $record_data.len() as u32;

            $self.records.push(
                ExportRecord::new(
                    $record_type,
                    offset,
                    len));

            $self.record_data.extend_from_slice($record_data);

            record_id
        }
    }
}

pub struct ExportSettings {
    string_buckets: usize,
    callstack_buckets: usize,
    cpu_profiling: bool,
    cpu_freq: u64,
    cswitches: bool,
    unwinder: bool,
    hard_page_faults: bool,
    soft_page_faults: bool,
    callstack_helper: Option<CallstackHelper>,
    #[allow(dead_code)]
    os: OSExportSettings,
    events: Option<Vec<ExportEventCallback>>,
    sample_hooks: Option<Vec<Box<dyn Fn(&ExportSampleFilterContext) -> ExportFilterAction>>>,
    target_pids: Option<Vec<i32>>,
    target_cpus: Option<Vec<u16>>,
    attribute_sources: Option<Vec<Box<dyn ExportAttributeSource>>>,
    proxy_id: usize,
}

impl Default for ExportSettings {
    fn default() -> Self {
        os::default_export_settings()
    }
}

impl ExportSettings {
    #[allow(unused_mut)]
    pub fn new(mut callstack_helper: CallstackHelper) -> Self {
        let unwinder = callstack_helper.has_unwinder();

        Self {
            string_buckets: 64,
            callstack_buckets: 512,
            cpu_profiling: false,
            cpu_freq: 1000,
            cswitches: false,
            hard_page_faults: false,
            soft_page_faults: false,
            callstack_helper: Some(callstack_helper.with_external_lookup()),
            unwinder,
            os: OSExportSettings::new(),
            events: None,
            sample_hooks: None,
            target_pids: None,
            target_cpus: None,
            attribute_sources: None,
            proxy_id: 0,
        }
    }

    pub fn for_each_event(
        &self,
        mut closure: impl FnMut(&Event)) {
        if let Some(events) = &self.events {
            for event in events {
                if let Some(event) = &event.event {
                    closure(event);
                }
            }
        }
    }

    pub fn has_unwinder(&self) -> bool { self.unwinder }

    pub fn new_proxy_event(
        &mut self,
        name: String,
        id: usize) -> Event {
        self.proxy_id += 1;

        let mut event = Event::new(id, name);
        event.set_proxy_id(self.proxy_id);

        event
    }

    pub fn with_sample_hook(
        self,
        hook: impl Fn(&ExportSampleFilterContext) -> ExportFilterAction + 'static) -> Self {

        let mut clone = self;

        let hook = Box::new(hook);

        match clone.sample_hooks.as_mut() {
            Some(hooks) => { hooks.push(hook); },
            None => { clone.sample_hooks = Some(vec![hook]); }
        }

        clone
    }

    pub fn with_attribute_source(
        self,
        source: Box<dyn ExportAttributeSource>) -> Self {
        let mut clone = self;

        match clone.attribute_sources.as_mut() {
            Some(attribute_sources) => { attribute_sources.push(source); },
            None => { clone.attribute_sources = Some(vec![source]); }
        }

        clone
    }

    pub fn with_version_attributes(self) -> Self {
        self.with_attribute_source(
            Box::new(VersionOpCodeAttributeSource::default()))
    }

    pub fn with_trace_context_attributes(self) -> Self {
        self.with_attribute_source(
            Box::new(TraceContextAttributeSource::default()))
    }

    pub fn with_activity_id_attributes(self) -> Self {
        self.with_attribute_source(
            Box::new(ActivityIdAttributeSource::default()))
    }

    pub fn with_cgroup_attributes(self) -> Self {
        self.with_attribute_source(
            Box::new(CgroupAttributeSource::default()))
    }

    pub fn with_event(
        self,
        event: Event,
        built: impl FnMut(&mut ExportBuiltContext) -> anyhow::Result<()> + 'static,
        trace: impl FnMut(&mut ExportTraceContext) -> anyhow::Result<()> + 'static) -> Self {

        let mut clone = self;

        let callback = ExportEventCallback::new(
            event,
            built,
            trace);

        match clone.events.as_mut() {
            Some(events) => { events.push(callback); },
            None => { clone.events = Some(vec![callback]); }
        }

        clone
    }

    pub fn with_string_buckets(
        self,
        buckets: usize) -> Self {
        let mut clone = self;
        clone.string_buckets = buckets;
        clone
    }

    pub fn with_cpu_profiling(
        self,
        freq: u64) -> Self {
        let mut clone = self;
        clone.cpu_profiling = true;
        clone.cpu_freq = freq;
        clone
    }

    pub fn with_callstack_buckets(
        self,
        buckets: usize) -> Self {
        let mut clone = self;
        clone.callstack_buckets = buckets;
        clone
    }

    #[cfg(target_os = "linux")]
    pub fn with_callstack_stack_size(
        mut self,
        bytes: u32) -> Self {
        if let Some(mut helper) = self.callstack_helper.take() {
            self.callstack_helper = Some(helper.with_stack_size(bytes));
        }
        self
    }

    pub fn with_cswitches(self) -> Self {
        let mut clone = self;
        clone.cswitches = true;
        clone
    }

    pub fn with_hard_page_faults(self) -> Self {
        let mut clone = self;
        clone.hard_page_faults = true;
        clone
    }

    pub fn with_soft_page_faults(self) -> Self {
        let mut clone = self;
        clone.soft_page_faults = true;
        clone
    }

    pub fn with_target_pid(
        self,
        pid: i32) -> Self {
        let mut clone = self;

        match clone.target_pids.as_mut() {
            Some(pids) => { pids.push(pid); },
            None => { clone.target_pids = Some(vec![pid]); }
        }

        clone
    }

    pub fn with_target_cpu(
        self,
        cpu: u16) -> Self {
        let mut clone = self;

        match clone.target_cpus.as_mut() {
            Some(cpus) => { cpus.push(cpu); },
            None => { clone.target_cpus = Some(vec![cpu]); }
        }

        clone
    }

    pub fn cpu_freq(&self) -> u64 { self.cpu_freq }
}

pub enum ExportFilterAction {
    Keep,
    Drop,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
struct PendingKernelDynamicSymbol {
    time: u64,
    address: u64,
    len: u64,
    kind: KernelDynamicSymbolKind,
    unregister: bool,
    name_id: usize,
    is_perf: bool,
    perf_extent_normalized: bool,
}

pub struct ExportMachine {
    settings: ExportSettings,
    strings: InternedStrings,
    callstacks: InternedCallstacks,
    pub(crate) os: OSExportMachine,
    procs: HashMap<u32, ExportProcess>,
    records: Vec<ExportRecord>,
    attributes: Vec<ExportAttributes>,
    spans: Vec<ExportSpan>,
    record_data: Vec<u8>,
    module_metadata: ModuleMetadataLookup,
    kinds: Vec<String>,
    record_types: Vec<ExportRecordType>,
    map_index: usize,
    kernel_dynamic_symbols: KernelDynamicSymbols,
    #[cfg(target_os = "linux")]
    /* Earlier cross-CPU records can arrive after a projection. */
    kernel_dynamic_events: Vec<PendingKernelDynamicSymbol>,
    #[cfg(target_os = "linux")]
    kernel_dynamic_needs_replay: bool,
    drop_closures: Vec<Box<dyn FnMut()>>,
    start_date: Option<DateTime<Utc>>,
    start_qpc: Option<u64>,
    end_qpc: Option<u64>,
    duration: Option<Duration>,
    sample_hooks: Vec<Box<dyn Fn(&ExportSampleFilterContext) -> ExportFilterAction>>,
    attribute_sources: Writable<Vec<Box<dyn ExportAttributeSource>>>,
    lost_events: AtomicU64,
}

pub trait ExportMachineSessionHooks {
    fn hook_export_machine(
        &mut self) -> anyhow::Result<Writable<ExportMachine>>;
}

pub trait ExportMachineOSHooks {
    fn os_add_kernel_mappings_with(
        &mut self,
        kernel_symbols: &mut impl ExportSymbolReader);

    fn os_capture_file_symbol_metadata(&mut self);

    fn os_resolve_local_file_symbols(&mut self);

    fn os_resolve_local_anon_symbols(&mut self);

    fn os_add_mmap_exec(
        &mut self,
        pid: u32,
        mapping: &mut ExportMapping,
        filename: &str) -> anyhow::Result<()>;

    fn os_add_comm_exec(
        &mut self,
        pid: u32,
        comm: &str) -> anyhow::Result<()>;

    fn os_add_dynamic_symbol(
        &mut self,
        symbol: &DynamicSymbol) -> anyhow::Result<()>;

    fn os_qpc_time() -> u64;

    fn os_qpc_freq() -> u64;

    fn os_cpu_count() -> u32;

    fn os_system_page_size() -> u64;
}

pub type CommMap = HashMap<Option<usize>, Vec<u32>>;

const NO_FRAMES: [u64; 1] = [0; 1];

impl ExportMachine {
    pub fn new(mut settings: ExportSettings) -> Self {
        let mut strings = InternedStrings::new(settings.string_buckets);
        let callstacks = InternedCallstacks::new(settings.callstack_buckets);
        let sample_hooks = settings.sample_hooks.take().unwrap_or_default();
        let mut attribute_sources = settings.attribute_sources.take().unwrap_or_default();
        let mut records = Vec::new();
        let mut attributes = Vec::new();
        let mut record_types = Vec::new();

        /* Ensure string ID 0 is always empty */
        strings.to_id("");

        /* Ensure record ID 0 is always empty/default */
        records.push(ExportRecord::default());
        record_types.push(ExportRecordType::default());

        /* Ensure attribute ID 0 is always empty/default */
        attributes.push(ExportAttributes::default());

        let mut machine = Self {
            settings,
            strings,
            callstacks,
            os: OSExportMachine::new(),
            procs: HashMap::new(),
            records,
            attributes,
            spans: Vec::new(),
            record_data: Vec::new(),
            module_metadata: ModuleMetadataLookup::new(),
            kinds: Vec::new(),
            record_types,
            map_index: 0,
            kernel_dynamic_symbols: KernelDynamicSymbols::new(),
            #[cfg(target_os = "linux")]
            kernel_dynamic_events: Vec::new(),
            #[cfg(target_os = "linux")]
            kernel_dynamic_needs_replay: false,
            drop_closures: Vec::new(),
            start_date: None,
            start_qpc: None,
            end_qpc: None,
            duration: None,
            sample_hooks,
            attribute_sources: Writable::new(Vec::new()),
            lost_events: AtomicU64::new(0),
        };

        /* Initialize and add attribute sources */
        for mut source in attribute_sources.drain(..) {
            source.initialize(&mut machine);

            machine.attribute_sources.borrow_mut().push(source);
        }

        machine
    }

    pub fn start_date(&self) -> Option<DateTime<Utc>> { self.start_date }

    pub fn start_qpc(&self) -> Option<u64> { self.start_qpc }

    pub fn end_qpc(&self) -> Option<u64> { self.end_qpc }

    pub fn duration(&self) -> Option<Duration> { self.duration }

    pub fn settings(&self) -> &ExportSettings { &self.settings }

    /// Returns the trace-wide number of events reported lost by the
    /// collection backend.
    pub fn lost_events(&self) -> u64 {
        self.lost_events.load(Ordering::Relaxed)
    }

    pub(crate) fn add_lost_events(
        &self,
        count: u64) {
        self.lost_events.fetch_add(count, Ordering::Relaxed);
    }

    pub fn qpc_time() -> u64 { Self::os_qpc_time() }

    pub fn qpc_freq() -> u64 { Self::os_qpc_freq() }

    pub fn system_page_size() -> u64 { Self::os_system_page_size() }

    pub fn qpc_to_ns(
        freq: u64,
        mut qpc: u64) -> u64 {
        let mut ns: u64 = 0;

        if freq != 0 {
            while qpc >= freq {
                ns += NANOS_IN_SEC;
                qpc -= freq;
            }

            ns += qpc * NANOS_IN_SEC / freq;
        }

        ns
    }

    pub fn qpc_to_duration(
        freq: u64,
        qpc: u64) -> Duration {
        Duration::from_nanos(Self::qpc_to_ns(freq, qpc))
    }

    pub fn cpu_count() -> u32 { Self::os_cpu_count() }

    pub fn get_mapping_metadata(
        &self,
        mapping: &ExportMapping) -> Option<&ModuleMetadata> {
        match mapping.node() {
            Some(node) => { self.module_metadata.get(node) },
            None => { None }
        }
    }

    pub fn add_sample_hook(
        &mut self,
        hook: impl Fn(&ExportSampleFilterContext) -> ExportFilterAction + 'static) {
        self.sample_hooks.push(Box::new(hook));
    }

    pub fn replay_by_time(
        &mut self,
        predicate: impl Fn(&ExportProcess) -> bool,
        mut callback: impl FnMut(&ExportMachine, &ExportProcessReplay) -> anyhow::Result<()>) -> anyhow::Result<()> {
        let mut replay_procs = Vec::new();

        /* Need to do sorting as mut */
        for process in self.processes_mut() {
            if !predicate(process) {
                continue;
            }

            /* Sort */
            process.sort_samples_by_time();
            process.sort_mappings_by_time();
            process.sort_mapping_unloads_by_time();
        }

        /* Replays are immutable refs */
        for process in self.processes() {
            if !predicate(process) {
                continue;
            }

            /* Allocate details for replaying */
            replay_procs.push(process.to_replay());
        }

        loop {
            let mut earliest = u64::MAX;

            /* Find earliest */
            for replay in &replay_procs {
                if replay.done() {
                    continue;
                }

                let time = replay.time();

                if time < earliest {
                    earliest = time;
                }
            }

            /* No more */
            if earliest == u64::MAX {
                break;
            }

            /* Emit and advance */
            for replay in &mut replay_procs {
                if replay.done() {
                    continue;
                }

                if replay.time() == earliest {
                    (callback)(&self, replay)?;

                    replay.advance();
                }
            }
        }

        Ok(())
    }

    pub fn mark_start(&mut self) {
        self.mark_start_direct(
            Utc::now(),
            Self::os_qpc_time());
    }

    pub fn mark_start_direct(
        &mut self,
        start_date: DateTime<Utc>,
        start_qpc: u64) {
        self.start_date = Some(start_date);
        self.start_qpc = Some(start_qpc);
    }

    pub fn mark_end(&mut self) {
        if let Some(start_qpc) = self.start_qpc {
            let end_qpc = Self::os_qpc_time();
            let qpc_freq = Self::os_qpc_freq();
            let duration = Self::qpc_to_duration(qpc_freq, end_qpc - start_qpc);

            self.end_qpc = Some(end_qpc);
            self.duration = Some(duration);
        }
    }

    pub fn sample_kinds(&self) -> &Vec<String> { &self.kinds }

    pub fn record_types(&self) -> &Vec<ExportRecordType> { &self.record_types }

    pub fn strings(&self) -> &InternedStrings { &self.strings }

    pub fn callstacks(&self) -> &InternedCallstacks { &self.callstacks }

    pub fn processes(&self) -> Values<'_, u32, ExportProcess> { self.procs.values() }

    pub fn attributes(
        &self,
        attributes_id: usize,
        walker: &mut ExportAttributeWalker) {
        walker.start();

        walker.push_id(attributes_id);

        while let Some(id) = walker.pop_id() {
            if id <= self.attributes.len() {
                let attributes = &self.attributes[id];

                walker.push_attributes(attributes.attributes());

                for associated_id in attributes.associated_ids() {
                    walker.push_id(*associated_id);
                }
            }
        }
    }

    pub fn sample_attributes(
        &self,
        sample: &ExportProcessSample,
        walker: &mut ExportAttributeWalker) {
        self.attributes(
            sample.attributes_id(),
            walker);
    }

    pub fn try_get_record_data(
        &self,
        record_id: usize) -> Option<&[u8]> {
        if record_id >= self.records.len() {
            return None;
        }

        let record = &self.records[record_id];

        Some(&self.record_data[record.start()..record.end()])
    }

    pub fn sample_record_data(
        &self,
        sample: &ExportProcessSample) -> ExportRecordData<'_> {
        /* Lookup data via sample's record ID */
        let record = &self.records[sample.record_id()];

        let record_type_id = record.record_type();

        ExportRecordData::new(
            record_type_id,
            &self.record_types[record_type_id as usize],
            &self.record_data[record.start()..record.end()])
    }

    pub fn sample_span(
        &self,
        sample: &ExportProcessSample) -> Option<&ExportSpan> {
        self.span_from_value(sample.value())
    }

    pub fn span_from_value(
        &self,
        value: MetricValue) -> Option<&ExportSpan> {
        if let Span(id) = value {
            if id < self.spans.len() {
                return Some(&self.spans[id]);
            }
        }

        None
    }

    pub fn span_to_value(
        &mut self,
        span: ExportSpan) -> MetricValue {
        let id = self.spans.len();

        self.spans.push(span);

        MetricValue::Span(id)
    }

    pub fn find_sample_kind(
        &self,
        target_kind: &str) -> Option<u16> {
        for (i, kind) in self.kinds.iter().enumerate() {
            if kind == target_kind {
                return Some(i as u16);
            }
        }

        None
    }

    pub fn find_process(
        &self,
        pid: u32) -> Option<&ExportProcess> {
        self.procs.get(&pid)
    }

    pub fn split_processes_by_comm(
        &self) -> CommMap {
        let mut map = CommMap::new();

        for (pid, process) in &self.procs {
            map.entry(process.comm_id())
               .and_modify(|e| { e.push(*pid) })
               .or_insert_with(|| { vec![*pid] });
        }

        map
    }

    pub fn processes_mut(&mut self) -> ValuesMut<'_, u32, ExportProcess> {
        self.procs.values_mut()
    }

    pub fn push_unique_attributes(
        &mut self,
        mut attributes: ExportAttributes) -> usize {
        let id = self.attributes.len();

        attributes.shrink();

        self.attributes.push(attributes);

        id
    }

    pub fn label_attribute(
        &mut self,
        name: &str,
        label: &str) -> ExportAttributePair {
        ExportAttributePair::new_label(
            name,
            label,
            &mut self.strings)
    }

    pub fn value_attribute(
        &mut self,
        name: &str,
        value: u64) -> ExportAttributePair {
        ExportAttributePair::new_value(
            name,
            value,
            &mut self.strings)
    }

    pub fn record_attribute(
        &mut self,
        name: &str,
        data: &[u8]) -> ExportAttributePair {
        let record_id = create_record!(self, 0, data);

        ExportAttributePair::new_record(
            name,
            record_id,
            &mut self.strings)
    }

    pub fn record_data(
        &mut self,
        record_type: u16,
        data: &[u8]) -> usize {
        create_record!(self, record_type, data)
    }

    pub fn record_type(
        &mut self,
        record_type: ExportRecordType) -> u16 {
        for (i, existing) in self.record_types.iter().enumerate() {
            if existing == &record_type {
                return i as u16;
            }
        }

        let count = self.record_types.len() as u16;
        self.record_types.push(record_type);
        count
    }

    pub fn sample_kind(
        &mut self,
        name: &str) -> u16 {
        for (i, kind_name) in self.kinds.iter().enumerate() {
            if kind_name == name {
                return i as u16;
            }
        }

        let count = self.kinds.len() as u16;
        self.kinds.push(name.to_owned());
        count
    }

    pub fn intern(
        &mut self,
        value: &str) -> usize {
        self.strings.to_id(value)
    }

    pub fn add_kernel_mappings_with(
        &mut self,
        kernel_symbols: &mut impl ExportSymbolReader) {
        self.os_add_kernel_mappings_with(kernel_symbols)
    }

    pub fn add_kernel_mappings(
        &mut self) {
        let mut kernel_symbols = KernelSymbolReader::new();

        self.add_kernel_mappings_with(&mut kernel_symbols);
    }

    pub fn add_dynamic_symbol(
        &mut self,
        symbol: &DynamicSymbol) -> anyhow::Result<()> {
        self.os_add_dynamic_symbol(symbol)
    }

    /// Records a kernel dynamic symbol (e.g. a BPF JIT image) being
    /// registered or unregistered at `time`. These are used when kernel
    /// mappings are added so that samples resolve against the code that was
    /// loaded when they were taken, even if it was unloaded before the
    /// trace was finalized. Records are reconciled in timestamp order when
    /// kernel mappings are added, along with records collected from perf.
    /// The caller-provided extent is treated as exact, including for BPF
    /// trampolines.
    #[cfg(target_os = "linux")]
    pub fn add_kernel_dynamic_symbol(
        &mut self,
        time: u64,
        address: u64,
        len: u64,
        kind: KernelDynamicSymbolKind,
        unregister: bool,
        name: &str) {
        self.queue_kernel_dynamic_symbol_with_source(
            time, address, len, kind, unregister, name, false, false);
    }

    /// Returns the reconciled symbols. On Linux, new records and snapshots
    /// are applied when kernel mappings are added. On other platforms this
    /// collection remains empty.
    pub fn kernel_dynamic_symbols(&self) -> &KernelDynamicSymbols {
        &self.kernel_dynamic_symbols
    }

    #[cfg(target_os = "linux")]
    fn queue_kernel_dynamic_symbol_with_source(
        &mut self,
        time: u64,
        address: u64,
        len: u64,
        kind: KernelDynamicSymbolKind,
        unregister: bool,
        name: &str,
        is_perf: bool,
        perf_extent_normalized: bool) {
        let name_id = self.strings.to_id(name);
        self.kernel_dynamic_events.push(PendingKernelDynamicSymbol {
            time, address, len, kind, unregister, name_id, is_perf, perf_extent_normalized,
        });
        self.kernel_dynamic_needs_replay = true;
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn queue_perf_kernel_dynamic_symbol(
        &mut self,
        time: u64,
        address: u64,
        len: u64,
        kind: KernelDynamicSymbolKind,
        unregister: bool,
        name: &str) {
        let perf_extent_normalized = name.starts_with("[bpf] bpf_trampoline_") && len != 0 &&
            address.checked_add(len).is_some();
        let len = if perf_extent_normalized {
            self.kernel_dynamic_symbols.mask_uncertain_range(address, len);
            1
        } else {
            len
        };
        self.queue_kernel_dynamic_symbol_with_source(
            time, address, len, kind, unregister, name, true, perf_extent_normalized);
    }

    #[cfg(target_os = "linux")]
    fn apply_pending_kernel_dynamic_symbols(&mut self) {
        if !self.kernel_dynamic_needs_replay {
            return;
        }
        self.kernel_dynamic_needs_replay = false;
        self.kernel_dynamic_symbols.reset_for_replay();
        let mut pending = self.kernel_dynamic_events.clone();
        pending.sort_by_key(|event| event.time);
        let valid = |event: &PendingKernelDynamicSymbol| {
            event.len != 0 && event.address.checked_add(event.len).is_some()
        };
        let key = |event: &PendingKernelDynamicSymbol| {
            (event.address, event.len, event.kind, event.name_id)
        };

        // An exact unload can establish the extent of a preceding perf-only
        // registration, but not across another overlapping observation.
        if pending.iter().any(|event| !event.is_perf && event.unregister && valid(event)) {
            let mut last_at_address = HashMap::<u64, Vec<usize>>::new();
            // Generations open before each tick, and for each perf-only
            // registration the largest extent that would not overlap them.
            let mut open = std::collections::BTreeMap::<u64, Vec<(u64, KernelDynamicSymbolKind, usize)>>::new();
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
                                let overlaps = |other: &PendingKernelDynamicSymbol| {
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
                            let same = |entry: &(u64, KernelDynamicSymbolKind, usize)| {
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
            (u64, KernelDynamicSymbolKind, usize), u64>::new();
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
                self.apply_kernel_dynamic_symbol(event);
                manual_extents.retain(|&(address, kind, name_id), len| {
                    self.kernel_dynamic_symbols.has_open_identity(address, *len, kind, name_id)
                });
                if !raw.is_perf && !raw.unregister && valid(&raw) &&
                    self.kernel_dynamic_symbols.has_open_identity(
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
            let mut late = HashMap::<_, Vec<PendingKernelDynamicSymbol>>::new();
            for (position, event) in group.iter().enumerate() {
                if !event.unregister || ordered.contains(&key(event)) {
                    continue;
                }
                let identity = key(event);
                if !closed_prior.contains_key(&identity) && self.kernel_dynamic_symbols.has_open_identity(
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
                        self.kernel_dynamic_symbols.stats_mut().duplicates += 1;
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
                self.apply_kernel_dynamic_symbol(event);
            }
            let mut applied = HashSet::new();
            for event in group.iter().filter(|event| !event.unregister && !ordered.contains(&key(event))) {
                let identity = key(event);
                if applied.insert(identity) {
                    self.apply_kernel_dynamic_symbol(*event);
                    if let Some(unregisters) = late.remove(&identity) {
                        for unregister in unregisters {
                            self.apply_kernel_dynamic_symbol(unregister);
                        }
                    }
                } else {
                    self.kernel_dynamic_symbols.stats_mut().duplicates += 1;
                }
            }
            for event in group.iter().filter(|event| ordered.contains(&key(event))) {
                if event.is_perf {
                    self.kernel_dynamic_symbols.stats_mut().duplicates += 1;
                } else {
                    self.apply_kernel_dynamic_symbol(*event);
                }
            }
            manual_extents.retain(|&(address, kind, name_id), len| {
                self.kernel_dynamic_symbols.has_open_identity(address, *len, kind, name_id)
            });
            for event in raw_group.iter().filter(|event| {
                !event.is_perf && !event.unregister && valid(event)
            }) {
                if self.kernel_dynamic_symbols.has_open_identity(
                    event.address, event.len, event.kind, event.name_id) {
                    manual_extents.insert((event.address, event.kind, event.name_id), event.len);
                }
            }
            first = end;
        }
    }

    #[cfg(target_os = "linux")]
    fn apply_kernel_dynamic_symbol(&mut self, event: PendingKernelDynamicSymbol) {
        if event.unregister {
            self.kernel_dynamic_symbols.unregister(
                event.time, event.address, event.len, event.kind, event.name_id);
        } else {
            self.kernel_dynamic_symbols.register(
                event.time, event.address, event.len, event.kind, event.name_id);
        }
    }

    /// Records that `name` was observed loaded at `[address, address + len)`
    /// at `time` by enumerating the system (e.g. already loaded BPF
    /// programs). Unlike [`Self::add_kernel_dynamic_symbol`], this may be
    /// called at any point relative to records; snapshots are reconciled
    /// with records when kernel mappings are added.
    #[cfg(target_os = "linux")]
    pub fn add_kernel_dynamic_snapshot(
        &mut self,
        time: u64,
        address: u64,
        len: u64,
        kind: KernelDynamicSymbolKind,
        name: &str) {
        self.add_kernel_dynamic_snapshot_with_name_certainty(time, address, len, kind, name, true, true);
    }

    #[cfg(target_os = "linux")]
    fn add_kernel_dynamic_snapshot_with_name_certainty(
        &mut self,
        time: u64,
        address: u64,
        len: u64,
        kind: KernelDynamicSymbolKind,
        name: &str,
        name_is_exact: bool,
        tag_is_known: bool) {
        let name_id = self.strings.to_id(name);

        self.kernel_dynamic_symbols.add_snapshot_with_name_certainty(
            time, address, len, kind, name_id, name_is_exact, tag_is_known);
        self.kernel_dynamic_needs_replay = true;
    }

    pub fn capture_file_symbol_metadata(&mut self) {
        self.os_capture_file_symbol_metadata();
    }

    pub fn resolve_local_file_symbols(&mut self) {
        self.os_resolve_local_file_symbols();
    }


    pub fn resolve_local_anon_symbols(&mut self) {
        /* Dynamic symbols need to be mapped before resolving */
        let mut used_mapping_ids: HashSet<_> = self.procs.values()
            .flat_map(|process| {
                process.mappings().iter().map(|mapping| mapping.id())
                    .chain(process.mapping_unloads().iter().map(|unload| unload.id()))
            })
            .collect();
        for proc in self.procs.values_mut() {
            proc.add_dynamic_symbol_mappings_with_used_ids(&mut self.map_index, &mut used_mapping_ids);
        }

        self.os_resolve_local_anon_symbols();
    }

    pub fn capture_and_resolve_symbols(&mut self) {
        self.capture_file_symbol_metadata();
        self.add_kernel_mappings();
        self.resolve_local_file_symbols();
        self.resolve_local_anon_symbols();
    }

    fn process_mut(
        &mut self,
        pid: u32) -> &mut ExportProcess {
        self.procs.entry(pid).or_insert_with(|| ExportProcess::new(pid))
    }

    pub fn add_mmap_exec(
        &mut self,
        time: u64,
        pid: u32,
        addr: u64,
        len: u64,
        pgoffset: u64,
        maj: u32,
        min: u32,
        ino: u64,
        filename: &str) -> anyhow::Result<()> {
        /*
         * PID 0 is reserved for the kernel, and shouldn't get exec'd
         * while we are tracing. If PID 0 access is required, we must
         * have an explicit method for it.
         *
         * NOTE:
         * On Linux, processes in containers outside of the current
         * container get a PID of 0. This causes the kernel process to
         * have modules added incorrectly.
         */
        if pid == 0 {
            return Ok(());
        }

        let anon = filename.is_empty() ||
            filename.starts_with('[') ||
            filename.starts_with("/memfd:") ||
            filename.starts_with("//anon");

        let unwind_type =
            if anon || filename.ends_with(".dll") || filename.ends_with(".exe") {
                UnwindType::Prolog
            } else {
                UnwindType::DWARF
            };

        let mut mapping = ExportMapping::new(
            time,
            self.intern(filename),
            addr,
            addr + len - 1,
            pgoffset,
            anon,
            self.map_index,
            unwind_type);

        if !anon {
            let node = ExportDevNode::from_parts(maj, min, ino);

            mapping.set_node(node);
        }

        self.os_add_mmap_exec(
            pid,
            &mut mapping,
            filename)?;

        self.map_index += 1;

        self.process_mut(pid).add_mapping(mapping);

        Ok(())
    }

    pub fn add_comm_exec(
        &mut self,
        pid: u32,
        comm: &str,
        time_qpc: u64) -> anyhow::Result<()> {
        /*
         * PID 0 is reserved for the kernel, and shouldn't get exec'd
         * while we are tracing. If PID 0 access is required, we must
         * have an explicit method for it.
         *
         * NOTE:
         * On Linux, processes in containers outside of the current
         * container get a PID of 0. This causes the kernel process to
         * have its comm name changed incorrectly.
         */
        if pid == 0 {
            return Ok(());
        }

        let comm_id = self.intern(comm);

        let proc = self.process_mut(pid);

        proc.set_comm_id(comm_id);
        proc.set_create_time_qpc(time_qpc);

        self.os_add_comm_exec(
            pid,
            comm)
    }

    pub fn add_comm_exit(
        &mut self,
        pid: u32,
        time_qpc: u64) -> anyhow::Result<()> {
        if pid == 0 {
            return Ok(());
        }

        self.process_mut(pid).set_exit_time_qpc(time_qpc);

        Ok(())
    }

    pub fn make_sample(
        &mut self,
        time: u64,
        value: MetricValue,
        tid: u32,
        cpu: u16,
        kind: u16,
        frames: &[u64]) -> ExportProcessSample {
        let mut frames = frames;

        if frames.is_empty() {
            frames = &NO_FRAMES;
        }

        let ip = frames[0];
        let callstack_id = self.callstacks.to_id(&frames[1..]);

        ExportProcessSample::new(
            time,
            value,
            cpu,
            kind,
            tid,
            ip,
            callstack_id)
    }

    pub fn add_process_sample(
        &mut self,
        pid: u32,
        sample: ExportProcessSample) ->anyhow::Result<()> {
        let proc = self.procs.entry(pid).or_insert_with(|| ExportProcess::new(pid));

        filter_sample_ret_on_drop!(self, &proc, &sample, 0, None);

        proc.add_sample(sample);

        Ok(())
    }

    pub fn add_sample(
        &mut self,
        time: u64,
        value: MetricValue,
        pid: u32,
        tid: u32,
        cpu: u16,
        kind: u16,
        frames: &[u64]) -> anyhow::Result<()> {
        let sample = self.make_sample(
            time,
            value,
            tid,
            cpu,
            kind,
            frames);

        let proc = self.procs.entry(pid).or_insert_with(|| ExportProcess::new(pid));

        filter_sample_ret_on_drop!(self, &proc, &sample, 0, None);

        proc.add_sample(sample);

        Ok(())
    }

    fn attach_record_to_sample(
        &mut self,
        pid: u32,
        mut sample: ExportProcessSample,
        record_type: u16,
        record_data: &[u8]) -> anyhow::Result<()> {
        if sample.has_record() {
            anyhow::bail!("Record is already attached.");
        }

        let proc = self.procs.entry(pid).or_insert_with(|| ExportProcess::new(pid));

        filter_sample_ret_on_drop!(self, &proc, &sample, record_type, Some(record_data));

        let record_id = create_record!(self, record_type, record_data);

        /* Associate record with sample and add */
        sample.attach_record(record_id);

        proc.add_sample(sample);

        Ok(())
    }

    pub fn add_sample_with_record(
        &mut self,
        time: u64,
        value: MetricValue,
        pid: u32,
        tid: u32,
        cpu: u16,
        kind: u16,
        record_type: u16,
        record_data: &[u8],
        frames: &[u64]) -> anyhow::Result<()> {
        let sample = self.make_sample(
            time,
            value,
            tid,
            cpu,
            kind,
            frames);

        self.attach_record_to_sample(
            pid,
            sample,
            record_type,
            record_data)
    }

    pub fn add_custom_sample(
        &mut self,
        pid: u32,
        sample: ExportProcessSample) -> anyhow::Result<()> {
        let proc = self.procs.entry(pid).or_insert_with(|| ExportProcess::new(pid));

        filter_sample_ret_on_drop!(self, &proc, &sample, 0, None);

        proc.add_sample(sample);

        Ok(())
    }

    pub fn add_custom_sample_with_record(
        &mut self,
        pid: u32,
        sample: ExportProcessSample,
        record_type: u16,
        record_data: &[u8]) -> anyhow::Result<()> {
        self.attach_record_to_sample(
            pid,
            sample,
            record_type,
            record_data)
    }

    pub fn load_pe_metadata(
        &mut self) {
        for proc in self.procs.values() {
            for map in proc.mappings() {
                if let Some(key) = map.node() {

                    // Handle each binary exactly once, regardless of whether it's loaded into multiple processes.
                    if self.module_metadata.contains(key) {
                        continue;
                    }

                    // Skip anonymous mappings.
                    if map.anon() {
                        continue;
                    }

                    if let Ok(filename) = self.strings.from_id(map.filename_id()) {
                        if filename.ends_with(".dll") || filename.ends_with(".exe") {
                            if let ModuleMetadata::PE(pe_metadata) = self.module_metadata.entry(*key)
                                .or_insert(ModuleMetadata::PE(PEModuleMetadata::new())) {

                                if let Ok(file) = proc.open_file(Path::new(filename)) {
                                    // Ignore failures for now, but ideally, we log these failures.
                                    let _ = pe_metadata.get_metadata_direct(file, &mut self.strings);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    pub fn add_drop_closure(
        &mut self,
        closure: impl FnMut() + 'static) {
        self.drop_closures.push(Box::new(closure));
    }

    pub fn cleanup(&mut self) {
        for closure in &mut self.drop_closures {
            closure();
        }

        self.drop_closures.clear();
    }
}

impl Drop for ExportMachine {
    fn drop(&mut self) {
        self.cleanup();
    }
}

pub trait ExportBuilderHelp {
    fn with_exporter_events(
        self,
        settings: &ExportSettings) -> Self;
}

pub trait ExportSessionHelp {
    fn build_exporter(
        &mut self,
        settings: ExportSettings) -> anyhow::Result<Writable<ExportMachine>>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::*;

    #[cfg(target_os = "windows")]
    #[test]
    fn kernel_lifecycle_recording_is_linux_only() {
        trait LinuxOnly {
            fn add_kernel_dynamic_symbol(&mut self) {}
            fn add_kernel_dynamic_snapshot(&mut self) {}
        }
        impl LinuxOnly for ExportMachine {}

        let mut machine = ExportMachine::new(ExportSettings::default());
        machine.add_kernel_dynamic_symbol();
        machine.add_kernel_dynamic_snapshot();
    }

    #[cfg(target_os = "linux")]
    struct EmptyKernelSymbols;

    #[cfg(target_os = "linux")]
    impl ExportSymbolReader for EmptyKernelSymbols {
        fn reset(&mut self) {}
        fn next(&mut self) -> bool { false }
        fn start(&self) -> u64 { unreachable!() }
        fn end(&self) -> u64 { unreachable!() }
        fn name(&self) -> &str { unreachable!() }
        fn demangle(&mut self) -> Option<String> { None }
    }

    #[cfg(target_os = "linux")]
    fn dynamic_test_machine() -> ExportMachine {
        ExportMachine::new(ExportSettings::new(CallstackHelper::new()).without_process_fs())
    }

    #[cfg(target_os = "linux")]
    fn dynamic_name(machine: &ExportMachine, address: u64, time: u64) -> Option<&str> {
        let symbol = machine.kernel_dynamic_symbols().find(address, time)?;
        machine.strings().from_id(symbol.name_id()).ok()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn equal_time_temporary_generation_does_not_retire_replacement() {
        const X: u64 = 0xffffffffc0001000;
        for events in [
            [(false, "B"), (true, "B"), (false, "C")],
            [(true, "B"), (false, "B"), (false, "C")],
        ] {
            let mut machine = dynamic_test_machine();
            machine.add_kernel_dynamic_symbol(1, X, 64, KernelDynamicSymbolKind::Bpf, false, "A");
            machine.add_kernel_dynamic_symbol(10, X, 64, KernelDynamicSymbolKind::Bpf, true, "A");
            for (unregister, name) in events {
                machine.add_kernel_dynamic_symbol(10, X, 64, KernelDynamicSymbolKind::Bpf, unregister, name);
            }
            // The same registration may be reported by multiple perf events.
            machine.add_kernel_dynamic_symbol(10, X, 64, KernelDynamicSymbolKind::Bpf, false, "B");
            machine.apply_pending_kernel_dynamic_symbols();
            assert_eq!(Some("A"), dynamic_name(&machine, X, 9));
            assert_eq!(Some("C"), dynamic_name(&machine, X, 10));
            assert_eq!(Some("C"), dynamic_name(&machine, X, 11));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn manual_trampoline_extent_is_exact_and_shares_ordered_replay_with_perf() {
        const X: u64 = 0xffffffffc0001000;
        const NAME: &str = "[bpf] bpf_trampoline_manual";
        let mut machine = dynamic_test_machine();
        let sample_kind = machine.sample_kind("cpu");
        for time in [5, 15, 25] {
            machine.add_sample(time, MetricValue::Count(1), 10, 10, 0, sample_kind, &[X + 63]).unwrap();
        }
        // Insert both sources out of order, including after an initial projection.
        machine.add_kernel_dynamic_symbol(20, X, 64, KernelDynamicSymbolKind::OutOfLine, true, NAME);
        machine.add_kernel_mappings_with(&mut EmptyKernelSymbols);
        machine.queue_perf_kernel_dynamic_symbol(30, X + 128, 64, KernelDynamicSymbolKind::OutOfLine, true, NAME);
        machine.add_kernel_dynamic_symbol(10, X, 64, KernelDynamicSymbolKind::OutOfLine, false, NAME);
        machine.queue_perf_kernel_dynamic_symbol(1, X + 128, 64, KernelDynamicSymbolKind::OutOfLine, false, NAME);
        machine.add_kernel_mappings_with(&mut EmptyKernelSymbols);

        assert_eq!(None, dynamic_name(&machine, X + 63, 5));
        assert_eq!(Some(NAME), dynamic_name(&machine, X + 63, 15));
        assert_eq!(None, dynamic_name(&machine, X + 64, 15));
        assert_eq!(None, dynamic_name(&machine, X + 63, 25));
        let mapping = machine.find_process(10).unwrap().find_mapping(X + 63, Some(15)).unwrap();
        assert_eq!(NAME, machine.strings().from_id(mapping.symbols()[0].name_id()).unwrap());
        assert_eq!(Some(NAME), dynamic_name(&machine, X + 128, 15));
        assert_eq!(None, dynamic_name(&machine, X + 129, 15));
        assert!(!machine.kernel_dynamic_symbols.range_index().any_contains(X + 64));
        assert!(machine.kernel_dynamic_symbols.range_index().any_contains(X + 191));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn perf_trampoline_invalid_extent_does_not_mask_or_truncate() {
        let mut machine = dynamic_test_machine();
        machine.queue_perf_kernel_dynamic_symbol(
            1, u64::MAX - 1, 4, KernelDynamicSymbolKind::OutOfLine, false, "[bpf] bpf_trampoline_x");
        machine.apply_pending_kernel_dynamic_symbols();
        assert_eq!(1, machine.kernel_dynamic_symbols().stats().invalid);
        assert!(!machine.kernel_dynamic_symbols.has_uncertain_ranges());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn same_time_manual_trampoline_extent_wins_over_perf_page_extent() {
        const X: u64 = 0xffffffffc0004000;
        const NAME: &str = "[bpf] bpf_trampoline_exact";
        for perf_first in [false, true] {
            let mut machine = dynamic_test_machine();
            if perf_first {
                machine.queue_perf_kernel_dynamic_symbol(
                    10, X, 4096, KernelDynamicSymbolKind::OutOfLine, false, NAME);
            }
            machine.add_kernel_dynamic_symbol(
                10, X, 128, KernelDynamicSymbolKind::OutOfLine, false, NAME);
            if !perf_first {
                machine.queue_perf_kernel_dynamic_symbol(
                    10, X, 4096, KernelDynamicSymbolKind::OutOfLine, false, NAME);
            }
            machine.add_kernel_dynamic_symbol(
                20, X, 128, KernelDynamicSymbolKind::OutOfLine, true, NAME);
            machine.queue_perf_kernel_dynamic_symbol(
                20, X, 4096, KernelDynamicSymbolKind::OutOfLine, true, NAME);

            machine.apply_pending_kernel_dynamic_symbols();

            assert_eq!(Some(NAME), dynamic_name(&machine, X + 64, 15));
            assert_eq!(None, dynamic_name(&machine, X + 128, 15));
            assert_eq!(None, dynamic_name(&machine, X + 64, 20));
            assert_eq!(128, machine.kernel_dynamic_symbols().symbols()[0].len());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn trampoline_perf_unregister_ends_cached_manual_extent() {
        const X: u64 = 0x10000;
        const NAME: &str = "[bpf] bpf_trampoline_reuse";
        for unregister in [false, true] {
            let mut machine = dynamic_test_machine();
            machine.add_kernel_dynamic_symbol(10, X, 128, KernelDynamicSymbolKind::OutOfLine, false, NAME);
            machine.queue_perf_kernel_dynamic_symbol(10, X, 4096, KernelDynamicSymbolKind::OutOfLine, false, NAME);
            if unregister {
                machine.queue_perf_kernel_dynamic_symbol(20, X, 4096, KernelDynamicSymbolKind::OutOfLine, true, NAME);
            }
            machine.queue_perf_kernel_dynamic_symbol(30, X, 4096, KernelDynamicSymbolKind::OutOfLine, false, NAME);
            machine.apply_pending_kernel_dynamic_symbols();

            assert_eq!(Some(NAME), dynamic_name(&machine, X + 64, 15));
            assert_eq!(None, dynamic_name(&machine, X + 64, 35));
            assert_eq!(Some(NAME), dynamic_name(&machine, X, 35));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn invalid_manual_trampoline_extent_does_not_replace_valid_perf_extent() {
        const X: u64 = 0x10000;
        const NAME: &str = "[bpf] bpf_trampoline_invalid_manual";
        for invalid_len in [0, u64::MAX] {
            for manual_time in [5, 10] {
                let mut machine = dynamic_test_machine();
                machine.add_kernel_dynamic_symbol(manual_time, X, invalid_len, KernelDynamicSymbolKind::OutOfLine, false, NAME);
                machine.queue_perf_kernel_dynamic_symbol(10, X, 4096, KernelDynamicSymbolKind::OutOfLine, false, NAME);
                machine.apply_pending_kernel_dynamic_symbols();

                assert_eq!(1, machine.kernel_dynamic_symbols().stats().invalid);
                assert_eq!(Some(NAME), dynamic_name(&machine, X, 10));
                assert_eq!(None, dynamic_name(&machine, X + 1, 10));
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ordered_same_time_manual_trampoline_replacement_remains_open() {
        const X: u64 = 0x10000;
        const NAME: &str = "[bpf] bpf_trampoline_ordered";
        for with_perf in [false, true] {
            let mut machine = dynamic_test_machine();
            for unregister in [false, true, false] {
                machine.add_kernel_dynamic_symbol(10, X, 128, KernelDynamicSymbolKind::OutOfLine, unregister, NAME);
                if with_perf {
                    machine.queue_perf_kernel_dynamic_symbol(
                        10, X, 4096, KernelDynamicSymbolKind::OutOfLine, unregister, NAME);
                }
            }
            machine.apply_pending_kernel_dynamic_symbols();

            assert_eq!(Some(NAME), dynamic_name(&machine, X + 64, 10));
            assert_eq!(Some(NAME), dynamic_name(&machine, X + 64, 11));
            assert_eq!(2, machine.kernel_dynamic_symbols().stats().registers);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn exact_trampoline_unload_refines_unambiguous_perf_registration() {
        const X: u64 = 0x10000;
        const NAME: &str = "[bpf] bpf_trampoline_unload";
        for perf_unload_first in [None, Some(false), Some(true)] {
            let mut machine = dynamic_test_machine();
            for _ in 0..2 {
                machine.queue_perf_kernel_dynamic_symbol(10, X, 4096, KernelDynamicSymbolKind::OutOfLine, false, NAME);
            }
            if perf_unload_first == Some(true) {
                machine.queue_perf_kernel_dynamic_symbol(20, X, 4096, KernelDynamicSymbolKind::OutOfLine, true, NAME);
            }
            machine.add_kernel_dynamic_symbol(20, X, 128, KernelDynamicSymbolKind::OutOfLine, true, NAME);
            if perf_unload_first == Some(false) {
                machine.queue_perf_kernel_dynamic_symbol(20, X, 4096, KernelDynamicSymbolKind::OutOfLine, true, NAME);
            }
            machine.apply_pending_kernel_dynamic_symbols();

            assert_eq!(Some(NAME), dynamic_name(&machine, X + 64, 15));
            assert_eq!(None, dynamic_name(&machine, X + 128, 15));
            assert_eq!(None, dynamic_name(&machine, X + 64, 20));
            assert_eq!(0, machine.kernel_dynamic_symbols().stats().mismatched_unregisters);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn exact_trampoline_unload_does_not_refine_ambiguous_registration() {
        const X: u64 = 0x10000;
        const NAME: &str = "[bpf] bpf_trampoline_unload";
        for overlap_time in [5, 10, 15, 20] {
            let mut machine = dynamic_test_machine();
            machine.queue_perf_kernel_dynamic_symbol(10, X, 4096, KernelDynamicSymbolKind::OutOfLine, false, NAME);
            machine.add_kernel_dynamic_symbol(overlap_time, X + 64, 16, KernelDynamicSymbolKind::Bpf, false, "other");
            machine.add_kernel_dynamic_symbol(20, X, 128, KernelDynamicSymbolKind::OutOfLine, true, NAME);
            machine.apply_pending_kernel_dynamic_symbols();

            assert_eq!(None, dynamic_name(&machine, X + 32, 12));
            if overlap_time < 10 {
                assert_eq!(Some("other"), dynamic_name(&machine, X + 68, 12));
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn coalesced_trampoline_copies_are_retired_by_overlapping_registration() {
        const X: u64 = 0x10000;
        const NAME: &str = "[bpf] bpf_trampoline_unload";
        let mut machine = dynamic_test_machine();
        machine.add_kernel_dynamic_symbol(2, X + 64, 128, KernelDynamicSymbolKind::OutOfLine, false, NAME);
        machine.queue_perf_kernel_dynamic_symbol(2, X + 64, 4096, KernelDynamicSymbolKind::OutOfLine, false, NAME);
        machine.queue_perf_kernel_dynamic_symbol(5, X + 64, 4096, KernelDynamicSymbolKind::OutOfLine, true, NAME);
        machine.queue_perf_kernel_dynamic_symbol(10, X, 4096, KernelDynamicSymbolKind::OutOfLine, false, NAME);
        machine.add_kernel_dynamic_symbol(20, X, 128, KernelDynamicSymbolKind::OutOfLine, true, NAME);
        machine.apply_pending_kernel_dynamic_symbols();

        assert_eq!(Some(NAME), dynamic_name(&machine, X + 32, 15));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cross_source_unload_does_not_retire_same_tick_replacement() {
        const X: u64 = 0x10000;
        let mut machine = dynamic_test_machine();
        machine.add_kernel_dynamic_symbol(1, X, 64, KernelDynamicSymbolKind::Bpf, false, "A");
        machine.add_kernel_dynamic_symbol(10, X, 64, KernelDynamicSymbolKind::Bpf, true, "A");
        machine.queue_perf_kernel_dynamic_symbol(10, X, 64, KernelDynamicSymbolKind::Bpf, true, "A");
        machine.add_kernel_dynamic_symbol(10, X, 64, KernelDynamicSymbolKind::Bpf, false, "A");
        machine.apply_pending_kernel_dynamic_symbols();

        assert_eq!(Some("A"), dynamic_name(&machine, X, 5));
        assert_eq!(Some("A"), dynamic_name(&machine, X, 15));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn projection_reconciles_earlier_lifecycle_records_and_snapshots() {
        const X: u64 = 0xffffffffc0001000;
        let mut machine = dynamic_test_machine();
        let kind = machine.sample_kind("cpu");
        for time in [4, 8, 12, 16, 22] {
            machine.add_sample(time, MetricValue::Count(1), 10, 10, 0, kind, &[X]).unwrap();
        }
        machine.add_sample(12, MetricValue::Count(1), 10, 10, 0, kind, &[X + 128]).unwrap();
        machine.add_kernel_dynamic_snapshot(12, X, 64, KernelDynamicSymbolKind::Bpf, "B");
        machine.add_kernel_dynamic_snapshot(12, X + 128, 64, KernelDynamicSymbolKind::Bpf, "snapshot only");
        machine.add_kernel_dynamic_symbol(15, X, 64, KernelDynamicSymbolKind::Bpf, true, "B");
        machine.add_kernel_mappings_with(&mut EmptyKernelSymbols);

        machine.add_kernel_dynamic_symbol(2, X, 64, KernelDynamicSymbolKind::Bpf, false, "A");
        machine.add_kernel_dynamic_symbol(5, X, 64, KernelDynamicSymbolKind::Bpf, true, "A");
        machine.add_kernel_dynamic_symbol(10, X, 64, KernelDynamicSymbolKind::Bpf, false, "B");
        machine.add_kernel_mappings_with(&mut EmptyKernelSymbols);
        assert_eq!(Some("snapshot only"), dynamic_name(&machine, X + 128, 12));
        for (time, expected) in [(4, Some("A")), (8, None), (12, Some("B")), (16, None), (22, None)] {
            assert_eq!(expected, dynamic_name(&machine, X, time), "time {time}");
            let actual = machine.find_process(10).unwrap().find_mapping(X, Some(time))
                .and_then(|mapping| mapping.symbols().first())
                .and_then(|symbol| machine.strings().from_id(symbol.name_id()).ok());
            assert_eq!(expected, actual, "projected time {time}");
        }
        machine.add_kernel_mappings_with(&mut EmptyKernelSymbols);
        assert_eq!(None, dynamic_name(&machine, X, 22));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn older_snapshot_after_projection_reconciles_with_newer_snapshot() {
        const X: u64 = 0xffffffffc0001000;
        let mut machine = dynamic_test_machine();
        let kind = machine.sample_kind("cpu");
        machine.add_sample(25, MetricValue::Count(1), 10, 10, 0, kind, &[X]).unwrap();
        machine.add_kernel_dynamic_snapshot(30, X, 64, KernelDynamicSymbolKind::Bpf, "B");
        machine.add_kernel_mappings_with(&mut EmptyKernelSymbols);
        machine.add_kernel_dynamic_snapshot(20, X, 64, KernelDynamicSymbolKind::Bpf, "A");
        machine.add_kernel_mappings_with(&mut EmptyKernelSymbols);
        assert_eq!(Some("A"), dynamic_name(&machine, X, 20));
        assert_eq!(None, dynamic_name(&machine, X, 25));
        assert_eq!(Some("B"), dynamic_name(&machine, X, 30));
    }

    #[test]
    fn aggregates_lost_events() {
        let machine = ExportMachine::new(ExportSettings::default());

        machine.add_lost_events(2);
        machine.add_lost_events(3);

        assert_eq!(5, machine.lost_events());
    }

    #[test]
    fn sample_records() {
        let mut machine = ExportMachine::new(ExportSettings::default());

        let mut e = Event::new(1, "test".into());
        let format = e.format_mut();

        format.add_field(
            EventField::new(
                "1".into(), "unsigned char".into(),
                LocationType::Static, 0, 1));

        let kind = machine.sample_kind("test");
        let record_type = machine.record_type(ExportRecordType::from_event(kind, &e));
        let mut record_data: [u8; 1] = [b'Z'];
        let mut frames = Vec::new();

        frames.push(1);
        frames.push(2);
        frames.push(3);

        machine.add_sample_with_record(
            0,
            MetricValue::Count(0),
            0,
            0,
            0,
            kind,
            record_type,
            &record_data,
            &frames).unwrap();

        record_data[0] = b'A';

        machine.add_sample_with_record(
            0,
            MetricValue::Count(0),
            0,
            0,
            0,
            kind,
            record_type,
            &record_data,
            &frames).unwrap();

        let proc = machine.find_process(0).unwrap();
        let samples = proc.samples();

        assert_eq!(2, samples.len());

        let sample = &samples[0];
        let data = machine.sample_record_data(sample);
        let record_type = data.record_type();
        let record_data = data.record_data();
        assert_eq!(1, record_type.id());
        assert_eq!("test", record_type.name());
        assert_eq!(1, record_data.len());
        assert_eq!(b'Z', record_data[0]);

        let sample = &samples[1];
        let data = machine.sample_record_data(sample);
        let record_type = data.record_type();
        let record_data = data.record_data();
        assert_eq!(1, record_type.id());
        assert_eq!("test", record_type.name());
        assert_eq!(1, record_data.len());
        assert_eq!(b'A', record_data[0]);
    }

    #[test]
    fn record_type() {
        let mut machine = ExportMachine::new(ExportSettings::default());

        let mut e = Event::new(1, "test".into());
        let format = e.format_mut();

        format.add_field(
            EventField::new(
                "1".into(), "unsigned char".into(),
                LocationType::Static, 0, 1));

        let kind = machine.sample_kind("test");

        let first = machine.record_type(ExportRecordType::from_event(kind, &e));
        assert_ne!(0, first);
        assert_eq!(first, machine.record_type(ExportRecordType::from_event(kind, &e)));

        let mut e = Event::new(1, "test".into());
        let format = e.format_mut();

        format.add_field(
            EventField::new(
                "1".into(), "unsigned char".into(),
                LocationType::Static, 0, 1));

        format.add_field(
            EventField::new(
                "2".into(), "unsigned char".into(),
                LocationType::Static, 0, 1));

        let second = machine.record_type(ExportRecordType::from_event(kind, &e));
        assert_ne!(0, second);
        assert_ne!(first, second);
        assert_eq!(second, machine.record_type(ExportRecordType::from_event(kind, &e)));
    }

    #[test]
    fn replay_by_time() {
        let mut machine = ExportMachine::new(ExportSettings::default());
        let proc = machine.process_mut(1);

        let first = ExportProcessSample::new(1, MetricValue::Count(0), 0, 0, 0, 0, 0);
        let second = ExportProcessSample::new(3, MetricValue::Count(0), 0, 0, 0, 0, 0);
        let third = ExportProcessSample::new(5, MetricValue::Count(0), 0, 0, 0, 0, 0);
        let forth = ExportProcessSample::new(7, MetricValue::Count(0), 0, 0, 0, 0, 0);

        proc.add_sample(forth);
        proc.add_sample(second);
        proc.add_sample(first);
        proc.add_sample(third);

        let proc = machine.process_mut(2);

        let first = ExportProcessSample::new(2, MetricValue::Count(0), 0, 0, 0, 0, 0);
        let second = ExportProcessSample::new(4, MetricValue::Count(0), 0, 0, 0, 0, 0);
        let third = ExportProcessSample::new(6, MetricValue::Count(0), 0, 0, 0, 0, 0);
        let forth = ExportProcessSample::new(8, MetricValue::Count(0), 0, 0, 0, 0, 0);

        proc.add_sample(forth);
        proc.add_sample(second);
        proc.add_sample(first);
        proc.add_sample(third);

        let mut time = 0;

        machine.replay_by_time(
            |_process| true,
            |_machine, event| {
                if event.time() % 2 == 0 {
                    assert_eq!(2, event.process().pid());
                } else {
                    assert_eq!(1, event.process().pid());
                }

                assert_eq!(event.time() - 1, time);

                time = event.time();

                Ok(())
            }).expect("Should work");
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn proxy() {
        let mut settings = ExportSettings::default();
        let count = Writable::new(0usize);

        let mut first = settings.new_proxy_event("1".into(), 1);
        let mut second = settings.new_proxy_event("2".into(), 2);
        let mut third = settings.new_proxy_event("3".into(), 3);

        let e_count = count.clone();
        first.add_callback(move |data| {
            *e_count.borrow_mut() += 1;
            assert_eq!(b'1', data.event_data()[0]);
            assert_eq!(1, data.event_data().len());
            Ok(())
        });

        let e_count = count.clone();
        second.add_callback(move |data| {
            *e_count.borrow_mut() += 1;
            assert_eq!(b'2', data.event_data()[0]);
            assert_eq!(1, data.event_data().len());
            Ok(())
        });

        let e_count = count.clone();
        third.add_callback(move |data| {
            *e_count.borrow_mut() += 1;
            assert_eq!(b'3', data.event_data()[0]);
            assert_eq!(1, data.event_data().len());
            Ok(())
        });

        assert_eq!(1, first.id());
        assert_eq!(2, second.id());
        assert_eq!(3, third.id());

        let mut proxy = ExportProxy::default();

        proxy.add_event(first);
        proxy.add_event(second);
        proxy.add_event(third);

        let machine = Writable::new(ExportMachine::new(settings));

        let session = crate::etw::EtwSession::new();

        let sampler = ExportSampler::new(
            &machine,
            OSExportSampler::new(&session));

        let mut data = Vec::new();

        data.push(b'1');
        data.push(b'2');
        data.push(b'3');

        let format = EventFormat::new();

        let event_data = EventData::new(
            &data,
            &data,
            &format);

        let mut context = ExportTraceContext::new(
            Writable::new(sampler),
            Writable::new(proxy),
            0,
            0,
            &event_data);

        context.proxy_event_data(1, 0..1);
        context.proxy_event_data(2, 1..2);
        context.proxy_event_data(3, 2..3);

        assert_eq!(3, *count.borrow());
    }

    #[test]
    fn attributes() {
        let settings = ExportSettings::default();
        let mut machine = ExportMachine::new(settings);

        let mut frames = Vec::new();

        let mut sample = machine.make_sample(
            0,
            MetricValue::Count(1),
            0,
            0,
            0,
            &mut frames);

        let mut walker = ExportAttributeWalker::default();

        /* Ensure no attached attributes gives back nothing */
        machine.sample_attributes(&sample, &mut walker);
        assert!(walker.attributes().is_empty());

        /* Ensure attached attributes gives back values */
        let mut sample_attributes = ExportAttributes::default();
        sample_attributes.push(machine.label_attribute("Parent", "true"));

        let attribute_id = machine.push_unique_attributes(sample_attributes);
        sample.attach_attributes(attribute_id);

        machine.sample_attributes(&sample, &mut walker);
        assert_eq!(1, walker.attributes().len());

        /* Ensure associated attributes gives back values */
        let mut sample_attributes = ExportAttributes::default();
        sample_attributes.push(machine.label_attribute("Child", "true"));
        sample_attributes.push_association(attribute_id);

        let mut sample = machine.make_sample(
            0,
            MetricValue::Count(1),
            0,
            0,
            0,
            &mut frames);

        let attribute_id = machine.push_unique_attributes(sample_attributes);
        sample.attach_attributes(attribute_id);

        machine.sample_attributes(&sample, &mut walker);
        let attributes = walker.attributes();
        assert_eq!(2, attributes.len());

        let parent_str_id = machine.intern("Parent");
        let child_str_id = machine.intern("Child");
        let true_str_id = machine.intern("true");

        assert_eq!(child_str_id, attributes[0].name());
        assert_eq!(true_str_id, attributes[0].label().expect("Should be label attribute"));

        assert_eq!(parent_str_id, attributes[1].name());
        assert_eq!(true_str_id, attributes[1].label().expect("Should be label attribute"));
    }
}
