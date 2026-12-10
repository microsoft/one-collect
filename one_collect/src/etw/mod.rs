// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use std::hash::BuildHasherDefault;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self};
use std::time::Duration;

use twox_hash::XxHash64;

use crate::sharing::*;
use crate::event::*;
use crate::event::os::windows::WindowsEventExtension;
use crate::Guid;

#[allow(dead_code)]
mod abi;
mod events;
mod eventsource;
mod providers;
pub mod tdh;

pub use providers::{ProviderSchemaSource, RegisteredProvider, for_each_registered_provider};

use abi::{
    EVENT_RECORD,
    TraceSession,
    TraceEnable,
    EVENT_HEADER_EXTENDED_DATA_ITEM,
    CLASSIC_EVENT_ID,
    EventRecordExt,
};

pub const PROPERTY_ENABLE_KEYWORD_0: u32 = abi::EVENT_ENABLE_PROPERTY_ENABLE_KEYWORD_0;
pub const PROPERTY_ENABLE_SILOS: u32 = abi::EVENT_ENABLE_PROPERTY_ENABLE_SILOS;
pub const PROPERTY_EVENT_KEY: u32 = abi::EVENT_ENABLE_PROPERTY_EVENT_KEY;
pub const PROPERTY_EXCLUDE_INPRIVATE: u32 = abi::EVENT_ENABLE_PROPERTY_EXCLUDE_INPRIVATE;
pub const PROPERTY_IGNORE_KEYWORD_0: u32 = abi::EVENT_ENABLE_PROPERTY_IGNORE_KEYWORD_0;
pub const PROPERTY_PROCESS_START_KEY: u32 = abi::EVENT_ENABLE_PROPERTY_PROCESS_START_KEY;
pub const PROPERTY_PROVIDER_GROUP: u32 = abi::EVENT_ENABLE_PROPERTY_PROVIDER_GROUP;
pub const PROPERTY_PSM_KEY: u32 = abi::EVENT_ENABLE_PROPERTY_PSM_KEY;
pub const PROPERTY_SID: u32 = abi::EVENT_ENABLE_PROPERTY_SID;
pub const PROPERTY_SOURCE_CONTAINER_TRACKING: u32 = abi::EVENT_ENABLE_PROPERTY_SOURCE_CONTAINER_TRACKING;
pub const PROPERTY_STACK_TRACE: u32 = abi::EVENT_ENABLE_PROPERTY_STACK_TRACE;
pub const PROPERTY_TS_ID: u32 = abi::EVENT_ENABLE_PROPERTY_TS_ID;

pub const LEVEL_CRITICAL: u8 = abi::TRACE_LEVEL_CRITICAL;
pub const LEVEL_ERROR: u8 = abi::TRACE_LEVEL_ERROR;
pub const LEVEL_WARNING: u8 = abi::TRACE_LEVEL_WARNING;
pub const LEVEL_INFORMATION: u8 = abi::TRACE_LEVEL_INFORMATION;
pub const LEVEL_VERBOSE: u8 = abi::TRACE_LEVEL_VERBOSE;

pub const DISABLE_PROVIDER: u32 = abi::EVENT_CONTROL_CODE_DISABLE_PROVIDER;
pub const ENABLE_PROVIDER: u32 = abi::EVENT_CONTROL_CODE_ENABLE_PROVIDER;
pub const CAPTURE_STATE: u32 = abi::EVENT_CONTROL_CODE_CAPTURE_STATE;

const EMPTY_PROVIDER: Guid = Guid::from_u128(0u128);

/// Cumulative loss/health counters for a running ETW session.
///
/// All counters are cumulative since session start and reset only when
/// the session is stopped. Apply deltas between consecutive polls to
/// track rate-of-loss metrics.
///
/// The native ETW counters are 32-bit and can wrap on long-running
/// sessions, so compute deltas using wrapping subtraction rather than
/// assuming strict monotonicity.
#[derive(Debug, Clone, Copy, Default, Eq, PartialEq)]
pub struct SessionStats {
    /// Events dropped because no free buffer was available when the
    /// provider tried to log them.
    pub events_lost: u32,
    /// Real-time delivery buffers lost in transit to the consumer.
    pub real_time_buffers_lost: u32,
    /// Buffers that could not be flushed to the log file.
    pub log_buffers_lost: u32,
    /// Buffers successfully written since session start.
    pub buffers_written: u32,
}

/// Query a running session's loss counters by its raw handle.
///
/// The `handle` must be a live ETW session handle, such as the value
/// captured from [`SessionCallbackContext::handle`] inside an
/// `add_started_callback` closure. Returns cumulative counters since
/// session start.
///
/// # Thread safety and handle lifecycle
///
/// The query itself is stateless and the handle is `Send`, so this may
/// be called from any thread while the session is running. The caller is
/// responsible for ensuring the handle outlives the call: once the
/// session is stopped or torn down the handle becomes stale, and querying
/// a stale handle will fail with a Win32 error (for example, the session
/// instance no longer being found) rather than returning stale data.
///
/// # Errors
///
/// Returns an error if `handle` is zero (the never-started sentinel) or if
/// the underlying `ControlTraceW` query fails (for example, when the
/// session handle is stale after teardown).
///
/// # Example
///
/// ```no_run
/// # #[cfg(target_os = "windows")]
/// # fn main() {
/// use std::sync::Arc;
/// use std::sync::atomic::{AtomicU64, Ordering};
/// use one_collect::etw::{EtwSession, query_stats};
///
/// let mut session = EtwSession::new();
/// let handle_slot = Arc::new(AtomicU64::new(0));
///
/// {
///     let handle_slot = handle_slot.clone();
///     session.add_started_callback(move |ctx| {
///         // Release-store publishes the handle to other threads.
///         handle_slot.store(ctx.handle(), Ordering::Release);
///     });
/// }
///
/// // Start `parse_until` or `parse_for_duration` on your desired cadence,
/// // then poll from any thread/task and compute deltas between polls.
/// let handle = handle_slot.load(Ordering::Acquire);
/// if handle != 0 {
///     if let Ok(stats) = query_stats(handle) {
///         let _ = stats.events_lost;
///     }
/// }
/// # }
/// # #[cfg(not(target_os = "windows"))]
/// # fn main() {}
/// ```
pub fn query_stats(handle: u64) -> anyhow::Result<SessionStats> {
    if handle == 0 {
        anyhow::bail!(
            "query_stats called with an invalid (zero) session handle; \
             capture a live handle from SessionCallbackContext::handle first");
    }

    abi::query_stats(handle)
}

#[derive(Default)]
pub struct AncillaryData {
    event: Option<*const EVENT_RECORD>,
}

impl AncillaryData {
    pub fn cpu(&self) -> u32 {
        match self.event {
            Some(event) => {
                unsafe { (*event).processor_index() as u32 }
            },
            None => { 0 },
        }
    }

    pub fn pid(&self) -> u32 {
        match self.event {
            Some(event) => {
                unsafe { (*event).EventHeader.ProcessId }
            },
            None => { 0 },
        }
    }

    pub fn tid(&self) -> u32 {
        match self.event {
            Some(event) => {
                unsafe { (*event).EventHeader.ThreadId }
            },
            None => { 0 },
        }
    }

    /// Returns a borrow of the current `EVENT_RECORD`, or `None` if no
    /// event is currently being processed.  The borrow is valid for the
    /// duration of the ETW callback (same as `&self`).
    pub fn record(&self) -> Option<&EVENT_RECORD> {
        self.event.map(|p| unsafe { &*p })
    }

    pub fn time(&self) -> u64 {
        match self.event {
            Some(event) => {
                unsafe { (*event).EventHeader.TimeStamp as u64 }
            },
            None => { 0 },
        }
    }

    pub fn provider(&self) -> Guid {
        match self.event {
            Some(event) => {
                unsafe { (*event).provider_guid() }
            },
            None => { Guid::default() },
        }
    }

    pub fn activity(&self) -> Guid {
        match self.event {
            Some(event) => {
                unsafe { (*event).activity_guid() }
            },
            None => { Guid::default() },
        }
    }

    pub fn related_activity(&self) -> Option<Guid> {
        if let Some(ext) = self.find_ext(
            abi::EVENT_HEADER_EXT_TYPE_RELATED_ACTIVITYID) {
            unsafe {
                if (*ext).DataSize == 16 {
                    return Some(*((*ext).DataPtr as *const Guid));
                }
            }
        }

        None
    }

    /// Returns the raw payload of the current event's
    /// `EVENT_HEADER_EXT_TYPE_CONTAINER_ID` extended data item, or `None`
    /// when the item is absent or empty.
    ///
    /// Windows adds the item to events from process-isolated containers when
    /// the provider is enabled with [`PROPERTY_SOURCE_CONTAINER_TRACKING`].
    /// The payload format is undocumented (Windows Server 2025 sends an
    /// uppercase GUID string without a trailing NUL), so it is returned as
    /// opaque bytes. The borrow is valid for the duration of the ETW callback
    /// (same as `&self`).
    pub fn container_id(&self) -> Option<&[u8]> {
        self.record()?.extended_data_bytes(abi::EVENT_HEADER_EXT_TYPE_CONTAINER_ID as u16)
    }

    pub fn id(&self) -> u16 {
        match self.event {
            Some(event) => {
                unsafe { (*event).EventHeader.EventDescriptor.Id }
            },
            None => { 0 },
        }
    }

    pub fn op_code(&self) -> u8 {
        match self.event {
            Some(event) => {
                unsafe { (*event).EventHeader.EventDescriptor.Opcode }
            },
            None => { 0 },
        }
    }

    pub fn version(&self) -> u8 {
        match self.event {
            Some(event) => {
                unsafe { (*event).EventHeader.EventDescriptor.Version }
            },
            None => { 0 },
        }
    }

    pub fn callstack(
        &self,
        frames: &mut Vec<u64>,
        match_id: &mut u64) -> bool {
        if let Some(ext) = self.find_ext(
            abi::EVENT_HEADER_EXT_TYPE_STACK_TRACE64) {
            unsafe {
                let ext_size = (*ext).DataSize as usize;
                if ext_size < 8 {
                    return false;
                }

                let frame_count = (ext_size - 8) / 8;
                let ext_frames = (*ext).DataPtr as *const u64;
                *match_id = *ext_frames;

                /* Skip MatchId */
                let ext_frames = ext_frames.add(1);

                for i in 0..frame_count {
                    frames.push(*ext_frames.add(i));
                }

                return true;
            }
        } else if let Some(ext) = self.find_ext(
            abi::EVENT_HEADER_EXT_TYPE_STACK_TRACE32) {
            unsafe {
                let ext_size = (*ext).DataSize as usize;
                if ext_size < 8 {
                    return false;
                }

                let frame_count = (ext_size - 8) / 4;
                let ext_frames = (*ext).DataPtr as *const u64;
                *match_id = *ext_frames;

                /* Skip MatchId */
                let ext_frames = ext_frames.add(1) as *const u32;

                for i in 0..frame_count {
                    frames.push(*ext_frames.add(i) as u64);
                }

                return true;
            }
        }

        false
    }

    fn find_ext(
        &self,
        ext_type: u32) -> Option<*const EVENT_HEADER_EXTENDED_DATA_ITEM> {
        match self.event {
            Some(event) => {
                // Delegate to the centralized EventRecordExt method.
                unsafe { (*event).find_extended_data(ext_type as u16) }
            },
            None => None,
        }
    }
}

type ProviderLookup = HashMap<Guid, ProviderEvents, BuildHasherDefault<XxHash64>>;
type EventLookup = HashMap<usize, Vec<Event>, BuildHasherDefault<XxHash64>>;

struct ProviderEvents {
    use_op_id: bool,
    events: EventLookup,
    wide_events: Vec<Event>,
}

impl ProviderEvents {
    fn new() -> Self {
        Self {
            use_op_id: false,
            events: HashMap::default(),
            wide_events: Vec::new(),
        }
    }

    fn use_op_id(&self) -> bool { self.use_op_id }

    fn use_op_id_mut(&mut self) -> &mut bool { &mut self.use_op_id }

    fn get_events_mut(
        &mut self,
        id: usize) -> &mut Vec<Event> {
        self.events.entry(id).or_insert_with(Vec::new)
    }

    fn get_events_mut_if_exist(
        &mut self,
        id: usize) -> Option<&mut Vec<Event>> {
        self.events.get_mut(&id)
    }

    fn wide_events_mut(&mut self) -> &mut Vec<Event> { &mut self.wide_events }
}

#[derive(Default)]
struct ConsumerFailure {
    failed: Mutex<bool>,
    wake: Condvar,
}

impl ConsumerFailure {
    fn is_set(&self) -> bool {
        *self.failed.lock().unwrap()
    }

    fn signal(&self) {
        *self.failed.lock().unwrap() = true;
        self.wake.notify_one();
    }

    fn wait(&self, timeout: Duration) -> bool {
        let failed = self.failed.lock().unwrap();
        let (failed, _) = self.wake.wait_timeout_while(failed, timeout, |failed| !*failed).unwrap();
        *failed
    }
}

pub struct SessionCallbackContext {
    handle: u64,
    id: u64,
    consumer_failed: Arc<ConsumerFailure>,
}

impl SessionCallbackContext {
    fn new(
        handle: u64,
        id: u64,
        consumer_failed: Arc<ConsumerFailure>) -> Self {
        SessionCallbackContext {
            handle,
            id,
            consumer_failed,
        }
    }

    pub(crate) fn wait_for_consumer_failure(&self, timeout: Duration) -> bool {
        self.consumer_failed.wait(timeout)
    }

    fn run_unless_cancelled(&self, callbacks: Option<Vec<SendClosure>>) {
        for callback in callbacks.into_iter().flatten() {
            if self.consumer_failed.is_set() {
                break;
            }
            callback(self);
        }
    }

    /// The raw ETW session handle for this callback's session.
    ///
    /// Valid for the duration of the session (from the `started`
    /// callback until the session is stopped/torn down). Capturing this
    /// value lets other threads poll the session via [`query_stats`];
    /// the handle becomes stale after teardown, at which point queries
    /// fail rather than return stale data.
    pub fn handle(&self) -> u64 { 
        self.handle
    }

    pub fn id(&self) -> u64 { self.id }

    pub fn flush_trace(&self) {
        abi::flush_trace(self.handle);
    }
}

type SendClosure = Box<dyn Fn(&SessionCallbackContext) + Send + 'static>;
type NoSendClosure = Box<dyn Fn(&SessionCallbackContext) + 'static>;
type StatsClosure = Box<dyn Fn(&SessionStats) + 'static>;
type SessionClosure = Box<dyn Fn(&mut EtwSession) -> anyhow::Result<()> + 'static>;

/// An ETW collection session.
///
/// # Permissions
///
/// User-mode TraceLogging and registered manifest providers use an ordinary
/// real-time session by default, without enabling token privileges. Windows
/// still requires session-control and provider permissions: Performance Log
/// Users membership is a non-admin option for ordinary sessions, subject to
/// session and provider ACLs.
///
/// Built-in system kernel event helpers, known System Provider GUIDs, and
/// classic kernel stack capture automatically select system-logger mode and
/// request `SeSystemProfilePrivilege`. Mixed user/kernel sessions retain
/// system-logger mode. For other providers that require that mode, call
/// [`Self::requires_system_logger`]. Changing the CPU sampling interval with
/// [`Self::requires_profile_interval`] also requests `SeSystemProfilePrivilege`.
///
/// `SeDebugPrivilege` is not requested. The session does not elevate the
/// process or grant privileges; required privileges must already be assigned
/// to the process token. Privilege-enablement and session-start failures are
/// returned by [`Self::parse_until`] and [`Self::parse_for_duration`].
pub struct EtwSession {
    enabled: HashMap<Guid, TraceEnable>,
    providers: ProviderLookup,
    kernel_callstacks: Vec<CLASSIC_EVENT_ID>,

    /* Config */
    cpu_buf_kb: u32,
    target_pids: Option<Vec<i32>>,
    target_cpus: Option<HashSet<u16>>,

    /* Callbacks */
    event_error_callback: Option<Box<dyn Fn(&Event, &anyhow::Error)>>,
    built_callbacks: Option<Vec<SessionClosure>>,
    starting_callbacks: Option<Vec<SendClosure>>,
    started_callbacks: Option<Vec<SendClosure>>,
    stopping_callbacks: Option<Vec<SendClosure>>,
    rundown_callbacks: Option<Vec<SendClosure>>,
    stopped_callbacks: Option<Vec<NoSendClosure>>,
    completed_callbacks: Option<Vec<StatsClosure>>,

    /* Ancillary data */
    ancillary: Writable<AncillaryData>,

    /* Flags */
    system_logger: bool,
    profile_interval: Option<u32>,
}

const SYSTEM_PROCESS_PROVIDER: Guid = Guid::from_u128(0x151f55dc_467d_471f_83b5_5f889d46ff66);
const REAL_SYSTEM_PROCESS_PROVIDER: Guid = Guid::from_u128(0x3d6fa8d0_fe05_11d0_9dda_00c04fd7ba7c);
const REAL_SYSTEM_IMAGE_PROVIDER: Guid = Guid::from_u128(0x2cb15d1d_5fc1_11d2_abe1_00a0c911f518);

const SYSTEM_PROCESS_KW_GENERAL: u64 = 1u64;
const SYSTEM_PROCESS_KW_LOADER: u64 = 4096u64;

const SYSTEM_PROFILE_PROVIDER: Guid = Guid::from_u128(0xbfeb0324_1cee_496f_a409_2ac2b48a6322);
const REAL_SYSTEM_PROFILE_PROVIDER: Guid = Guid::from_u128(0xce1dbfb4_137e_4da6_87b0_3f59aa102cbc);

const SYSTEM_PROFILE_KW_GENERAL: u64 = 1u64;

const SYSTEM_INTERRUPT_PROVIDER: Guid = Guid::from_u128(0xd4bbee17_b545_4888_858b_744169015b25);
const REAL_SYSTEM_INTERRUPT_PROVIDER: Guid = Guid::from_u128(0xce1dbfb4_137e_4da6_87b0_3f59aa102cbc);

const SYSTEM_INTERRUPT_KW_DPC: u64 = 4u64;

const REAL_SYSTEM_CALLSTACK_PROVIDER: Guid = Guid::from_u128(0xdef2fe46_7bd6_4b80_bd94_f57fe20d0ce3);

const SYSTEM_SCHEDULER_PROVIDER: Guid = Guid::from_u128(0x599a2a76_4d91_4910_9ac7_7d33f2e97a6c);
const REAL_SYSTEM_THREAD_PROVIDER: Guid = Guid::from_u128(0x3d6fa8d1_fe05_11d0_9dda_00c04fd7ba7c);

const SYSTEM_SCHEDULER_KW_DISPATCHER: u64 = 2u64;
const SYSTEM_SCHEDULER_KW_CONTEXT_SWITCH: u64 = 512u64;

const SYSTEM_MEMORY_PROVIDER: Guid = Guid::from_u128(0x82958ca9_b6cd_47f8_a3a8_03ae85a4bc24);
const REAL_SYSTEM_PAGE_FAULT_PROVIDER: Guid = Guid::from_u128(0x3d6fa8d3_fe05_11d0_9dda_00c04fd7ba7c);

const SYSTEM_MEMORY_KW_HARD_FAULTS: u64 = 2u64;
const SYSTEM_MEMORY_KW_ALL_FAULTS: u64 = 4u64;

impl EtwSession {
    pub fn new() -> Self {
        Self {
            enabled: HashMap::default(),
            providers: HashMap::default(),
            kernel_callstacks: Vec::new(),

            /* Config */
            cpu_buf_kb: 64,
            target_pids: None,
            target_cpus: None,

            /* Callbacks */
            event_error_callback: None,
            built_callbacks: Some(Vec::new()),
            starting_callbacks: Some(Vec::new()),
            started_callbacks: Some(Vec::new()),
            stopping_callbacks: Some(Vec::new()),
            rundown_callbacks: Some(Vec::new()),
            stopped_callbacks: Some(Vec::new()),
            completed_callbacks: Some(Vec::new()),

            /* Ancillary data */
            ancillary: Writable::new(AncillaryData::default()),

            /* Flags */
            system_logger: false,
            profile_interval: None,
        }
    }

    pub fn with_target_pid(
        mut self,
        pid: i32) -> Self {
        if let Some(ref mut pids) = self.target_pids {
            pids.push(pid);
        } else {
            let mut pids = Vec::new();
            pids.push(pid);

            self.target_pids = Some(pids);
        }

        self
    }

    pub fn with_target_cpu(
        mut self,
        cpu: u16) -> Self {
        let mut target_cpus = self.target_cpus.unwrap_or_default();

        target_cpus.insert(cpu);

        self.target_cpus = Some(target_cpus);

        self
    }

    pub fn with_per_cpu_buffer_bytes(
        mut self,
        bytes: usize) -> Self {
        self.cpu_buf_kb = (bytes / 1024) as u32;
        self
    }

    pub fn needs_kernel_callstacks(&self) -> bool {
        !self.kernel_callstacks.is_empty()
    }

    pub fn set_event_error_callback(
        &mut self,
        callback: impl Fn(&Event, &anyhow::Error) + 'static) {
        self.event_error_callback = Some(Box::new(callback));
    }

    pub fn add_built_callback(
        &mut self,
        callback: impl Fn(&mut EtwSession) -> anyhow::Result<()> + 'static) {
        if let Some(callbacks) = self.built_callbacks.as_mut() {
            callbacks.push(Box::new(callback));
        }
    }

    pub fn add_starting_callback(
        &mut self,
        callback: impl Fn(&SessionCallbackContext) + Send + 'static) {
        if let Some(callbacks) = self.starting_callbacks.as_mut() {
            callbacks.push(Box::new(callback));
        }
    }

    pub fn add_started_callback(
        &mut self,
        callback: impl Fn(&SessionCallbackContext) + Send + 'static) {
        if let Some(callbacks) = self.started_callbacks.as_mut() {
            callbacks.push(Box::new(callback));
        }
    }

    pub fn add_rundown_callback(
        &mut self,
        callback: impl Fn(&SessionCallbackContext) + Send + 'static) {
        if let Some(callbacks) = self.rundown_callbacks.as_mut() {
            callbacks.push(Box::new(callback));
        }
    }

    pub fn add_stopping_callback(
        &mut self,
        callback: impl Fn(&SessionCallbackContext) + Send + 'static) {
        if let Some(callbacks) = self.stopping_callbacks.as_mut() {
            callbacks.push(Box::new(callback));
        }
    }

    /// Runs on the consumer thread once event processing ends. On consumer
    /// failure this may run before controller-side stopping hooks finish.
    pub fn add_stopped_callback(
        &mut self,
        callback: impl Fn(&SessionCallbackContext) + 'static) {
        if let Some(callbacks) = self.stopped_callbacks.as_mut() {
            callbacks.push(Box::new(callback));
        }
    }

    /// Adds a callback that receives the counters returned by the successful
    /// `EVENT_TRACE_CONTROL_STOP` operation.
    ///
    /// These callbacks run only after event processing has completed and the
    /// control thread has stopped the session. This makes the counters final,
    /// including any loss recorded during rundown and shutdown.
    pub fn add_completed_callback(
        &mut self,
        callback: impl Fn(&SessionStats) + 'static) {
        if let Some(callbacks) = self.completed_callbacks.as_mut() {
            callbacks.push(Box::new(callback));
        }
    }

    /// Set the CPU sampling interval in milliseconds.
    /// This requests the system-profile privilege when collection starts,
    /// without requiring system-logger mode.
    pub fn requires_profile_interval(
        &mut self,
        interval_ms: u32) {
        self.profile_interval = Some(interval_ms);
    }

    /// Require a system logger and the system-profile privilege.
    /// Built-in kernel helpers and known System Provider GUIDs select this
    /// automatically. Use this for other providers that require system-logger
    /// mode.
    pub fn requires_system_logger(&mut self) {
        self.system_logger = true;
    }

    fn required_privileges(&self) -> &'static [&'static str] {
        if self.system_logger || self.profile_interval.is_some() {
            &["SeSystemProfilePrivilege"]
        } else {
            &[]
        }
    }

    pub fn enable_provider(
        &mut self,
        provider: Guid) -> &mut TraceEnable {
        if abi::is_system_provider(provider) {
            self.requires_system_logger();
        }
        self.enabled
            .entry(provider)
            .or_insert_with(|| TraceEnable::new(provider))
    }

    pub fn enable_provider_for(
        &mut self,
        event: &Event) -> &mut TraceEnable {
        self.enable_provider(*event.extension().provider())
    }

    fn provider_events_mut(
        &mut self,
        provider: Guid,
        lookup_provider: Option<Guid>,
        ensure_provider: impl FnOnce(&mut TraceEnable),
        id: usize,
        callstacks: bool) -> &mut Vec<Event> {
        if provider != EMPTY_PROVIDER {
            let enabler = self.enable_provider(provider);

            enabler.add_event(id as u16, callstacks);

            ensure_provider(enabler);
        }

        let mut use_op_id = false;

        let provider = match lookup_provider {
            Some(alt_provider) => {
                use_op_id = true;
                alt_provider
            },
            None => { provider },
        };

        let events = self
            .providers
            .entry(provider)
            .or_insert_with(|| ProviderEvents::new());

        *events.use_op_id_mut() = use_op_id;

        events.get_events_mut(id)
    }

    pub fn add_event(
        &mut self,
        mut event: Event,
        properties: Option<u32>) {
        let provider = *event.extension().provider();
        let lookup_provider = event.extension_mut().lookup_provider_mut().take();

        /* Swap lookup provider to actual provider before adding */
        if let Some(lookup_provider) = lookup_provider {
            *event.extension_mut().provider_mut() = lookup_provider;
        }

        let level = event.extension().level();
        let keyword = event.extension().keyword();

        self.add_complex_event(
            provider,
            |provider| {
                provider.ensure_level(level);
                provider.ensure_keyword(keyword);

                if let Some(properties) = properties {
                    provider.ensure_property(properties);
                }
            },
            event);
    }

    pub fn add_rundown_event(
        &mut self,
        event: Event,
        properties: Option<u32>) {
        let provider = *event.extension().provider();
        let level = event.extension().level();
        let keyword = event.extension().keyword();

        self.add_complex_event(
            provider,
            |provider| {
                provider.ensure_rundown();
                provider.ensure_level(level);
                provider.ensure_keyword(keyword);

                if let Some(properties) = properties {
                    provider.ensure_property(properties);
                }
            },
            event);
    }

    pub fn add_complex_event(
        &mut self,
        provider: Guid,
        ensure_provider: impl FnOnce(&mut TraceEnable),
        event: Event) {
        let mut lookup_provider = None;
        let actual_provider = *event.extension().provider();

        if provider != actual_provider {
            lookup_provider = Some(actual_provider);
        }

        let callstacks = !event.has_no_callstack_flag();

        if event.has_id_wild_card_flag() {
            if provider != EMPTY_PROVIDER {
                let enabler = self.enable_provider(provider);

                ensure_provider(enabler);

                let events = self
                    .providers
                    .entry(provider)
                    .or_insert_with(|| ProviderEvents::new());

                events.wide_events_mut().push(event);
            }
        } else {
            let events = self.provider_events_mut(
                provider,
                lookup_provider,
                ensure_provider,
                event.id(),
                callstacks);

            events.push(event);
        }
    }

    pub fn add_kernel_callstack(
        &mut self,
        provider: Guid,
        id: usize) {
        /* Avoid garbage */
        if id > 255 {
            return;
        }

        self.requires_system_logger();

        let id = id as u8;

        /* Bail if already enabled */
        for event in &self.kernel_callstacks {
            if event.EventGuid == provider &&
                event.Type == id {
                return;
            }
        }

        self.kernel_callstacks.push(
            CLASSIC_EVENT_ID::new(
                provider,
                id as u8));
    }

    fn enable_singleton_event(
        &mut self,
        provider: Guid,
        lookup_provider: Option<Guid>,
        ensure_provider: impl FnOnce(&mut TraceEnable),
        id: usize,
        default_event: impl FnOnce(usize) -> Event) -> &mut Event {
        let events = self.provider_events_mut(
            provider,
            lookup_provider,
            ensure_provider,
            id,
            false);

        if events.is_empty() {
            events.push(default_event(id));
        }

        &mut events[0]
    }

    pub fn comm_start_event(&mut self) -> &mut Event {
        self.requires_system_logger();

        self.enable_singleton_event(
            SYSTEM_PROCESS_PROVIDER,
            Some(REAL_SYSTEM_PROCESS_PROVIDER),
            |provider| {
                provider.ensure_no_filtering();
                provider.ensure_capture_environment();
                provider.ensure_keyword(SYSTEM_PROCESS_KW_GENERAL);
            },
            1,
            |id| events::comm(id, "Process::Start"))
    }

    pub fn comm_end_event(&mut self) -> &mut Event {
        self.requires_system_logger();

        self.enable_singleton_event(
            SYSTEM_PROCESS_PROVIDER,
            Some(REAL_SYSTEM_PROCESS_PROVIDER),
            |provider| {
                provider.ensure_no_filtering();
                provider.ensure_capture_environment();
                provider.ensure_keyword(SYSTEM_PROCESS_KW_GENERAL);
            },
            2,
            |id| events::comm(id, "Process::End"))
    }

    pub fn comm_start_capture_event(&mut self) -> &mut Event {
        self.requires_system_logger();

        self.enable_singleton_event(
            SYSTEM_PROCESS_PROVIDER,
            Some(REAL_SYSTEM_PROCESS_PROVIDER),
            |provider| {
                provider.ensure_no_filtering();
                provider.ensure_capture_environment();
                provider.ensure_keyword(SYSTEM_PROCESS_KW_GENERAL);
            },
            3,
            |id| events::comm(id, "Process::DCStart"))
    }

    pub fn comm_end_capture_event(&mut self) -> &mut Event {
        self.requires_system_logger();

        self.enable_singleton_event(
            SYSTEM_PROCESS_PROVIDER,
            Some(REAL_SYSTEM_PROCESS_PROVIDER),
            |provider| {
                provider.ensure_no_filtering();
                provider.ensure_capture_environment();
                provider.ensure_keyword(SYSTEM_PROCESS_KW_GENERAL);
            },
            4,
            |id| events::comm(id, "Process::DCEnd"))
    }

    pub fn mmap_load_event(&mut self) -> &mut Event {
        self.requires_system_logger();

        self.enable_singleton_event(
            SYSTEM_PROCESS_PROVIDER,
            Some(REAL_SYSTEM_IMAGE_PROVIDER),
            |provider| {
                provider.ensure_no_filtering();
                provider.ensure_capture_environment();
                provider.ensure_keyword(SYSTEM_PROCESS_KW_LOADER);
            },
            10,
            |id| events::mmap(id, "ImageLoad::Load"))
    }

    pub fn mmap_unload_event(&mut self) -> &mut Event {
        self.requires_system_logger();

        self.enable_singleton_event(
            SYSTEM_PROCESS_PROVIDER,
            Some(REAL_SYSTEM_IMAGE_PROVIDER),
            |provider| {
                provider.ensure_no_filtering();
                provider.ensure_capture_environment();
                provider.ensure_keyword(SYSTEM_PROCESS_KW_LOADER);
            },
            2,
            |id| events::mmap(id, "ImageLoad::Unload"))
    }

    pub fn mmap_load_capture_start_event(&mut self) -> &mut Event {
        self.requires_system_logger();

        self.enable_singleton_event(
            SYSTEM_PROCESS_PROVIDER,
            Some(REAL_SYSTEM_IMAGE_PROVIDER),
            |provider| {
                provider.ensure_no_filtering();
                provider.ensure_capture_environment();
                provider.ensure_keyword(SYSTEM_PROCESS_KW_LOADER);
            },
            3,
            |id| events::mmap(id, "ImageLoad::DCStart"))
    }

    pub fn mmap_load_capture_end_event(&mut self) -> &mut Event {
        self.requires_system_logger();

        self.enable_singleton_event(
            SYSTEM_PROCESS_PROVIDER,
            Some(REAL_SYSTEM_IMAGE_PROVIDER),
            |provider| {
                provider.ensure_no_filtering();
                provider.ensure_capture_environment();
                provider.ensure_keyword(SYSTEM_PROCESS_KW_LOADER);
            },
            4,
            |id| events::mmap(id, "ImageLoad::DCEnd"))
    }

    pub fn profile_cpu_event(
        &mut self,
        properties: Option<u32>) -> &mut Event {
        self.requires_system_logger();

        if let Some(properties) = properties {
            if properties & PROPERTY_STACK_TRACE != 0 {
                self.add_kernel_callstack(
                    REAL_SYSTEM_PROFILE_PROVIDER,
                    46);
            }
        }

        self.enable_singleton_event(
            SYSTEM_PROFILE_PROVIDER,
            Some(REAL_SYSTEM_PROFILE_PROVIDER),
            |provider| {
                provider.ensure_no_filtering();
                provider.ensure_keyword(SYSTEM_PROFILE_KW_GENERAL);
            },
            46,
            |id| events::sample_profile(id, "Profile::SampleProfile"))
    }

    pub fn ready_thread_event(
        &mut self,
        properties: Option<u32>) -> &mut Event {
        self.requires_system_logger();

        if let Some(properties) = properties {
            if properties & PROPERTY_STACK_TRACE != 0 {
                self.add_kernel_callstack(
                    REAL_SYSTEM_THREAD_PROVIDER,
                    50);
            }
        }

        self.enable_singleton_event(
            SYSTEM_SCHEDULER_PROVIDER,
            Some(REAL_SYSTEM_THREAD_PROVIDER),
            |provider| {
                provider.ensure_no_filtering();
                provider.ensure_keyword(SYSTEM_SCHEDULER_KW_DISPATCHER);
            },
            50,
            |id| events::ready_thread(id, "Thread::Ready"))
    }

    pub fn hard_page_fault_event(
        &mut self,
        properties: Option<u32>) -> &mut Event {
        self.requires_system_logger();

        if let Some(properties) = properties {
            if properties & PROPERTY_STACK_TRACE != 0 {
                self.add_kernel_callstack(
                    REAL_SYSTEM_PAGE_FAULT_PROVIDER,
                    32);
            }
        }

        self.enable_singleton_event(
            SYSTEM_MEMORY_PROVIDER,
            Some(REAL_SYSTEM_PAGE_FAULT_PROVIDER),
            |provider| {
                provider.ensure_no_filtering();
                provider.ensure_keyword(SYSTEM_MEMORY_KW_HARD_FAULTS);
            },
            32,
            |id| events::hard_page_fault(id, "Memory::HardPageFault"))
    }

    pub fn soft_page_fault_events<'a>(
        &'a mut self,
        properties: Option<u32>,
        mut closure: impl FnMut(&mut Event)) {
        self.requires_system_logger();

        if let Some(properties) = properties {
            if properties & PROPERTY_STACK_TRACE != 0 {
                self.add_kernel_callstack(
                    REAL_SYSTEM_PAGE_FAULT_PROVIDER,
                    10);

                self.add_kernel_callstack(
                    REAL_SYSTEM_PAGE_FAULT_PROVIDER,
                    11);

                self.add_kernel_callstack(
                    REAL_SYSTEM_PAGE_FAULT_PROVIDER,
                    12);

                self.add_kernel_callstack(
                    REAL_SYSTEM_PAGE_FAULT_PROVIDER,
                    13);
            }
        }

        closure(self.enable_singleton_event(
            SYSTEM_MEMORY_PROVIDER,
            Some(REAL_SYSTEM_PAGE_FAULT_PROVIDER),
            |provider| {
                provider.ensure_no_filtering();
                provider.ensure_keyword(SYSTEM_MEMORY_KW_ALL_FAULTS);
            },
            10,
            |id| events::soft_page_fault(id, "Memory::TransitionFault")));

        closure(self.enable_singleton_event(
            SYSTEM_MEMORY_PROVIDER,
            Some(REAL_SYSTEM_PAGE_FAULT_PROVIDER),
            |provider| {
                provider.ensure_no_filtering();
                provider.ensure_keyword(SYSTEM_MEMORY_KW_ALL_FAULTS);
            },
            11,
            |id| events::soft_page_fault(id, "Memory::DemandZeroFault")));

        closure(self.enable_singleton_event(
            SYSTEM_MEMORY_PROVIDER,
            Some(REAL_SYSTEM_PAGE_FAULT_PROVIDER),
            |provider| {
                provider.ensure_no_filtering();
                provider.ensure_keyword(SYSTEM_MEMORY_KW_ALL_FAULTS);
            },
            12,
            |id| events::soft_page_fault(id, "Memory::CopyOnWriteFault")));

        closure(self.enable_singleton_event(
            SYSTEM_MEMORY_PROVIDER,
            Some(REAL_SYSTEM_PAGE_FAULT_PROVIDER),
            |provider| {
                provider.ensure_no_filtering();
                provider.ensure_keyword(SYSTEM_MEMORY_KW_ALL_FAULTS);
            },
            13,
            |id| events::soft_page_fault(id, "Memory::GuardPageFault")));
    }

    pub fn cswitch_event(
        &mut self,
        properties: Option<u32>) -> &mut Event {
        self.requires_system_logger();

        if let Some(properties) = properties {
            if properties & PROPERTY_STACK_TRACE != 0 {
                self.add_kernel_callstack(
                    REAL_SYSTEM_THREAD_PROVIDER,
                    36);
            }
        }

        self.enable_singleton_event(
            SYSTEM_SCHEDULER_PROVIDER,
            Some(REAL_SYSTEM_THREAD_PROVIDER),
            |provider| {
                provider.ensure_no_filtering();
                provider.ensure_keyword(SYSTEM_SCHEDULER_KW_CONTEXT_SWITCH);
            },
            36,
            |id| events::cswitch(id, "Thread::CSwitch"))
    }

    pub fn callstack_event(&mut self) -> &mut Event {
        self.requires_system_logger();

        self.enable_singleton_event(
            EMPTY_PROVIDER,
            Some(REAL_SYSTEM_CALLSTACK_PROVIDER),
            |_provider| { },
            32,
            |id| events::callstack(id, "Kernel::Callstack"))
    }

    pub fn dpc_event(&mut self) -> &mut Event {
        self.requires_system_logger();

        self.enable_singleton_event(
            SYSTEM_INTERRUPT_PROVIDER,
            Some(REAL_SYSTEM_INTERRUPT_PROVIDER),
            |provider| {
                provider.ensure_no_filtering();
                provider.ensure_keyword(SYSTEM_INTERRUPT_KW_DPC);
            },
            68,
            |id| events::dpc(id, "Profile::DPC"))
    }

    pub fn threaded_dpc_event(&mut self) -> &mut Event {
        self.requires_system_logger();

        self.enable_singleton_event(
            SYSTEM_INTERRUPT_PROVIDER,
            Some(REAL_SYSTEM_INTERRUPT_PROVIDER),
            |provider| {
                provider.ensure_no_filtering();
                provider.ensure_keyword(SYSTEM_INTERRUPT_KW_DPC);
            },
            66,
            |id| events::dpc(id, "Profile::ThreadDPC"))
    }

    pub fn timer_dpc_event(&mut self) -> &mut Event {
        self.requires_system_logger();

        self.enable_singleton_event(
            SYSTEM_INTERRUPT_PROVIDER,
            Some(REAL_SYSTEM_INTERRUPT_PROVIDER),
            |provider| {
                provider.ensure_no_filtering();
                provider.ensure_keyword(SYSTEM_INTERRUPT_KW_DPC);
            },
            69,
            |id| events::dpc(id, "Profile::TimerDPC"))
    }

    pub fn ancillary_data(&self) -> ReadOnly<AncillaryData> {
        self.ancillary.read_only()
    }

    pub fn capture_environment(&mut self) {
        /* Placeholder */
    }

    pub fn parse_for_duration(
        self,
        name: &str,
        duration: std::time::Duration) -> anyhow::Result<()> {
        let now = std::time::Instant::now();

        self.parse_until(
            name,
            move || { now.elapsed() >= duration })
    }

    /// If the consumer fails, stop and join the controller before returning the
    /// consumer error. Stopped hooks run before the join so they can unblock an
    /// in-flight callback. Once the controller observes cancellation, it skips
    /// remaining startup and rundown work but still runs stopping hooks.
    /// Callbacks already dispatched must return.
    pub fn parse_until(
        mut self,
        name: &str,
        until: impl Fn() -> bool + Send + 'static) -> anyhow::Result<()> {
        /* Run self mutating callbacks for on-demand dynamic hooks */
        if let Some(callbacks) = self.built_callbacks.take() {
            for callback in callbacks {
                callback(&mut self)?;
            }
        }

        let mut session = TraceSession::new(
            name.into(),
            self.cpu_buf_kb,
            self.system_logger);

        for privilege in self.required_privileges() {
            session.enable_privilege(privilege)?;
        }

        if let Some(interval) = self.profile_interval {
            session.set_profile_interval(interval)?;
        }

        session.start()?;

        self.process_session(&session, until, |parse| session.process(parse))
    }

    fn process_session(
        mut self,
        session: &TraceSession,
        until: impl Fn() -> bool + Send + 'static,
        consume: impl FnOnce(Box<dyn FnMut(&EVENT_RECORD)>) -> anyhow::Result<()>) -> anyhow::Result<()> {
        let handle = session.handle();
        let session_id = session.id();

        if !self.kernel_callstacks.is_empty() {
            session.enable_kernel_callstacks(&self.kernel_callstacks)?;
        }

        let target_pids = self.target_pids.take();
        let target_cpus = self.target_cpus.take();
        let enabled = self.enabled;
        let mut events = self.providers;

        let starting_callbacks = self.starting_callbacks.take();
        let started_callbacks = self.started_callbacks.take();
        let rundown_callbacks = self.rundown_callbacks.take();
        let stopping_callbacks = self.stopping_callbacks.take();

        let mut pid_lookup = HashSet::new();

        if let Some(target_pids) = &target_pids {
            for pid in target_pids {
                pid_lookup.insert(*pid);
            }
        }

        let consumer_failed = Arc::new(ConsumerFailure::default());
        let cancelled = consumer_failed.clone();
        let thread = thread::spawn(move || -> anyhow::Result<SessionStats> {
            let context = SessionCallbackContext::new(handle, session_id, cancelled);

            /* Enable capture environments first */
            for enable in enabled.values() {
                if enable.needs_capture_environment() {
                    if context.consumer_failed.is_set() {
                        break;
                    }
                    if let Err(err) = enable.enable(handle, &target_pids) {
                        let _ = TraceSession::remote_stop(handle);
                        return Err(err);
                    }
                }
            }

            /* Run starting hooks */
            context.run_unless_cancelled(starting_callbacks);

            /* Enable non-capture environments next */
            for enable in enabled.values() {
                if !enable.needs_capture_environment() &&
                   !enable.needs_rundown() {
                    if context.consumer_failed.is_set() {
                        break;
                    }
                    if let Err(err) = enable.enable(handle, &target_pids) {
                        let _ = TraceSession::remote_stop(handle);
                        return Err(err);
                    }
                }
            }

            /* Run started hooks */
            context.run_unless_cancelled(started_callbacks);

            /* Run until told to stop */
            let quantum = std::time::Duration::from_millis(15);

            while !context.consumer_failed.is_set() && !until() {
                std::thread::sleep(quantum);
            }

            /* Run stopping hooks */
            if let Some(callbacks) = stopping_callbacks {
                for callback in callbacks {
                    callback(&context);
                }
            }

            // Rundown callbacks may wait for events that can no longer be delivered.
            if context.consumer_failed.is_set() {
                return TraceSession::remote_stop(handle);
            }

            /* Enable rundown providers first */
            for enable in enabled.values() {
                if enable.needs_rundown() {
                    let _ = enable.enable(handle, &target_pids);
                }
            }

            /* Disable non-rundown providers last */
            for enable in enabled.values() {
                if !enable.needs_rundown() {
                    let _ = enable.disable(handle);
                }
            }

            /* Run rundown hooks */
            context.run_unless_cancelled(rundown_callbacks);

            TraceSession::remote_stop(handle)
        });

        let ancillary = self.ancillary.clone();
        let error_callback = self.event_error_callback.take();
        let mut errors = Vec::new();
        let has_pid_filter = !pid_lookup.is_empty();
        let has_cpu_filter = target_cpus.is_some();

        let result = consume(Box::new(move |event| {
            let cpu_index = event.processor_index();

            /* Find events by provider ID */
            if let Some(provider_events) = events.get_mut(&event.provider_guid()) {
                /* Determine which ID for lookup */
                let id: usize = match provider_events.use_op_id() {
                    true => { event.EventHeader.EventDescriptor.Opcode.into() },
                    false => { event.EventHeader.EventDescriptor.Id.into() },
                };

                let slice = event.user_data_slice();

                let mut process_event = |event: &mut Event| {
                    errors.clear();

                    if has_pid_filter {
                        /*
                         * Skip PID events via soft_pid filters:
                         * Legacy Kernel ETW events do not have a stable
                         * pid field. Events can register a software pid
                         * reader to allow for this. These read the pid
                         * from the actual event data vs the ancillary data.
                         */
                        if let Some(pid) = event.soft_pid(slice) {
                            /* If we have a legacy PID, filter it */
                            if pid != 0 && !pid_lookup.contains(&pid) {
                                /* Ignore if not in the set */
                                return;
                            }
                        }
                    }

                    if has_cpu_filter && !event.has_no_cpu_mask_flag() {
                        /* Skip events not on target CPUs */
                        if let Some(target_cpus) = &target_cpus {
                            if !target_cpus.contains(&cpu_index) {
                                return;
                            }
                        }
                    }

                    /* Process Event Data via Closures */
                    event.process(
                        slice,
                        slice,
                        &mut errors);

                    /* Log errors, if any */
                    for error in &errors {
                        if let Some(callback) = &error_callback {
                            callback(event, error);
                        } else {
                            eprintln!("Error: Event '{}': {}", event.name(), error);
                        }
                    }
                };

                /* Update ancillary data */
                ancillary.borrow_mut().event = Some(event);

                /* Find any registered closures for the event */
                if let Some(events) = provider_events.get_events_mut_if_exist(id) {
                    for event in events {
                        process_event(event);
                    }
                }

                for event in provider_events.wide_events_mut() {
                    process_event(event);
                }

                /* Clear ancillary data */
                ancillary.borrow_mut().event = None;
            }
        }));

        if result.is_err() {
            consumer_failed.signal();
        }

        if let Some(callbacks) = &self.stopped_callbacks {
            let context = SessionCallbackContext::new(0, session_id, consumer_failed);
            for callback in callbacks {
                callback(&context);
            }
        }

        if let Err(error) = result {
            match thread.join() {
                Ok(Ok(_)) => {},
                Ok(Err(cleanup)) => tracing::warn!(%cleanup, "ETW controller also failed during consumer shutdown"),
                Err(_) => tracing::warn!("ETW controller panicked during consumer shutdown"),
            }
            return Err(error);
        }

        /*
         * The control thread owns the stop operation and returns the final
         * properties populated by ETW. Do not run completion callbacks when
         * event processing or session stop failed; consumers rely on these
         * counters being a successful final snapshot.
         */
        let stats = thread.join().unwrap()?;

        if let Some(callbacks) = &self.completed_callbacks {
            for callback in callbacks {
                callback(&stats);
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{mpsc, Arc};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::Duration;

    #[test]
    fn consumer_failure_joins_controller_with_false_stop_predicate() {
        let (done, result) = mpsc::channel();
        let worker = thread::spawn(move || {
            let mut session = EtwSession::new();
            let (hooks, calls) = mpsc::channel();
            let stopping = hooks.clone();
            session.add_stopping_callback(move |_| stopping.send("stopping").unwrap());
            let rundown = hooks.clone();
            session.add_rundown_callback(move |_| rundown.send("rundown").unwrap());
            let stopped = hooks.clone();
            session.add_stopped_callback(move |_| stopped.send("stopped").unwrap());
            session.add_completed_callback(move |_| hooks.send("completed").unwrap());

            // No live session: the native consumer fails without needing ETW permissions.
            let name = format!("one_collect_missing_controller_test_{}", std::process::id());
            let trace = TraceSession::new(name, 64, false);
            let controller_state = Arc::new(());
            let held = controller_state.clone();
            let error = session.process_session(&trace, move || {
                let _ = &held;
                false
            }, |parse| trace.process(parse)).unwrap_err();
            let hooks = calls.try_iter().collect::<Vec<_>>();
            done.send((error, Arc::strong_count(&controller_state), hooks)).unwrap();
        });

        let (error, owners, mut hooks) = result.recv_timeout(Duration::from_secs(5))
            .expect("consumer failure must not wait for the stop predicate");
        worker.join().unwrap();
        assert_eq!(owners, 1, "the controller still owns the stop predicate");
        hooks.sort_unstable();
        assert_eq!(hooks, ["stopped", "stopping"]);
        let message = error.to_string();
        assert!(message.starts_with("OpenTraceW failed") || message.starts_with("ProcessTrace failed"),
            "expected the consumer error, got {message}");
    }

    #[test]
    fn consumer_failure_during_startup_skips_pending_hooks_but_runs_cleanup() {
        for fail_in_started in [false, true] {
            let timeout = Duration::from_secs(5);
            let (entered, hook_entered) = mpsc::channel();
            let (release, stopped) = mpsc::channel();
            let (calls, observed) = mpsc::channel();
            let mut session = EtwSession::new();
            let in_flight = move |_: &SessionCallbackContext| {
                entered.send(()).unwrap();
                stopped.recv_timeout(timeout).expect("stopped hook must release startup");
            };
            if fail_in_started {
                session.add_started_callback(in_flight);
            } else {
                session.add_starting_callback(in_flight);
                let calls = calls.clone();
                session.add_starting_callback(move |_| calls.send("starting").unwrap());
            }
            let started = calls.clone();
            session.add_started_callback(move |_| started.send("started").unwrap());
            session.add_stopped_callback(move |_| release.send(()).unwrap());
            session.add_stopping_callback(move |_| calls.send("stopping").unwrap());

            let trace = TraceSession::new("unused".into(), 64, false);
            let error = session.process_session(&trace, || false, |_| {
                hook_entered.recv_timeout(timeout).unwrap();
                anyhow::bail!("consumer failed")
            }).unwrap_err();

            assert_eq!(error.to_string(), "consumer failed");
            assert_eq!(observed.try_iter().collect::<Vec<_>>(), ["stopping"]);
        }
    }

    #[test]
    fn consumer_failure_stopped_hook_releases_in_flight_predicate() {
        let timeout = Duration::from_secs(5);
        let (entered, predicate_entered) = mpsc::channel();
        let (release, stopped) = mpsc::channel();
        let (finished, predicate_finished) = mpsc::channel();
        let mut session = EtwSession::new();
        session.add_stopped_callback(move |_| release.send(()).unwrap());

        let trace = TraceSession::new("unused".into(), 64, false);
        let error = session.process_session(&trace, move || {
            entered.send(()).unwrap();
            finished.send(stopped.recv_timeout(timeout).is_ok()).unwrap();
            true
        }, |_| {
            predicate_entered.recv_timeout(timeout).unwrap();
            anyhow::bail!("consumer failed")
        }).unwrap_err();

        assert_eq!(error.to_string(), "consumer failed");
        assert_eq!(predicate_finished.try_recv(), Ok(true));
    }

    #[test]
    fn consumer_failure_interrupts_dotnet_rundown_and_skips_remaining_hooks() {
        use crate::helpers::dotnet::{DotNetHelp, DotNetHelper, DotNetHelperWindowsExt};

        let timeout = Duration::from_secs(5);
        let (entered, rundown_entered) = mpsc::channel();
        let (finished, rundown_finished) = mpsc::channel();
        let (next, next_hook) = mpsc::channel();
        // Exercise the JIT rundown hook without enabling live CLR providers.
        let mut dotnet = EtwSession::new().with_dotnet_help(&mut DotNetHelper::new().with_jit_symbols());
        let jit_rundown = dotnet.rundown_callbacks.as_mut().unwrap().pop().unwrap();
        let mut session = EtwSession::new();
        session.add_rundown_callback(move |context| {
            entered.send(()).unwrap();
            jit_rundown(context);
            finished.send(()).unwrap();
        });
        session.add_rundown_callback(move |_| next.send(()).unwrap());
        session.add_stopped_callback(move |_| {
            rundown_finished.recv_timeout(Duration::from_secs(3))
                .expect("consumer failure must interrupt the five-second wait for the first JIT event");
        });

        let trace = TraceSession::new("unused".into(), 64, false);
        let error = session.process_session(&trace, || true, |_| {
            rundown_entered.recv_timeout(timeout).unwrap();
            anyhow::bail!("consumer failed")
        }).unwrap_err();

        assert_eq!(error.to_string(), "consumer failed");
        assert_eq!(next_hook.try_recv(), Err(mpsc::TryRecvError::Disconnected));
    }

    #[test]
    fn ordinary_providers_do_not_request_system_or_debug_capabilities() {
        let mut session = EtwSession::new();
        let mut event = Event::for_etw(
            1, "Manifest::ProcessStart".into(),
            Guid::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716),
            LEVEL_INFORMATION, 0x10);
        event.set_id_wild_card_flag();
        session.add_event(event, Some(PROPERTY_STACK_TRACE));
        assert!(!session.system_logger);
        assert!(session.kernel_callstacks.is_empty());
        assert!(session.required_privileges().is_empty());
    }

    #[test]
    fn system_providers_select_system_mode_through_generic_registration() {
        use windows_sys::Win32::System::Diagnostics::Etw::SystemRegistryProviderGuid;

        let provider = providers::win32_guid_to_guid(&SystemRegistryProviderGuid);
        let mut session = EtwSession::new();
        session.enable_provider(provider);
        assert!(session.system_logger);
        assert_eq!(session.required_privileges(), &["SeSystemProfilePrivilege"]);

        let mut session = EtwSession::new();
        let mut event = Event::for_etw(
            1, "Kernel::Registry".into(), provider, LEVEL_INFORMATION, 1);
        event.set_id_wild_card_flag();
        session.add_event(event, None);
        assert!(session.system_logger);
        assert_eq!(session.required_privileges(), &["SeSystemProfilePrivilege"]);

        let mut session = EtwSession::new();
        let mut event = Event::for_etw(
            1, "Process::Start".into(), SYSTEM_PROCESS_PROVIDER, LEVEL_INFORMATION, 1);
        *event.extension_mut().lookup_provider_mut() = Some(REAL_SYSTEM_PROCESS_PROVIDER);
        session.add_event(event, None);
        assert!(session.system_logger);
        assert_eq!(session.required_privileges(), &["SeSystemProfilePrivilege"]);
    }

    #[test]
    fn kernel_helpers_request_system_mode_without_debug_privilege() {
        let helpers: &[fn(&mut EtwSession)] = &[
            |s| { s.comm_start_event(); },
            |s| { s.comm_end_event(); },
            |s| { s.comm_start_capture_event(); },
            |s| { s.comm_end_capture_event(); },
            |s| { s.mmap_load_event(); },
            |s| { s.mmap_unload_event(); },
            |s| { s.mmap_load_capture_start_event(); },
            |s| { s.mmap_load_capture_end_event(); },
            |s| { s.profile_cpu_event(Some(PROPERTY_STACK_TRACE)); },
            |s| { s.ready_thread_event(Some(PROPERTY_STACK_TRACE)); },
            |s| { s.hard_page_fault_event(Some(PROPERTY_STACK_TRACE)); },
            |s| { s.soft_page_fault_events(Some(PROPERTY_STACK_TRACE), |_| {}); },
            |s| { s.cswitch_event(Some(PROPERTY_STACK_TRACE)); },
            |s| { s.callstack_event(); },
            |s| { s.dpc_event(); },
            |s| { s.threaded_dpc_event(); },
            |s| { s.timer_dpc_event(); },
        ];
        for helper in helpers {
            let mut session = EtwSession::new();
            helper(&mut session);
            assert!(session.system_logger);
            assert_eq!(session.required_privileges(), &["SeSystemProfilePrivilege"]);
        }
    }

    #[test]
    fn mixed_session_retains_system_mode() {
        let mut session = EtwSession::new();
        session.cswitch_event(None);
        session.add_event(Event::for_etw(
            1, "User::Event".into(), Guid::from_u128(1), LEVEL_INFORMATION, 1), None);
        assert!(session.system_logger);
        assert_eq!(session.required_privileges(), &["SeSystemProfilePrivilege"]);
    }

    #[test]
    fn direct_kernel_stacks_request_system_mode() {
        let mut session = EtwSession::new();
        session.add_kernel_callstack(REAL_SYSTEM_THREAD_PROVIDER, 36);
        assert!(session.system_logger);
        assert_eq!(session.required_privileges(), &["SeSystemProfilePrivilege"]);
        assert!(session.needs_kernel_callstacks());
    }

    #[test]
    fn explicit_system_logger_requests_only_profile_privilege() {
        let mut session = EtwSession::new();
        session.requires_system_logger();
        assert!(session.system_logger);
        assert_eq!(session.required_privileges(), &["SeSystemProfilePrivilege"]);
    }

    #[test]
    fn profile_interval_does_not_force_system_mode() {
        let mut session = EtwSession::new();
        session.requires_profile_interval(1);
        assert!(!session.system_logger);
        assert_eq!(session.required_privileges(), &["SeSystemProfilePrivilege"]);
    }

    #[test]
    fn query_stats_rejects_zero_handle() {
        // A zero handle is the never-started sentinel and must fail fast
        // without crossing the ETW ABI. Deterministic, no admin/live
        // session required, so this guards the invalid-handle contract
        // on every CI run.
        assert!(
            query_stats(0).is_err(),
            "query_stats(0) must reject the invalid (zero) handle");
    }

    fn ext_item(ext_type: u32, data: &[u8]) -> EVENT_HEADER_EXTENDED_DATA_ITEM {
        let mut item: EVENT_HEADER_EXTENDED_DATA_ITEM = unsafe { std::mem::zeroed() };
        item.ExtType = ext_type as u16;
        item.DataSize = data.len() as u16;
        item.DataPtr = data.as_ptr() as u64;
        item
    }

    fn container_id_of(items: &mut [EVENT_HEADER_EXTENDED_DATA_ITEM]) -> Option<Vec<u8>> {
        let mut record: EVENT_RECORD = unsafe { std::mem::zeroed() };
        record.ExtendedDataCount = items.len() as u16;
        record.ExtendedData = items.as_mut_ptr();
        let ancillary = AncillaryData { event: Some(&record as *const _) };
        ancillary.container_id().map(<[u8]>::to_vec)
    }

    /// Scenario: The extended data array has unrelated items (related
    /// activity ID, SID) before a container ID item, and a second container
    /// ID item after it.
    /// Guarantees: `container_id` skips unrelated items and returns the first
    /// container ID payload byte-for-byte.
    #[test]
    fn container_id_returns_first_container_id_item() {
        let id = b"EFF73D44-44E9-5C45-B432-7F67133D3923";
        let mut items = [
            ext_item(abi::EVENT_HEADER_EXT_TYPE_RELATED_ACTIVITYID, &[0xAA; 16]),
            ext_item(abi::EVENT_HEADER_EXT_TYPE_SID, &[0xBB; 28]),
            ext_item(abi::EVENT_HEADER_EXT_TYPE_CONTAINER_ID, id),
            ext_item(abi::EVENT_HEADER_EXT_TYPE_CONTAINER_ID, b"second"),
        ];
        assert_eq!(container_id_of(&mut items).as_deref(), Some(&id[..]));
    }

    /// Scenario: No event is being processed, the event has no extended
    /// data, it has only unrelated items, or its container ID item has
    /// `DataSize` 0 or a null `DataPtr`.
    /// Guarantees: `container_id` returns `None` in every case and never
    /// reads through a null pointer.
    #[test]
    fn container_id_absent_or_empty_is_none() {
        assert_eq!(AncillaryData::default().container_id(), None);
        assert_eq!(container_id_of(&mut []), None);
        assert_eq!(
            container_id_of(&mut [ext_item(abi::EVENT_HEADER_EXT_TYPE_SID, &[0; 28])]),
            None);
        assert_eq!(
            container_id_of(&mut [ext_item(abi::EVENT_HEADER_EXT_TYPE_CONTAINER_ID, b"")]),
            None);
        let mut null_data = ext_item(abi::EVENT_HEADER_EXT_TYPE_CONTAINER_ID, b"");
        null_data.DataSize = 36;
        null_data.DataPtr = 0;
        assert_eq!(container_id_of(&mut [null_data]), None);
    }

    #[ignore]
    #[test]
    fn query_stats_free_function_with_captured_handle() {
        let mut session = EtwSession::new();

        let handle_slot = Arc::new(AtomicU64::new(0));
        let query_ok = Arc::new(AtomicBool::new(false));

        {
            let handle_slot = handle_slot.clone();
            let query_ok = query_ok.clone();

            session.add_started_callback(move |ctx| {
                handle_slot.store(ctx.handle(), Ordering::SeqCst);

                let handle = handle_slot.load(Ordering::SeqCst);
                if handle != 0 && super::query_stats(handle).is_ok() {
                    query_ok.store(true, Ordering::SeqCst);
                }
            });
        }

        session
            .parse_for_duration("one_collect_query_stats_free_fn_test", Duration::from_secs(1))
            .unwrap();

        let handle = handle_slot.load(Ordering::SeqCst);
        assert!(handle != 0, "started callback did not capture a valid session handle");
        assert!(
            query_ok.load(Ordering::SeqCst),
            "free function query_stats(handle) failed while session was running"
        );
    }

    #[ignore]
    #[test]
    fn session() {
        let mut session = EtwSession::new();

        let profile_count = Writable::new(0);
        let count = profile_count.clone();

        session.profile_cpu_event(Some(PROPERTY_STACK_TRACE)).add_callback(
            move |_data| {
                *count.borrow_mut() += 1;
                Ok(())
            });

        let cswitch_count = Writable::new(0);
        let count = cswitch_count.clone();

        session.cswitch_event(None).add_callback(
            move |_data| {
                *count.borrow_mut() += 1;
                Ok(())
            });

        let ready_count = Writable::new(0);
        let count = ready_count.clone();

        session.ready_thread_event(None).add_callback(
            move |_data| {
                *count.borrow_mut() += 1;
                Ok(())
            });

        let callstack_count = Writable::new(0);
        let count = callstack_count.clone();

        session.callstack_event().add_callback(
            move |_data| {
                *count.borrow_mut() += 1;
                Ok(())
            });

        session.comm_start_capture_event().add_callback(
            move |_data| {
                println!("comm_start_capture_event");
                Ok(())
            });

        session.mmap_load_capture_start_event().add_callback(
            move |_data| {
                println!("mmap_load_capture_start_event");
                Ok(())
            });

        session.comm_start_event().add_callback(
            move |_data| {
                println!("comm_start_event");
                Ok(())
            });

        session.mmap_load_event().add_callback(
            move |_data| {
                println!("mmap_load_event");
                Ok(())
            });

        session.comm_end_event().add_callback(
            move |_data| {
                println!("comm_end_event");
                Ok(())
            });

        session.mmap_unload_event().add_callback(
            move |_data| {
                println!("mmap_unload_event");
                Ok(())
            });

        session.parse_for_duration(
            "one_collect_unit_test",
            std::time::Duration::from_secs(10)).unwrap();

        println!("Counts:");
        println!("Profile: {}", profile_count.borrow());
        println!("CSwitch: {}", cswitch_count.borrow());
        println!("ReadyThread: {}", ready_count.borrow());
        println!("Callstack: {}", callstack_count.borrow());
    }
}
