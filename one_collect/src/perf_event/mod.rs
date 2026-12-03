// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use std::fs::File;

#[cfg(target_os = "linux")]
use std::os::fd::BorrowedFd;
use std::time::Duration;
use std::array::TryFromSliceError;
use std::collections::{HashSet, HashMap};
use std::rc::Rc;

use tracing::{debug, error, info, trace, warn, enabled, Level};

use super::*;
use crate::sharing::*;
use crate::event::*;


#[cfg(target_os = "linux")]
use std::os::fd::FromRawFd;

// Required for cargo doc on Windows.
#[cfg(target_os = "windows")]
struct BorrowedFd<'a> { fd: &'a u32 }

pub mod abi;
pub mod rb;
mod events;
mod bpf;

use abi::*;

pub use rb::source::RingBufSessionBuilder;
pub use rb::{RingBufOptions, RingBufBuilder};
pub use rb::cpu_count;

#[derive(Default)]
pub(crate) struct CaptureEnvironmentOptions {
    all_mmaps: bool,
}

impl CaptureEnvironmentOptions {
    pub(crate) fn with_all_mmaps(&mut self) -> &mut Self {
        self.all_mmaps = true;
        self
    }

    pub(crate) fn all_mmaps(&self) -> bool {
        self.all_mmaps
    }
}

static EMPTY: &[u8] = &[];

#[derive(Default)]
pub struct AncillaryData {
    cpu: u32,
    attributes: Rc<perf_event_attr>,
    in_process: bool,
}

impl AncillaryData {
    pub fn cpu(&self) -> u32 {
        self.cpu
    }

    pub fn config(&self) -> u64 {
        self.attributes.config
    }

    pub fn event_type(&self) -> u32 {
        self.attributes.event_type
    }

    pub fn sample_type(&self) -> u64 {
        self.attributes.sample_type
    }

    pub fn read_format(&self) -> u64 {
        self.attributes.read_format
    }

    pub fn non_sampled_id_offsets(&self) -> Option<SampleIdOffsets> {
        self.attributes.non_sampled_id_offsets()
    }

    pub(crate) fn is_in_process(&self) -> bool {
        self.in_process
    }
}

impl Clone for AncillaryData {
    fn clone(&self) -> Self {
        Self {
            cpu: self.cpu,
            attributes: self.attributes.clone(),
            in_process: self.in_process,
        }
    }
}

pub struct PerfData<'a> {
    pub ancillary: AncillaryData,
    pub raw_data: &'a [u8],
}

impl<'a> Default for PerfData<'a> {
    fn default() -> Self {
        Self {
            ancillary: AncillaryData::default(),
            raw_data: EMPTY,
        }
    }
}

impl<'a> PerfData<'a> {
    fn has_format(
        &self,
        format: u64) -> bool {
        self.ancillary.attributes.has_format(format)
    }

    fn has_read_format(
        &self,
        format: u64) -> bool {
        self.ancillary.attributes.has_read_format(format)
    }

    fn regs_user_count(&self) -> usize {
        self.ancillary.attributes.sample_regs_user.count_ones() as usize
    }

    fn non_sampled_id_offsets(&self) -> Option<SampleIdOffsets> {
        self.ancillary.non_sampled_id_offsets()
    }

    fn read_format_size(&self) -> usize {
        let mut size: usize = 0;

        if self.has_read_format(abi::PERF_FORMAT_TOTAL_TIME_ENABLED) {
            size += 8;
        }

        if self.has_read_format(abi::PERF_FORMAT_TOTAL_TIME_RUNNING) {
            size += 8;
        }

        if self.has_read_format(abi::PERF_FORMAT_ID) {
            size += 8;
        }

        if self.has_read_format(abi::PERF_FORMAT_GROUP) {
            size += 8;
        }

        if self.has_read_format(abi::PERF_FORMAT_LOST) {
            size += 8;
        }

        size
    }

    fn read_u64(
        &self,
        offset: usize) -> Result<u64, TryFromSliceError> {
        let slice = self.raw_data.get(offset..).and_then(|s| s.get(..8))
            .unwrap_or_default().try_into()?;

        Ok(u64::from_ne_bytes(slice))
    }

    fn read_u32(
        &self,
        offset: usize) -> Result<u32, TryFromSliceError> {
        let slice = self.raw_data.get(offset..).and_then(|s| s.get(..4))
            .unwrap_or_default().try_into()?;

        Ok(u32::from_ne_bytes(slice))
    }

    fn read_u16(
        &self,
        offset: usize) -> Result<u16, TryFromSliceError> {
        let slice = self.raw_data.get(offset..).and_then(|s| s.get(..2))
            .unwrap_or_default().try_into()?;

        Ok(u16::from_ne_bytes(slice))
    }
}

pub struct PerfDataFile {
    id: u64,
    fd: i32,
}

impl PerfDataFile {
    pub fn new(
        id: u64,
        fd: i32) -> Self {
        Self {
            id,
            fd,
        }
    }

    pub fn id(&self) -> u64 { self.id }

    pub fn fd(&self) -> i32 { self.fd }
}

pub trait PerfDataSource {
    fn enable(&mut self) -> IOResult<()>;

    fn disable(&mut self) -> IOResult<()>;

    fn target_pids(&self) -> Option<&[i32]>;

    fn create_bpf_files(
        &mut self,
        event: Option<&Event>) -> IOResult<Vec<PerfDataFile>>;

    /// Release optional descriptors after fd exhaustion, before recording starts.
    /// Returns true only if descriptors were released.
    #[doc(hidden)]
    fn reclaim_optional_fds(&mut self) -> bool { false }

    #[doc(hidden)]
    fn has_system_wide_ksymbols(&self) -> bool { false }

    #[doc(hidden)]
    fn ksymbol_coverage_start(&self) -> Option<u64> { None }

    #[doc(hidden)]
    fn ksymbol_losses(&self) -> IOResult<Option<bool>> { Ok(None) }

    fn add_event(
        &mut self,
        event: &Event) -> IOResult<()>;

    fn begin_reading(&mut self);

    fn read(
        &mut self,
        timeout: Duration) -> Option<PerfData<'_>>;

    fn end_reading(&mut self);

    fn more(&self) -> bool;

    /// Prime reading for a single CPU's ring. Returns a
    /// [`CpuReadContext`] to pass to [`Self::read_cpu`] and
    /// [`Self::end_reading_cpu`], or `None` if the source has no ring
    /// for `cpu` (the default for sources without per-CPU draining).
    fn begin_reading_cpu(
        &mut self,
        _cpu: u32) -> Option<CpuReadContext> { None }

    /// Read the next record from the ring identified by `ctx`, or `None`
    /// once it is drained.
    fn read_cpu(
        &mut self,
        _ctx: &CpuReadContext) -> Option<PerfData<'_>> { None }

    /// Finish the drain started by [`Self::begin_reading_cpu`],
    /// publishing the consumed bytes back to the kernel.
    fn end_reading_cpu(
        &mut self,
        _ctx: &CpuReadContext) { }

    /// Borrow the per-CPU perf file descriptors owned by this source,
    /// paired with their CPU index. Returns an empty list for sources
    /// that do not expose per-CPU perf fds (for example, mock or
    /// in-process sources).
    #[cfg(target_os = "linux")]
    fn perf_fds(&self) -> Vec<(u32, BorrowedFd<'_>)> { Vec::new() }

    /// Take the in-process ring buffer writer for use by capture_environment.
    /// Returns None if no in-process ring buffer is available.
    fn take_in_process_writer(
        &mut self) -> Option<rb::InProcessRingBufWriter> { None }

    /// Transfer the startup environment-capture descriptor reservation.
    #[doc(hidden)]
    fn take_environment_fds(&mut self) -> Vec<File> { Vec::new() }
}

/// Opaque per-CPU drain handle returned by
/// [`PerfDataSource::begin_reading_cpu`] and passed back to
/// [`PerfDataSource::read_cpu`] and [`PerfDataSource::end_reading_cpu`]
/// for the duration of one CPU's drain.
///
/// Holding it lets a source resolve a CPU's ring once and reuse that
/// result for every record, instead of looking it up per record.
pub struct CpuReadContext {
    cpu: u32,
    reader_index: usize,
}

impl CpuReadContext {
    pub(crate) fn new(
        cpu: u32,
        reader_index: usize) -> Self {
        Self { cpu, reader_index }
    }

    pub(crate) const fn cpu(&self) -> u32 {
        self.cpu
    }

    pub(crate) const fn reader_index(&self) -> usize {
        self.reader_index
    }
}

/// Error returned by [`PerfSession::parse_for_cpu`].
#[derive(Debug)]
pub enum ParseForCpuError {
    /// No ring buffer is associated with the requested CPU. Valid CPU
    /// values come from [`PerfSession::perf_fds`].
    UnknownCpu(u32),

    /// A perf record could not be decoded while draining the ring.
    Parse(TryFromSliceError),
}

impl std::fmt::Display for ParseForCpuError {
    fn fmt(
        &self,
        f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ParseForCpuError::UnknownCpu(cpu) => write!(
                f,
                "no ring buffer for cpu={cpu}; valid CPUs come from perf_fds()"),
            ParseForCpuError::Parse(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ParseForCpuError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ParseForCpuError::UnknownCpu(_) => None,
            ParseForCpuError::Parse(e) => Some(e),
        }
    }
}

impl From<TryFromSliceError> for ParseForCpuError {
    fn from(e: TryFromSliceError) -> Self {
        ParseForCpuError::Parse(e)
    }
}

pub struct PerfSession {
    source: Box<dyn PerfDataSource>,
    source_enabled: bool,
    events: HashMap<usize, Event>,
    errors: Vec<anyhow::Error>,
    event_error_callback: Option<Box<dyn Fn(&Event, &anyhow::Error)>>,

    /* Raw data fields */
    ip_field: DataFieldRef,
    pid_field: DataFieldRef,
    tid_field: DataFieldRef,
    time_field: DataFieldRef,
    address_field: DataFieldRef,
    id_field: DataFieldRef,
    stream_id_field: DataFieldRef,
    cpu_field: DataFieldRef,
    period_field: DataFieldRef,
    read_field: DataFieldRef,
    callchain_field: DataFieldRef,
    raw_field: DataFieldRef,
    branch_stack_field: DataFieldRef,
    regs_user_field: DataFieldRef,
    stack_user_field: DataFieldRef,
    cgroup_field: DataFieldRef,

    /* Options */
    read_timeout: Duration,
    capture_env_options: CaptureEnvironmentOptions,

    /* Events */
    cpu_profile_event: Event,
    cswitch_profile_event: Event,
    lost_event: Event,
    comm_event: Event,
    exit_event: Event,
    fork_event: Event,
    mmap_event: Event,
    ksymbol_event: Event,
    malformed_ksymbol_event: Event,
    lost_samples_event: Event,
    cswitch_event: Event,
    soft_page_fault_event: Event,
    hard_page_fault_event: Event,
    drop_event: Event,

    /* BPF */
    bpf_events: HashMap<u64, Writable<Event>>,
    bpf_map_files: Vec<File>,

    /* Ancillary data */
    ancillary: Writable<AncillaryData>,

    /* Header data (static) */
    misc_field: DataFieldRef,
    data_type_field: DataFieldRef,
}

impl Drop for PerfSession {
    fn drop(&mut self) {
        self.drop_event.process(
            EMPTY,
            EMPTY,
            &mut self.errors);

        self.log_errors(&self.drop_event);
    }
}

impl PerfSession {
    pub(crate) fn increase_nofile_limit() {
        /* Increase rlimit for open files */
        unsafe {
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };

            if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) == 0 {
                let old_cur = limit.rlim_cur;
                limit.rlim_cur = limit.rlim_max;
                let result = libc::setrlimit(libc::RLIMIT_NOFILE, &limit);
                if result == 0 {
                    debug!(
                        "PerfSession::increase_nofile_limit: increased rlimit NOFILE from {} to {}",
                        old_cur, limit.rlim_max
                    );
                } else if enabled!(Level::WARN) {
                    let error = std::io::Error::last_os_error();
                    warn!(
                        "PerfSession::increase_nofile_limit: setrlimit failed, attempted to increase from {} to {}, error={}",
                        old_cur, limit.rlim_max, error
                    );
                }
            }
        }
    }

    pub fn new(
        source: Box<dyn PerfDataSource>) -> Self {
        debug!("PerfSession::new: creating new PerfSession");

        Self::increase_nofile_limit();

        let session = Self {
            source,
            source_enabled: false,
            events: HashMap::new(),
            errors: Vec::new(),
            event_error_callback: None,

            /* Events */
            ip_field: DataFieldRef::new(),
            pid_field: DataFieldRef::new(),
            tid_field: DataFieldRef::new(),
            time_field: DataFieldRef::new(),
            address_field: DataFieldRef::new(),
            id_field: DataFieldRef::new(),
            stream_id_field: DataFieldRef::new(),
            cpu_field: DataFieldRef::new(),
            period_field: DataFieldRef::new(),
            read_field: DataFieldRef::new(),
            callchain_field: DataFieldRef::new(),
            raw_field: DataFieldRef::new(),
            branch_stack_field: DataFieldRef::new(),
            regs_user_field: DataFieldRef::new(),
            stack_user_field: DataFieldRef::new(),
            cgroup_field: DataFieldRef::new(),

            /* BPF */
            bpf_events: HashMap::new(),
            bpf_map_files: Vec::new(),

            /* Options */
            read_timeout: Duration::from_millis(15),
            capture_env_options: CaptureEnvironmentOptions::default(),

            /* Events */
            cpu_profile_event: Event::new(0, "__cpu_profile".into()),
            cswitch_profile_event: Event::new(0, "__cswitch_profile".into()),
            soft_page_fault_event: Event::new(0, "__soft_page_fault".into()),
            hard_page_fault_event: Event::new(0, "__hard_page_fault".into()),
            lost_event: events::lost(),
            comm_event: events::comm(),
            exit_event: events::exit(),
            fork_event: events::fork(),
            mmap_event: events::mmap(),
            ksymbol_event: events::ksymbol(),
            malformed_ksymbol_event: Event::new(0, "__malformed_ksymbol".into()),
            lost_samples_event: events::lost_samples(),
            cswitch_event: events::cswitch(),
            drop_event: Event::new(0, "__session_drop".into()),

            /* Ancillary data */
            ancillary: Writable::new(AncillaryData::default()),

            /* Header data */
            misc_field: DataFieldRef::new(),
            data_type_field: DataFieldRef::new(),
        };

        /* Header static offsets */
        session.data_type_field.update(0, 4);
        session.misc_field.update(4, 2);

        session
    }

    pub fn set_event_error_callback(
        &mut self,
        callback: impl Fn(&Event, &anyhow::Error) + 'static) {
        self.event_error_callback = Some(Box::new(callback));
    }

    pub fn ancillary_data(&self) -> ReadOnly<AncillaryData> {
        self.ancillary.read_only()
    }

    pub fn cpu_profile_event(&mut self) -> &mut Event {
        &mut self.cpu_profile_event
    }

    pub fn cswitch_profile_event(&mut self) -> &mut Event {
        &mut self.cswitch_profile_event
    }

    pub fn soft_page_fault_event(&mut self) -> &mut Event {
        &mut self.soft_page_fault_event
    }

    pub fn hard_page_fault_event(&mut self) -> &mut Event {
        &mut self.hard_page_fault_event
    }

    pub fn lost_event(&mut self) -> &mut Event {
        &mut self.lost_event
    }

    pub fn comm_event(&mut self) -> &mut Event {
        &mut self.comm_event
    }

    pub fn exit_event(&mut self) -> &mut Event {
        &mut self.exit_event
    }

    pub fn fork_event(&mut self) -> &mut Event {
        &mut self.fork_event
    }

    pub fn mmap_event(&mut self) -> &mut Event {
        &mut self.mmap_event
    }

    pub fn ksymbol_event(&mut self) -> &mut Event {
        &mut self.ksymbol_event
    }

    pub(crate) fn malformed_ksymbol_event(&mut self) -> &mut Event {
        &mut self.malformed_ksymbol_event
    }

    pub fn lost_samples_event(&mut self) -> &mut Event {
        &mut self.lost_samples_event
    }

    pub fn cswitch_event(&mut self) -> &mut Event {
        &mut self.cswitch_event
    }

    pub fn drop_event(&mut self) -> &mut Event {
        &mut self.drop_event
    }

    pub fn misc_data_ref(&self) -> DataFieldRef {
        self.misc_field.clone()
    }

    pub fn data_type_ref(&self) -> DataFieldRef {
        self.data_type_field.clone()
    }

    pub fn ip_data_ref(&self) -> DataFieldRef {
        self.ip_field.clone()
    }

    pub fn pid_field_ref(&self) -> DataFieldRef {
        self.pid_field.clone()
    }

    pub fn tid_data_ref(&self) -> DataFieldRef {
        self.tid_field.clone()
    }

    pub fn time_data_ref(&self) -> DataFieldRef {
        self.time_field.clone()
    }

    pub fn address_data_ref(&self) -> DataFieldRef {
        self.address_field.clone()
    }

    pub fn id_data_ref(&self) -> DataFieldRef {
        self.id_field.clone()
    }

    pub fn stream_id_data_ref(&self) -> DataFieldRef {
        self.stream_id_field.clone()
    }

    pub fn cpu_data_ref(&self) -> DataFieldRef {
        self.cpu_field.clone()
    }

    pub fn period_data_ref(&self) -> DataFieldRef {
        self.period_field.clone()
    }

    pub fn read_data_ref(&self) -> DataFieldRef {
        self.read_field.clone()
    }

    pub fn callchain_data_ref(&self) -> DataFieldRef {
        self.callchain_field.clone()
    }

    pub fn raw_data_ref(&self) -> DataFieldRef {
        self.raw_field.clone()
    }

    pub fn branch_stack_data_ref(&self) -> DataFieldRef {
        self.branch_stack_field.clone()
    }

    pub fn regs_user_data_ref(&self) -> DataFieldRef {
        self.regs_user_field.clone()
    }

    pub fn stack_user_data_ref(&self) -> DataFieldRef {
        self.stack_user_field.clone()
    }

    pub fn cgroup_data_ref(&self) -> DataFieldRef {
        self.cgroup_field.clone()
    }

    pub fn set_read_timeout(
        &mut self,
        timeout: Duration) {
        self.read_timeout = timeout;
    }

    /// Borrow the per-CPU perf file descriptors backing this session,
    /// paired with their CPU index.
    ///
    /// Only the CPUs selected by the builder's
    /// [`RingBufSessionBuilder::with_target_cpu`] are returned (all CPUs
    /// when no target is set). All-CPU events such as kernel records and
    /// `no_cpu_mask` events still land on masked-out CPUs' rings and are
    /// processed through the normal [`Self::parse_all`] path; they are
    /// just not exposed as separately wakeable fds here.
    ///
    /// Intended for consumers that want to wait on the perf fds directly
    /// (for example via `epoll(2)` or `tokio::io::unix::AsyncFd`) instead
    /// of relying on the built-in poll/sleep read loop. Pair this with
    /// [`RingBufSessionBuilder::with_wakeup_watermark`]
    /// to control how often the kernel marks the fds readable.
    ///
    /// Consumers using this with an async runtime (for example a
    /// single-threaded Tokio `current_thread` runtime) must also call
    /// [`Self::set_read_timeout`] with `Duration::ZERO`. The drain
    /// methods ([`Self::parse_all`], [`Self::parse_for_duration`],
    /// [`Self::parse_until`]) internally call
    /// `std::thread::sleep(read_timeout)` when the ring is drained,
    /// which would block the runtime thread and starve every other
    /// task on it. With `read_timeout = 0` that sleep becomes a no-op
    /// syscall and the consumer should drive successive drains from
    /// fd readiness rather than from the drain method itself.
    ///
    /// Returned `BorrowedFd`s are tied to `&self`, so the session must
    /// outlive any consumer that uses them. Sources that do not expose
    /// per-CPU perf fds (mock or in-process sources) return an empty
    /// list.
    pub fn perf_fds(&self) -> Vec<(u32, BorrowedFd<'_>)> {
        self.source.perf_fds()
    }

    pub(crate) const fn capture_env_options_mut(&mut self) -> &mut CaptureEnvironmentOptions {
        &mut self.capture_env_options
    }

    pub fn create_bpf_files(
        &mut self,
        event: Option<&Event>) -> IOResult<Vec<PerfDataFile>> {
        self.source.create_bpf_files(event)
    }

    pub(crate) fn has_system_wide_ksymbols(&self) -> bool {
        self.source.has_system_wide_ksymbols()
    }

    pub(crate) fn ksymbol_coverage_start(&self) -> Option<u64> {
        self.source.ksymbol_coverage_start()
    }

    pub(crate) fn ksymbol_losses(&self) -> IOResult<Option<bool>> {
        self.source.ksymbol_losses()
    }

    fn open_bpf_map_with_retry(
        source: &mut dyn PerfDataSource,
        mut open: impl FnMut() -> IOResult<i32>) -> IOResult<i32> {
        match open() {
            Err(err) if matches!(err.raw_os_error(), Some(libc::EMFILE | libc::ENFILE))
                && source.reclaim_optional_fds() => open(),
            result => result,
        }
    }

    pub fn attach_to_bpf_map_path(
        &mut self,
        path: &str,
        event: Event) -> IOResult<()> {
        let path = std::ffi::CString::new(path)?;

        let fd = Self::open_bpf_map_with_retry(
            self.source.as_mut(),
            || bpf::bpf_get_map_fd_by_path(&path))?;

        self.attach_to_bpf_map_fd(fd, event)
    }

    pub fn attach_to_bpf_map_id(
        &mut self,
        id: u32,
        event: Event) -> IOResult<()> {
        let fd = Self::open_bpf_map_with_retry(
            self.source.as_mut(),
            || bpf::bpf_get_map_fd(id))?;

        self.attach_to_bpf_map_fd(fd, event)
    }

    pub fn attach_to_bpf_map_fd(
        &mut self,
        fd: i32,
        event: Event) -> IOResult<()> {
        debug!(
            "attach_to_bpf_map_fd: attaching event_name={}, event_id={}, fd={}",
            event.name(), event.id(), fd
        );

        let bpf_files = match self.create_bpf_files(Some(&event)) {
            Ok(bpf_files) => { bpf_files },
            Err(err) => {
                /* Close FD, no BPF programs */
                warn!(
                    "attach_to_bpf_map_fd failed: cannot create BPF files for event_name={}, fd={}, error={}",
                    event.name(), fd, err
                );

                unsafe {
                    libc::close(fd);
                }

                return Err(err);
            }
        };
        let event = Writable::new(event);

        for (i, perf_file) in bpf_files.iter().enumerate() {
            match bpf::bpf_set_map_element(
                fd,
                i as u64,
                (perf_file.fd()) as u64) {
                Ok(()) => {
                    /* Take ownership of FD */
                    let file = unsafe {
                        File::from_raw_fd(fd)
                    };

                    self.bpf_map_files.push(file);
                    self.bpf_events.insert(perf_file.id(), event.clone());
                    trace!(
                        "attach_to_bpf_map_fd: attached perf_file, index={}, id={}, fd={}",
                        i, perf_file.id(), perf_file.fd()
                    );
                },
                Err(err) => {
                    /* Close FD on error */
                    warn!(
                        "attach_to_bpf_map_fd: bpf_set_map_element failed, index={}, fd={}, error={}",
                        i, fd, err
                    );

                    unsafe {
                        libc::close(fd);
                    }

                    return Err(err);
                }
            }
        }

        info!(
            "attach_to_bpf_map_fd completed: event_name={}, fd={}, bpf_file_count={}",
            event.borrow().name(), fd, bpf_files.len()
        );

        Ok(())
    }

    pub fn add_event(
        &mut self,
        event: Event) -> IOResult<()> {
        debug!("add_event: adding event_name={}, event_id={}", event.name(), event.id());

        self.source.add_event(&event)?;

        self.events.insert(event.id(), event);

        info!("PerfSession event added: event_count={}", self.events.len());

        Ok(())
    }

    pub fn enable(&mut self) -> IOResult<()> {
        debug!("PerfSession::enable: enabling data source");
        self.source_enabled = true;
        self.source.enable()?;
        info!("PerfSession enabled");
        Ok(())
    }

    pub fn disable(&mut self) -> IOResult<()> {
        debug!("PerfSession::disable: disabling data source");
        self.source_enabled = false;
        self.source.disable()?;
        info!("PerfSession disabled");
        Ok(())
    }

    pub fn parse_all(&mut self) -> Result<(), TryFromSliceError> {
        debug!("parse_all: starting to parse all available data");
        let result = self.parse_until(|| false);
        match &result {
            Ok(_) => info!("parse_all completed successfully"),
            Err(e) => warn!("parse_all failed: error={}", e),
        }
        result
    }

    pub fn parse_for_duration(
        &mut self,
        duration: Duration) -> Result<(), TryFromSliceError> {
        debug!("parse_for_duration: parsing for {:?}", duration);
        let now = std::time::Instant::now();

        let result = self.parse_until(|| { now.elapsed() >= duration });
        match &result {
            Ok(_) => info!("parse_for_duration completed successfully: elapsed={:?}", now.elapsed()),
            Err(e) => warn!("parse_for_duration failed: error={}", e),
        }
        result
    }

    /// Drain and process all currently-available records from a single
    /// CPU's ring, firing registered event callbacks just like
    /// [`Self::parse_all`] but scoped to one CPU.
    ///
    /// This is the push-model counterpart to [`Self::perf_fds`]: when a
    /// CPU's perf fd becomes readable (because its
    /// [`RingBufSessionBuilder::with_wakeup_watermark`] threshold was
    /// crossed), call `parse_for_cpu` with that CPU to drain only the
    /// ring that signaled, instead of walking every CPU's ring via
    /// [`Self::parse_all`]. It returns once that ring is drained, so the
    /// consumer can return to waiting on fd readiness.
    ///
    /// The `cpu` value must come from [`Self::perf_fds`]. Calling this
    /// with a CPU that the session has no ring for (for example a CPU
    /// masked out by the builder, or a non-perf source) returns
    /// [`ParseForCpuError::UnknownCpu`] without reading anything.
    ///
    /// Unlike [`Self::parse_all`], this never sleeps when the ring is
    /// drained: it does a single pass and returns, so the consumer can
    /// drive successive calls from fd readiness.
    pub fn parse_for_cpu(
        &mut self,
        cpu: u32) -> Result<(), ParseForCpuError> {
        debug!("parse_for_cpu: parsing cpu={}", cpu);

        let Some(ctx) = self.source.begin_reading_cpu(cpu) else {
            /* Valid CPUs come from perf_fds(); anything else is a caller
             * error the consumer can handle explicitly. */
            warn!("parse_for_cpu: no ring buffer for cpu={}", cpu);
            return Err(ParseForCpuError::UnknownCpu(cpu));
        };

        /* A single CPU's ring is already time-ordered, so one pass fully
         * drains it; no cross-CPU merge or re-priming loop is needed. The
         * context carries the resolved reader slot so each read avoids
         * re-looking-up the CPU. */
        let result = (|| {
            while self.parse_perf_data(None, Some(&ctx))? { }
            Ok::<(), TryFromSliceError>(())
        })();
        self.source.end_reading_cpu(&ctx);
        result?;

        info!("parse_for_cpu completed: cpu={}", cpu);

        Ok(())
    }

    fn log_errors(
        &self,
        event: &Event) {
        for error in &self.errors {
            if let Some(callback) = &self.event_error_callback {
                callback(event, error);
            } else {
                error!("Event '{}': {}", event.name(), error);
            }
        }
    }

    fn parse_perf_data(
        &mut self,
        perf_data: Option<PerfData>,
        cpu_ctx: Option<&CpuReadContext>) -> Result<bool, TryFromSliceError> {
        let perf_data = perf_data.or_else(|| {
            match cpu_ctx {
                /* Some: drain one CPU's ring; None: drain across all CPUs. */
                Some(ctx) => self.source.read_cpu(ctx),
                None => self.source.read(self.read_timeout),
            }
        });

        if perf_data.is_none() {
            trace!("parse_perf_data: no data available");
            return Ok(false);
        }

        let perf_data = perf_data.unwrap();
        let header = abi::Header::from_slice(perf_data.raw_data)?;
        let ksymbol_body_end = if header.entry_type == abi::PERF_RECORD_KSYMBOL {
            let trailer_size = perf_data.non_sampled_id_offsets().map_or(0, |offsets| offsets.size);
            let end = (header.size as usize).checked_sub(trailer_size)
                .filter(|_| header.size as usize <= perf_data.raw_data.len());
            let body = end.and_then(|end| perf_data.raw_data.get(abi::Header::data_offset()..end));
            if !body.is_some_and(|body| body.len() > 16 && body[16..].contains(&0)) {
                warn!("Ignoring malformed KSYMBOL record: invalid body or sample trailer");
                self.malformed_ksymbol_event.process(EMPTY, EMPTY, &mut self.errors);
                self.log_errors(&self.malformed_ksymbol_event);
                self.errors.clear();
                return Ok(true);
            }
            end
        } else {
            None
        };

        trace!(
            "parse_perf_data: processing record, entry_type={}, size={}",
            header.entry_type, header.size
        );

        self.ancillary.write(|value| {
            *value = perf_data.ancillary.clone();
        });

        /* Always populate available fields for non-samples */
        if header.entry_type != abi::PERF_RECORD_SAMPLE {
            match perf_data.non_sampled_id_offsets() {
                Some(offsets) => {
                    let mut offset = header.size as usize - offsets.size;

                    if offsets.pid.is_some() {
                        offset += self.pid_field.update(offset, 4);
                    } else {
                        self.pid_field.reset();
                    }

                    if offsets.tid.is_some() {
                        offset += self.tid_field.update(offset, 4);
                    } else {
                        self.tid_field.reset();
                    }

                    if offsets.time.is_some() {
                        offset += self.time_field.update(offset, 8);
                    } else {
                        self.time_field.reset();
                    }

                    if offsets.id.is_some() {
                        offset += self.id_field.update(offset, 8);
                    } else {
                        self.id_field.reset();
                    }

                    if offsets.stream_id.is_some() {
                        offset += self.stream_id_field.update(offset, 8);
                    } else {
                        self.stream_id_field.reset();
                    }

                    if offsets.cpu.is_some() {
                        offset += self.cpu_field.update(offset, 8);
                    } else {
                        self.cpu_field.reset();
                    }

                    if offsets.identifier.is_some() {
                        self.id_field.update(offset, 8);
                    }
                },

                /* These fields are not-present outside of event */
                None => {
                    self.pid_field.reset();
                    self.tid_field.reset();
                    self.time_field.reset();
                    self.id_field.reset();
                    self.stream_id_field.reset();
                    self.cpu_field.reset();
                }
            }
        }

        /* Process record payloads */
        match header.entry_type {
            abi::PERF_RECORD_SAMPLE => {
                let mut offset: usize = abi::Header::data_offset();
                let mut id: Option<usize> = None;

                /* PERF_SAMPLE_IDENTIFIER */
                if perf_data.has_format(abi::PERF_SAMPLE_IDENTIFIER) {
                    offset += self.id_field.update(offset, 8);
                } else {
                    self.id_field.reset();
                }

                /* PERF_SAMPLE_IP */
                if perf_data.has_format(abi::PERF_SAMPLE_IP) {
                    offset += self.ip_field.update(offset, 8);
                } else {
                    self.ip_field.reset();
                }

                /* PERF_SAMPLE_TID */
                if perf_data.has_format(abi::PERF_SAMPLE_TID) {
                    offset += self.pid_field.update(offset, 4);
                    offset += self.tid_field.update(offset, 4);
                } else {
                    self.pid_field.reset();
                    self.tid_field.reset();
                }

                /* PERF_SAMPLE_TIME */
                if perf_data.has_format(abi::PERF_SAMPLE_TIME) {
                    offset += self.time_field.update(offset, 8);
                } else {
                    self.time_field.reset();
                }

                /* PERF_SAMPLE_ADDR */
                if perf_data.has_format(abi::PERF_SAMPLE_ADDR) {
                    offset += self.address_field.update(offset, 8);
                } else {
                    self.address_field.reset();
                }

                /* PERF_SAMPLE_ID */
                if perf_data.has_format(abi::PERF_SAMPLE_ID) {
                    /* Update only, no reset */
                    offset += self.id_field.update(offset, 8);
                }

                /* PERF_SAMPLE_STREAM_ID */
                if perf_data.has_format(abi::PERF_SAMPLE_STREAM_ID) {
                    offset += self.stream_id_field.update(offset, 8);
                } else {
                    self.stream_id_field.reset();
                }

                /* PERF_SAMPLE_CPU */
                if perf_data.has_format(abi::PERF_SAMPLE_CPU) {
                    offset += self.cpu_field.update(offset, 8);
                } else {
                    self.cpu_field.reset();
                }

                /* PERF_SAMPLE_PERIOD */
                if perf_data.has_format(abi::PERF_SAMPLE_PERIOD) {
                    offset += self.period_field.update(offset, 8);
                } else {
                    self.period_field.reset();
                }

                /* PERF_SAMPLE_READ */
                if perf_data.has_format(abi::PERF_SAMPLE_READ) {
                    let read_size = perf_data.read_format_size();
                    offset += self.read_field.update(offset, read_size);
                } else {
                    self.read_field.reset();
                }

                /* PERF_SAMPLE_CALLCHAIN */
                if perf_data.has_format(abi::PERF_SAMPLE_CALLCHAIN) {
                    let count = perf_data.read_u64(offset)?;
                    let size = (count * 8) as usize;
                    offset += 8;
                    offset += self.callchain_field.update(offset, size);
                } else {
                    self.callchain_field.reset();
                }

                /* PERF_SAMPLE_RAW */
                if perf_data.has_format(abi::PERF_SAMPLE_RAW) {
                    let size = perf_data.read_u32(offset)? as usize;
                    let raw_field_size = 4 + size;
                    let raw_field_aligned_size = abi::align_to_perf_record(raw_field_size);
                    offset += 4;
                    id = Some(perf_data.read_u16(offset)? as usize);
                    offset += self.raw_field.update(offset, size);
                    offset += raw_field_aligned_size - raw_field_size;
                } else {
                    self.raw_field.reset();
                }

                /* PERF_SAMPLE_BRANCH_STACK */
                if perf_data.has_format(abi::PERF_SAMPLE_BRANCH_STACK) {
                    let count = perf_data.read_u64(offset)? as usize;
                    offset += 8;
                    let size = count * 24;
                    offset += self.branch_stack_field.update(offset, size);
                } else {
                    self.branch_stack_field.reset();
                }

                /* PERF_SAMPLE_REGS_USER */
                if perf_data.has_format(abi::PERF_SAMPLE_REGS_USER) {
                    let abi = perf_data.read_u64(offset)?;
                    offset += 8;
                    let count = perf_data.regs_user_count();
                    /*
                     * ABI is 0 for none, 1 for 32-bit, 2 for 64-bit:
                     * Therefore, abi * 4 gives us the bytes per-reg.
                     */
                    let size = count * (abi * 4) as usize;
                    offset += self.regs_user_field.update(offset, size);
                } else {
                    self.regs_user_field.reset();
                }

                /* PERF_SAMPLE_STACK_USER */
                if perf_data.has_format(abi::PERF_SAMPLE_STACK_USER) {
                    let size = perf_data.read_u64(offset)? as usize;
                    offset += 8;

                    if size > 0 {
                        let stack_start = offset;
                        offset += size;
                        /* Actual size of read stack data */
                        let dyn_size = perf_data.read_u64(offset)? as usize;
                        offset += 8;
                        /* Caller is only given read stack data */
                        self.stack_user_field.update(stack_start, dyn_size);
                    } else {
                        self.stack_user_field.reset();
                    }
                } else {
                    self.stack_user_field.reset();
                }

                /* TODO: Remaining abi format types */

                /*
                 * Fields decode in ABI bit order by advancing `offset`, so cgroup (bit 21)
                 * is only at `offset` when nothing between STACK_USER (bit 13) and it is
                 * enabled. No builder enables those, so parse directly; else drop (reset).
                 */
                const UNPARSED_SAMPLE_FIELDS_BEFORE_CGROUP: u64 =
                    abi::PERF_SAMPLE_WEIGHT |
                    abi::PERF_SAMPLE_DATA_SRC |
                    abi::PERF_SAMPLE_TRANSACTION |
                    abi::PERF_SAMPLE_REGS_INTR |
                    abi::PERF_SAMPLE_PHYS_ADDR;

                /* PERF_SAMPLE_CGROUP */
                if perf_data.has_format(abi::PERF_SAMPLE_CGROUP) {
                    let sample_type = perf_data.ancillary.attributes.sample_type;
                    debug_assert_eq!(
                        sample_type & UNPARSED_SAMPLE_FIELDS_BEFORE_CGROUP, 0,
                        "a builder enabled a sample field between STACK_USER and CGROUP; \
                         the cgroup parser needs explicit skip logic for it");
                    if (sample_type & UNPARSED_SAMPLE_FIELDS_BEFORE_CGROUP) != 0 {
                        warn!("Skipping PERF_SAMPLE_CGROUP: unparsed sample fields precede it");
                        self.cgroup_field.reset();
                    } else {
                        offset += self.cgroup_field.update(offset, 8);
                    }
                } else {
                    self.cgroup_field.reset();
                }

                /* For now print warning if we see this */
                if offset > perf_data.raw_data.len() {
                    warn!("Truncated sample: offset={}, data_len={}", offset, perf_data.raw_data.len());
                }

                /* Process if we have an ID to use */
                if perf_data.ancillary.config() == PERF_COUNT_SW_BPF_OUTPUT {
                    /* BPF Event */
                    let full_data = perf_data.raw_data;

                    if let Some(id) = self.id_field.try_get_u64(full_data) {
                        if let Some(event) = self.bpf_events.get_mut(&id) {
                            let event_data = self.raw_field.get_data(full_data);

                            event.borrow_mut().process(
                                full_data,
                                event_data,
                                &mut self.errors);
                        }

                        if !self.errors.is_empty() {
                            if let Some(event) = self.bpf_events.get(&id) {
                                self.log_errors(&event.borrow());
                            }
                        }
                    }
                } else if let Some(id) = &id {
                    /* Tracepoint Event */
                    if let Some(event) = self.events.get_mut(id) {
                        let full_data = perf_data.raw_data;
                        let event_data = self.raw_field.get_data(full_data);

                        event.process(
                            full_data,
                            event_data,
                            &mut self.errors);
                    }

                    if !self.errors.is_empty() {
                        if let Some(event) = self.events.get(id) {
                            self.log_errors(&event);
                        }
                    }
                } else {
                    /* Non-event profile sample */
                    match perf_data.ancillary.event_type() {
                        /* Software */
                        PERF_TYPE_SOFTWARE => {
                            match perf_data.ancillary.config() {
                                /* CPU */
                                PERF_COUNT_SW_CPU_CLOCK => {
                                    self.cpu_profile_event.process(
                                        perf_data.raw_data,
                                        perf_data.raw_data,
                                        &mut self.errors);

                                    self.log_errors(&self.cpu_profile_event);
                                },

                                /* CSWITCH */
                                PERF_COUNT_SW_CONTEXT_SWITCHES => {
                                    self.cswitch_profile_event.process(
                                        perf_data.raw_data,
                                        perf_data.raw_data,
                                        &mut self.errors);

                                    self.log_errors(&self.cswitch_profile_event);
                                },

                                /* SOFT PAGE FAULT */
                                PERF_COUNT_SW_PAGE_FAULTS_MIN => {
                                    self.soft_page_fault_event.process(
                                        perf_data.raw_data,
                                        perf_data.raw_data,
                                        &mut self.errors);

                                    self.log_errors(&self.soft_page_fault_event);
                                },

                                /* HARD PAGE FAULT */
                                PERF_COUNT_SW_PAGE_FAULTS_MAJ => {
                                    self.hard_page_fault_event.process(
                                        perf_data.raw_data,
                                        perf_data.raw_data,
                                        &mut self.errors);

                                    self.log_errors(&self.hard_page_fault_event);
                                },

                                /* Unsupported */
                                _ => { },
                            }
                        },

                        /* Unsupported */
                        _ => { },
                    }
                }
            },

            abi::PERF_RECORD_LOST => {
                let offset = abi::Header::data_offset();

                self.lost_event.process(
                    perf_data.raw_data,
                    &perf_data.raw_data[offset..],
                    &mut self.errors);

                self.log_errors(&self.lost_event);
            },

            abi::PERF_RECORD_COMM => {
                let offset = abi::Header::data_offset();

                self.comm_event.process(
                    perf_data.raw_data,
                    &perf_data.raw_data[offset..],
                    &mut self.errors);

                self.log_errors(&self.comm_event);
            },

            abi::PERF_RECORD_EXIT => {
                let offset = abi::Header::data_offset();

                self.exit_event.process(
                    perf_data.raw_data,
                    &perf_data.raw_data[offset..],
                    &mut self.errors);

                self.log_errors(&self.exit_event);
            },

            abi::PERF_RECORD_FORK => {
                let offset = abi::Header::data_offset();

                self.fork_event.process(
                    perf_data.raw_data,
                    &perf_data.raw_data[offset..],
                    &mut self.errors);

                self.log_errors(&self.fork_event);
            },

            abi::PERF_RECORD_MMAP2 => {
                let offset = abi::Header::data_offset();

                self.mmap_event.process(
                    perf_data.raw_data,
                    &perf_data.raw_data[offset..],
                    &mut self.errors);

                self.log_errors(&self.mmap_event);
            },

            abi::PERF_RECORD_KSYMBOL => {
                let offset = abi::Header::data_offset();

                self.ksymbol_event.process(
                    perf_data.raw_data,
                    &perf_data.raw_data[offset..ksymbol_body_end.unwrap()],
                    &mut self.errors);

                self.log_errors(&self.ksymbol_event);
            },

            abi::PERF_RECORD_LOST_SAMPLES => {
                let offset = abi::Header::data_offset();

                self.lost_samples_event.process(
                    perf_data.raw_data,
                    &perf_data.raw_data[offset..],
                    &mut self.errors);

                self.log_errors(&self.lost_samples_event);
            },

            abi::PERF_RECORD_SWITCH_CPU_WIDE => {
                let offset = abi::Header::data_offset();

                self.cswitch_event.process(
                    perf_data.raw_data,
                    &perf_data.raw_data[offset..],
                    &mut self.errors);

                self.log_errors(&self.cswitch_event);
            },

            _ => {
                /* TODO: Remaining abi record types */
            },
        }

        /* Always clear errors */
        self.errors.clear();

        Ok(true)
    }

    pub fn parse_until(
        &mut self,
        should_stop: impl Fn() -> bool) -> Result<(), TryFromSliceError> {

        loop {
            let mut i: u32 = 0;

            self.source.begin_reading();

            let result = (|| {
                while self.parse_perf_data(None, None)? {
                    /* Ensure we cannot read forever without a should_stop call */
                    if i >= 100 {
                        break;
                    }

                    i += 1;
                }
                Ok::<(), TryFromSliceError>(())
            })();

            self.source.end_reading();
            result?;

            if should_stop() || !self.source.more() {
                break;
            }
        }

        Ok(())
    }

    /// Spawn capture_environment sub-methods in a background thread.
    ///
    /// The sub-methods write synthetic COMM and MMAP2 records into the
    /// in-process ring buffer which is read by the normal source alongside
    /// kernel events, ensuring all items are processed in time order.
    /// If no in-process writer is available the spawned thread is a no-op.
    pub fn spawn_capture_environment(
        &mut self) -> std::thread::JoinHandle<()> {
        std::thread::spawn(self.capture_environment_job())
    }

    pub(crate) fn capture_environment_job(
        &mut self) -> impl FnOnce() + Send + 'static {
        let writer = self.source.take_in_process_writer();
        let environment_fds = self.source.take_environment_fds();

        let mut pid_lookup = None;

        if let Some(pids) = self.source.target_pids() {
            let mut lookup = HashSet::new();

            for pid in pids {
                lookup.insert(*pid);
            }

            debug!("spawn_capture_environment: filtering by {} target PIDs", lookup.len());
            pid_lookup = Some(lookup);
        }

        let captures_all = self.capture_env_options.all_mmaps();

        move || {
            // Release in the worker, immediately before it opens /proc.
            drop(environment_fds);
            if let Some(mut writer) = writer {
                debug!("capture_environment thread: starting");
                Self::write_environment_comms(&pid_lookup, &mut writer);
                Self::write_environment_modules(&pid_lookup, captures_all, &mut writer);
                writer.flush();
                info!("capture_environment thread: completed");
            }
        }
    }

    /// Write COMM records for all matching processes into the ring buffer.
    fn write_environment_comms(
        pid_lookup: &Option<HashSet<i32>>,
        writer: &mut rb::InProcessRingBufWriter) {
        debug!(
            "write_environment_comms: starting, pid_filter={}",
            pid_lookup.is_some()
        );

        let attributes = RingBufBuilder::common_attributes();
        let mut event_data: Vec<u8> = Vec::new();
        let mut full_data: Vec<u8> = Vec::new();

        let id_bytes = 0u64.to_ne_bytes();
        let mut comm_count = 0;

        procfs::iter_processes(|pid, path_buf| {
            if let Some(pid_lookup) = &pid_lookup {
                if !pid_lookup.contains(&(pid as i32)) {
                    return;
                }
            }

            let comm = procfs::get_comm(path_buf)
                .unwrap_or(String::new());

            event_data.clear();
            full_data.clear();

            let pid_bytes = pid.to_ne_bytes();
            event_data.extend_from_slice(&pid_bytes);
            event_data.extend_from_slice(&pid_bytes);
            event_data.extend_from_slice(comm.as_bytes());
            event_data.push(0);

            event_data.extend_from_slice(&pid_bytes);
            event_data.extend_from_slice(&pid_bytes);

            let capture_time = rb::perf_timestamp(&attributes);
            event_data.extend_from_slice(&capture_time.to_ne_bytes());
            event_data.extend_from_slice(&id_bytes);

            abi::Header::write(PERF_RECORD_COMM, 0, &event_data, &mut full_data);

            writer.write(&full_data);
            comm_count += 1;
        });

        info!("write_environment_comms completed: comm_count={}", comm_count);
    }

    /// Write MMAP2 records for all matching modules into the ring buffer.
    fn write_environment_modules(
        pid_lookup: &Option<HashSet<i32>>,
        captures_all: bool,
        writer: &mut rb::InProcessRingBufWriter) {
        debug!(
            "write_environment_modules: starting, pid_filter={}",
            pid_lookup.is_some()
        );

        let attributes = RingBufBuilder::common_attributes();
        let mut event_data: Vec<u8> = Vec::new();
        let mut full_data: Vec<u8> = Vec::new();

        let gen_bytes = 0u64.to_ne_bytes();
        let prot_bytes = 4u32.to_ne_bytes();
        let flag_bytes = 0u32.to_ne_bytes();
        let id_bytes = 0u64.to_ne_bytes();
        let mut module_count = 0;

        procfs::iter_modules(|pid, module| {
            /*
             * Note: we intentionally do NOT skip mappings without a backing
             * file path here. Anonymous executable mappings are JIT code
             * heaps (e.g. .NET when W^X is disabled or no usable memfd is
             * available, common in some container sandboxes). For an
             * already-running process no live MMAP2 record is ever emitted
             * for these regions, so they only appear here in
             * /proc/<pid>/maps. Skipping them leaves pre-existing JIT'd code
             * unregistered, so the unwinder cannot walk through it and every
             * sample that lands in it becomes a single-frame "broken" stack.
             *
             * Non-executable mappings are still skipped unless the caller
             * asked for all mappings (e.g. data mappings via MMAP_DATA).
             */
            if !captures_all && !module.is_exec() {
                return;
            }

            if let Some(pid_lookup) = &pid_lookup {
                if !pid_lookup.contains(&(pid as i32)) {
                    return;
                }
            }

            /*
             * Anonymous mappings have no path; emit an empty filename so the
             * downstream MMAP2 handler treats them as anonymous code
             * (UnwindType::Prolog), matching how live anon JIT mappings are
             * handled.
             */
            let path = module.path.unwrap_or("");

            event_data.clear();
            full_data.clear();

            let pid_bytes = pid.to_ne_bytes();
            event_data.extend_from_slice(&pid_bytes);
            event_data.extend_from_slice(&pid_bytes);
            event_data.extend_from_slice(&module.start_addr.to_ne_bytes());
            event_data.extend_from_slice(&module.len().to_ne_bytes());
            event_data.extend_from_slice(&module.offset.to_ne_bytes());
            event_data.extend_from_slice(&module.dev_maj.to_ne_bytes());
            event_data.extend_from_slice(&module.dev_min.to_ne_bytes());
            event_data.extend_from_slice(&module.ino.to_ne_bytes());
            event_data.extend_from_slice(&gen_bytes);
            event_data.extend_from_slice(&prot_bytes);
            event_data.extend_from_slice(&flag_bytes);
            event_data.extend_from_slice(path.as_bytes());
            event_data.push(0);

            let capture_time = rb::perf_timestamp(&attributes);
            event_data.extend_from_slice(&capture_time.to_ne_bytes());
            event_data.extend_from_slice(&id_bytes);

            abi::Header::write(PERF_RECORD_MMAP2, 0, &event_data, &mut full_data);

            writer.write(&full_data);
            module_count += 1;
        });

        info!("write_environment_modules completed: module_count={}", module_count);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::cell::{Cell, RefCell};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    struct MockData {
        data: Vec<u8>,
        entries: Vec<(usize, usize)>,
        attr: Rc<perf_event_attr>,
        index: usize,
        cpu: u32,
        environment_fds: Vec<File>,
        committed_index: usize,
        rewind_on_begin: bool,
        ended_reads: Rc<Cell<usize>>,
    }

    impl MockData {
        pub(crate) fn new(
            sample_type: u64,
            read_format: u64) -> Self {
            let mut attr = perf_event_attr::default();

            attr.sample_type = sample_type;
            attr.read_format = read_format;

            Self {
                data: Vec::new(),
                entries: Vec::new(),
                attr: Rc::new(attr),
                index: 0,
                cpu: 0,
                environment_fds: Vec::new(),
                committed_index: 0,
                rewind_on_begin: false,
                ended_reads: Rc::new(Cell::new(0)),
            }
        }

        pub(crate) fn set_cpu(
            &mut self,
            cpu: u32) {
            self.cpu = cpu;
        }

        pub(crate) fn push(
            &mut self,
            slice: &[u8]) {
            let entry: (usize, usize) = (self.data.len(), slice.len());

            self.entries.push(entry);

            for byte in slice {
                self.data.push(*byte);
            }
        }
    }

    impl PerfDataSource for MockData {
        fn take_environment_fds(&mut self) -> Vec<File> {
            std::mem::take(&mut self.environment_fds)
        }

        fn enable(&mut self) -> IOResult<()> { Ok(()) }

        fn disable(&mut self) -> IOResult<()> { Ok(()) }

        fn target_pids(&self) -> Option<&[i32]> { None }

        fn create_bpf_files(
            &mut self,
            _event: Option<&Event>) -> IOResult<Vec<PerfDataFile>> {
            Ok(Vec::new())
        }

        fn add_event(
            &mut self,
            _event: &Event) -> IOResult<()> { Ok(()) }

        fn begin_reading(&mut self) {
            if self.rewind_on_begin {
                self.index = self.committed_index;
            }
        }

        fn read(
            &mut self,
            _timeout: Duration) -> Option<PerfData<'_>> {
            if !self.more() {
                return None;
            }

            let entry = self.entries[self.index];

            self.index += 1;

            let start = entry.0;
            let end = start + entry.1;

            Some(PerfData {
                ancillary: AncillaryData {
                    cpu: self.cpu,
                    attributes: self.attr.clone(),
                    in_process: false,
                },
                raw_data: &self.data[start .. end],
            })
        }

        fn end_reading(&mut self) {
            self.committed_index = self.index;
            self.ended_reads.set(self.ended_reads.get() + 1);
        }

        fn more(&self) -> bool {
            self.index < self.entries.len()
        }

        /* CPU-scoped variants: this mock models a single CPU's ring, so
         * only the configured `cpu` has data; any other CPU behaves like
         * a CPU with no ring. */
        fn begin_reading_cpu(
            &mut self,
            cpu: u32) -> Option<CpuReadContext> {
            if cpu == self.cpu {
                self.begin_reading();
                Some(CpuReadContext::new(cpu, 0))
            } else {
                None
            }
        }

        fn read_cpu(
            &mut self,
            ctx: &CpuReadContext) -> Option<PerfData<'_>> {
            if ctx.cpu() != self.cpu {
                return None;
            }

            self.read(Duration::ZERO)
        }

        fn end_reading_cpu(
            &mut self,
            _ctx: &CpuReadContext) {
            self.end_reading();
        }
    }

    #[test]
    fn parse_error_finishes_read_cycle_for_global_and_cpu_reads() {
        for per_cpu in [false, true] {
            let mut mock = MockData::new(abi::PERF_SAMPLE_RAW, 0);
            mock.rewind_on_begin = true;
            let ended = mock.ended_reads.clone();
            let mut bad = Vec::new();
            abi::Header::write(abi::PERF_RECORD_SAMPLE, 0, &[0; 2], &mut bad);
            bad.truncate(10);
            mock.push(&bad);
            let mut next = Vec::new();
            abi::Header::write(u32::MAX, 0, &[], &mut next);
            mock.push(&next);
            let mut session = PerfSession::new(Box::new(mock));

            if per_cpu {
                assert!(matches!(session.parse_for_cpu(0), Err(ParseForCpuError::Parse(_))));
                assert_eq!(1, ended.get());
                session.parse_for_cpu(0).unwrap();
            } else {
                assert!(session.parse_all().is_err());
                assert_eq!(1, ended.get());
                session.parse_all().unwrap();
            }
            assert_eq!(2, ended.get());
        }
    }

    #[test]
    fn dropping_prepared_environment_job_releases_reservation() {
        use std::io::Read;
        use std::os::fd::IntoRawFd;
        use std::os::unix::net::UnixStream;

        let (reservation, mut peer) = UnixStream::pair().unwrap();
        peer.set_nonblocking(true).unwrap();
        let mut mock = MockData::new(0, 0);
        mock.environment_fds.push(unsafe { File::from_raw_fd(reservation.into_raw_fd()) });
        let mut session = PerfSession::new(Box::new(mock));
        let job = session.capture_environment_job();
        assert_eq!(
            std::io::ErrorKind::WouldBlock,
            peer.read(&mut [0]).unwrap_err().kind());
        drop(job);
        assert_eq!(0, peer.read(&mut [0]).unwrap());
    }

    #[test]
    fn it_works() {
        let mock = MockData::new(abi::PERF_SAMPLE_RAW, 0);
        let mut e = Event::new(1, "test".into());
        let format = e.format_mut();

        format.add_field(
            EventField::new(
                "1".into(), "unsigned char".into(),
                LocationType::Static, 0, 1));
        format.add_field(
            EventField::new(
                "2".into(), "unsigned char".into(),
                LocationType::Static, 1, 1));
        format.add_field(
            EventField::new(
                "3".into(), "unsigned char".into(),
                LocationType::Static, 2, 1));

        let mut session = PerfSession::new(Box::new(mock));

        let count = Arc::new(AtomicUsize::new(0));

        let first = format.get_field_ref("1").unwrap();
        let second = format.get_field_ref("2").unwrap();
        let third = format.get_field_ref("3").unwrap();

        e.add_callback(move |data| {
            let format = data.format();
            let event_data = data.event_data();

            let a = format.get_data(first, event_data);
            let b = format.get_data(second, event_data);
            let c = format.get_data(third, event_data);

            assert!(a[0] == 1u8);
            assert!(b[0] == 2u8);
            assert!(c[0] == 3u8);

            count.fetch_add(1, Ordering::Relaxed);

            Ok(())
        });

        session.add_event(e).unwrap();
    }

    fn ksymbol_record(
        time: u64,
        addr: u64,
        len: u32,
        ksym_type: u16,
        flags: u16,
        name: &str) -> Vec<u8> {
        let mut payload = Vec::new();
        let mut record = Vec::new();

        payload.extend_from_slice(&addr.to_ne_bytes());
        payload.extend_from_slice(&len.to_ne_bytes());
        payload.extend_from_slice(&ksym_type.to_ne_bytes());
        payload.extend_from_slice(&flags.to_ne_bytes());
        payload.extend_from_slice(name.as_bytes());
        payload.push(0);

        while payload.len() % 8 != 0 {
            payload.push(0);
        }

        /* sample_id: pid, tid, time, id */
        payload.extend_from_slice(&1234u32.to_ne_bytes());
        payload.extend_from_slice(&1235u32.to_ne_bytes());
        payload.extend_from_slice(&time.to_ne_bytes());
        payload.extend_from_slice(&7u64.to_ne_bytes());

        abi::Header::write(abi::PERF_RECORD_KSYMBOL, 0, &payload, &mut record);

        record
    }

    #[test]
    fn ksymbol_records_parse() {
        let mut mock = MockData::new(
            abi::PERF_SAMPLE_TID | abi::PERF_SAMPLE_TIME | abi::PERF_SAMPLE_ID,
            0);

        let mut attr = perf_event_attr::default();
        attr.sample_type = mock.attr.sample_type;
        attr.flags = abi::FLAG_SAMPLE_ID_ALL;
        mock.attr = Rc::new(attr);

        mock.push(&ksymbol_record(
            100,
            0xffffffffc0001000,
            256,
            abi::PERF_RECORD_KSYMBOL_TYPE_BPF,
            0,
            "bpf_prog_0123456789abcdef_short"));

        mock.push(&ksymbol_record(
            200,
            0xffffffffc0001000,
            256,
            abi::PERF_RECORD_KSYMBOL_TYPE_BPF,
            abi::PERF_RECORD_KSYMBOL_FLAGS_UNREGISTER,
            "bpf_prog_0123456789abcdef_short"));

        mock.push(&ksymbol_record(
            300,
            0xffffffffc0002000,
            64,
            abi::PERF_RECORD_KSYMBOL_TYPE_OOL,
            0,
            "bpf_trampoline_6442491234"));

        let mut session = PerfSession::new(Box::new(mock));
        let time_field = session.time_data_ref();
        let pid_field = session.pid_field_ref();
        let seen = Rc::new(RefCell::new(Vec::new()));
        let seen_cb = seen.clone();
        let event = session.ksymbol_event();
        let fmt = event.format();
        let addr = fmt.get_field_ref_unchecked("addr");
        let len = fmt.get_field_ref_unchecked("len");
        let ksym_type = fmt.get_field_ref_unchecked("ksym_type");
        let flags = fmt.get_field_ref_unchecked("flags");
        let name = fmt.get_field_ref_unchecked("name[]");

        event.add_callback(move |data| {
            let fmt = data.format();
            let full_data = data.full_data();
            let data = data.event_data();

            seen_cb.borrow_mut().push((
                time_field.get_u64(full_data)?,
                pid_field.get_u32(full_data)?,
                fmt.get_u64(addr, data)?,
                fmt.get_u32(len, data)?,
                fmt.get_u16(ksym_type, data)?,
                fmt.get_u16(flags, data)?,
                fmt.get_str(name, data)?.to_string()));

            Ok(())
        });

        session.parse_all().unwrap();

        let seen = seen.borrow();

        assert_eq!(3, seen.len());
        assert_eq!(
            (100, 1234, 0xffffffffc0001000, 256, 1, 0,
             "bpf_prog_0123456789abcdef_short".to_string()),
            seen[0]);
        assert_eq!(200, seen[1].0);
        assert_eq!(abi::PERF_RECORD_KSYMBOL_FLAGS_UNREGISTER, seen[1].5);
        assert_eq!(
            (300, 1234, 0xffffffffc0002000, 64, 2, 0,
             "bpf_trampoline_6442491234".to_string()),
            seen[2]);
    }

    #[test]
    fn malformed_ksymbol_records_do_not_read_the_sample_trailer() {
        let mut mock = MockData::new(
            abi::PERF_SAMPLE_TID | abi::PERF_SAMPLE_TIME | abi::PERF_SAMPLE_ID, 0);
        let mut attr = perf_event_attr::default();
        attr.sample_type = mock.attr.sample_type;
        attr.flags = abi::FLAG_SAMPLE_ID_ALL;
        mock.attr = Rc::new(attr);

        for body in [vec![0; 8], [vec![0; 16], vec![b'x'; 8]].concat()] {
            let mut payload = body;
            payload.extend_from_slice(&[0; 24]);
            let mut record = Vec::new();
            abi::Header::write(abi::PERF_RECORD_KSYMBOL, 0, &payload, &mut record);
            mock.push(&record);
        }
        let mut short_record = Vec::new();
        abi::Header::write(abi::PERF_RECORD_KSYMBOL, 0, &[0; 4], &mut short_record);
        mock.push(&short_record);
        let mut truncated = ksymbol_record(90, 1, 64, abi::PERF_RECORD_KSYMBOL_TYPE_BPF, 0, "valid");
        let declared_size = u16::from_ne_bytes(truncated[6..8].try_into().unwrap()) + 8;
        truncated[6..8].copy_from_slice(&declared_size.to_ne_bytes());
        mock.push(&truncated);
        mock.push(&ksymbol_record(100, 1, 64, abi::PERF_RECORD_KSYMBOL_TYPE_BPF, 0, "valid"));

        let mut session = PerfSession::new(Box::new(mock));
        let seen = Rc::new(RefCell::new(Vec::new()));
        let seen_cb = seen.clone();
        let malformed = Rc::new(RefCell::new(0));
        let malformed_cb = malformed.clone();
        session.malformed_ksymbol_event().add_callback(move |_| {
            *malformed_cb.borrow_mut() += 1;
            Err(anyhow::anyhow!("malformed callback"))
        });
        let errors = Rc::new(RefCell::new(Vec::new()));
        let errors_cb = errors.clone();
        session.set_event_error_callback(move |event, _| {
            errors_cb.borrow_mut().push(event.name().to_owned());
        });
        let event = session.ksymbol_event();
        let name = event.format().get_field_ref_unchecked("name[]");
        event.add_callback(move |data| {
            seen_cb.borrow_mut().push(data.format().get_str(name, data.event_data())?.to_string());
            Ok(())
        });
        session.parse_all().unwrap();
        assert_eq!(4, *malformed.borrow());
        assert_eq!(vec!["__malformed_ksymbol"; 4], *errors.borrow());
        assert_eq!(&["valid"], seen.borrow().as_slice());
    }

    #[test]
    fn mock_data_sanity() {
        let mut mock = MockData::new(0, 0);
        let mut data: Vec<u8> = Vec::new();

        data.push(1);
        mock.push(data.as_slice());
        data.clear();

        data.push(2);
        mock.push(data.as_slice());
        data.clear();

        data.push(3);
        mock.push(data.as_slice());
        data.clear();
        drop(data);

        let timeout = Duration::from_millis(100);

        let first = mock.read(timeout).unwrap();
        assert_eq!(1, first.raw_data[0]);
        assert_eq!(1, first.raw_data.len());

        let second = mock.read(timeout).unwrap();
        assert_eq!(2, second.raw_data[0]);
        assert_eq!(1, second.raw_data.len());

        let third = mock.read(timeout).unwrap();
        assert_eq!(3, third.raw_data[0]);
        assert_eq!(1, third.raw_data.len());

        assert!(mock.read(timeout).is_none());
        assert!(!mock.more());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn perf_fds_empty_for_mock_source() {
        /* The default PerfDataSource::perf_fds() impl returns an empty
         * list; sources that don't manage per-CPU perf fds (such as
         * MockData) must inherit that behavior. */
        let mock = MockData::new(0, 0);
        let session = PerfSession::new(Box::new(mock));
        assert!(session.perf_fds().is_empty());
    }

    #[test]
    fn mock_data_perf_session() {
        let count = Arc::new(AtomicUsize::new(0));

        let sample_format =
            abi::PERF_SAMPLE_TIME |
            abi::PERF_SAMPLE_RAW;

        /* Create our mock data */
        let mut mock = MockData::new(sample_format, 0);
        let mut perf_data = Vec::new();
        let mut raw_data = Vec::new();
        let mut event_data = Vec::new();

        let id: u16 = 1;
        let magic: u64 = 1234;
        let time: u64 = 4321;

        /* Our actual event payload (common_type + magic fields) */
        event_data.extend_from_slice(&id.to_ne_bytes());
        event_data.extend_from_slice(&magic.to_ne_bytes());

        /* PERF_SAMPLE_TIME DataField within perf */
        Sample::write_time(time, &mut raw_data);

        /* PERF_SAMPLE_RAW DataField withn perf */
        let raw_len = event_data.len() as u32;
        let field_size = 4 + event_data.len();
        let aligned_field_size = abi::align_to_perf_record(field_size);
        raw_data.extend_from_slice(&raw_len.to_ne_bytes());
        raw_data.extend_from_slice(event_data.as_slice());
        let padding = aligned_field_size - field_size;
        if padding > 0 {
            raw_data.resize(raw_data.len() + padding, 0);
        }

        /* Perf header that encapsulates the above data as a PERF_RECORD_SAMPLE */
        Header::write(abi::PERF_RECORD_SAMPLE, 0, raw_data.as_slice(), &mut perf_data);
        mock.push(perf_data.as_slice());
        perf_data.clear();

        /* Create session with our mock data */
        let mut session = PerfSession::new(Box::new(mock));

        /* Create a Mock event that describes our mock data */
        let mut e = Event::new(id as usize, "test".into());
        let format = e.format_mut();

        format.add_field(
            EventField::new(
                "common_type".into(), "unsigned short".into(),
                LocationType::Static, 0, 2));

        format.add_field(
            EventField::new(
                "magic".into(), "u64".into(),
                LocationType::Static, 2, 8));

        /* Params we want to capture in the closure/callback */
        let callback_count = Arc::clone(&count);
        let time_data = session.time_data_ref();
        let magic_ref = format.get_field_ref("magic").unwrap();

        /* Parse upon being read with this code */
        e.add_callback(move |data| {
            let full_data = data.full_data();
            let format = data.format();
            let event_data = data.event_data();

            let read_time = time_data.try_get_u64(full_data).unwrap();
            let read_magic = format.try_get_u64(magic_ref, event_data).unwrap();

            assert_eq!(4321, read_time);
            assert_eq!(1234, read_magic);

            callback_count.fetch_add(1, Ordering::Relaxed);

            Ok(())
        });

        /* Add the event to the session now that we setup the rules */
        session.add_event(e).unwrap();

        /* Parse until more() returns false in the source (MockData) */
        session.parse_all().unwrap();

        /* Ensure we only saw 1 event and our assert checks ran */
        assert_eq!(count.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn mock_data_perf_session_raw_aligned_with_following_cpu() {
        let count = Arc::new(AtomicUsize::new(0));

        let sample_format =
            abi::PERF_SAMPLE_RAW |
            abi::PERF_SAMPLE_CPU;

        let mut mock = MockData::new(sample_format, 0);
        let mut perf_data = Vec::new();
        let mut raw_data = Vec::new();
        let mut event_data = Vec::new();

        let id: u16 = 1;
        let marker: u8 = 0xAB;
        let cpu: u32 = 7;

        event_data.extend_from_slice(&id.to_ne_bytes());
        event_data.push(marker);

        /* PERF_SAMPLE_CPU (u32 cpu + u32 reserved) */
        raw_data.extend_from_slice(&cpu.to_ne_bytes());
        raw_data.extend_from_slice(&0u32.to_ne_bytes());

        /* PERF_SAMPLE_RAW data field with alignment padding */
        let raw_len = event_data.len() as u32;
        let field_size = 4 + event_data.len();
        let aligned_field_size = abi::align_to_perf_record(field_size);
        raw_data.extend_from_slice(&raw_len.to_ne_bytes());
        raw_data.extend_from_slice(event_data.as_slice());
        let padding = aligned_field_size - field_size;
        if padding > 0 {
            raw_data.resize(raw_data.len() + padding, 0);
        }
        assert_eq!(16, raw_data.len());

        Header::write(abi::PERF_RECORD_SAMPLE, 0, raw_data.as_slice(), &mut perf_data);
        mock.push(perf_data.as_slice());

        let mut session = PerfSession::new(Box::new(mock));

        let mut e = Event::new(id as usize, "test".into());
        let format = e.format_mut();
        format.add_field(
            EventField::new(
                "common_type".into(), "unsigned short".into(),
                LocationType::Static, 0, 2));
        format.add_field(
            EventField::new(
                "marker".into(), "unsigned char".into(),
                LocationType::Static, 2, 1));

        let cpu_data = session.cpu_data_ref();
        let callback_count = Arc::clone(&count);
        let marker_ref = format.get_field_ref("marker").unwrap();

        e.add_callback(move |data| {
            let read_marker = data.format().get_data(marker_ref, data.event_data());
            let read_cpu = cpu_data.try_get_u32(data.full_data()).unwrap();

            assert_eq!(marker, read_marker[0]);
            assert_eq!(cpu, read_cpu);

            callback_count.fetch_add(1, Ordering::Relaxed);
            Ok(())
        });

        session.add_event(e).unwrap();
        session.parse_all().unwrap();
        assert_eq!(1, count.load(Ordering::Relaxed));
    }

    /// Build a minimal PERF_RECORD_SAMPLE carrying PERF_SAMPLE_TIME and
    /// PERF_SAMPLE_RAW (common_type + magic) into `mock`.
    fn push_sample(
        mock: &mut MockData,
        id: u16,
        magic: u64,
        time: u64) {
        let mut perf_data = Vec::new();
        let mut raw_data = Vec::new();
        let mut event_data = Vec::new();

        event_data.extend_from_slice(&id.to_ne_bytes());
        event_data.extend_from_slice(&magic.to_ne_bytes());

        Sample::write_time(time, &mut raw_data);

        let raw_len = event_data.len() as u32;
        let field_size = 4 + event_data.len();
        let aligned_field_size = abi::align_to_perf_record(field_size);
        raw_data.extend_from_slice(&raw_len.to_ne_bytes());
        raw_data.extend_from_slice(event_data.as_slice());
        let padding = aligned_field_size - field_size;
        if padding > 0 {
            raw_data.resize(raw_data.len() + padding, 0);
        }

        Header::write(abi::PERF_RECORD_SAMPLE, 0, raw_data.as_slice(), &mut perf_data);
        mock.push(perf_data.as_slice());
    }

    #[test]
    fn parse_for_cpu_drains_matching_cpu() {
        let sample_format = abi::PERF_SAMPLE_TIME | abi::PERF_SAMPLE_RAW;

        let id: u16 = 1;
        let cpu: u32 = 3;

        let mut mock = MockData::new(sample_format, 0);
        mock.set_cpu(cpu);
        push_sample(&mut mock, id, 1234, 4321);

        let mut session = PerfSession::new(Box::new(mock));

        let mut e = Event::new(id as usize, "test".into());
        let format = e.format_mut();

        format.add_field(
            EventField::new(
                "common_type".into(), "unsigned short".into(),
                LocationType::Static, 0, 2));
        format.add_field(
            EventField::new(
                "magic".into(), "u64".into(),
                LocationType::Static, 2, 8));

        let count = Arc::new(AtomicUsize::new(0));
        let callback_count = Arc::clone(&count);
        let magic_ref = format.get_field_ref("magic").unwrap();

        e.add_callback(move |data| {
            let read_magic = data.format()
                .try_get_u64(magic_ref, data.event_data())
                .unwrap();

            assert_eq!(1234, read_magic);

            callback_count.fetch_add(1, Ordering::Relaxed);

            Ok(())
        });

        session.add_event(e).unwrap();

        /* Draining the matching CPU fires the callback exactly once. */
        session.parse_for_cpu(cpu).unwrap();
        assert_eq!(1, count.load(Ordering::Relaxed));

        /* The ring is now drained, so a second call is a no-op. */
        session.parse_for_cpu(cpu).unwrap();
        assert_eq!(1, count.load(Ordering::Relaxed));
    }

    #[test]
    fn parse_for_cpu_unknown_cpu_returns_error() {
        /* The mock only owns cpu=0; any other CPU has no ring and must
         * surface as ParseForCpuError::UnknownCpu rather than silently
         * doing nothing. */
        let mock = MockData::new(0, 0);
        let mut session = PerfSession::new(Box::new(mock));

        match session.parse_for_cpu(7) {
            Err(ParseForCpuError::UnknownCpu(cpu)) => assert_eq!(7, cpu),
            other => panic!("expected UnknownCpu(7), got {other:?}"),
        }
    }
    #[test]
    fn mock_data_cgroup_field() {
        let count = Arc::new(AtomicUsize::new(0));

        let sample_format =
            abi::PERF_SAMPLE_TIME |
            abi::PERF_SAMPLE_CGROUP |
            abi::PERF_SAMPLE_RAW;

        let mut mock = MockData::new(sample_format, 0);
        let mut perf_data = Vec::new();
        let mut raw_data = Vec::new();

        let id: u16 = 1;
        let time: u64 = 9999;
        let cgroup_id: u64 = 404228;

        /* PERF_SAMPLE_TIME */
        Sample::write_time(time, &mut raw_data);

        /* PERF_SAMPLE_RAW */
        let id_bytes = id.to_ne_bytes();
        let field_size = 4 + id_bytes.len();
        raw_data.extend_from_slice(&(id_bytes.len() as u32).to_ne_bytes());
        raw_data.extend_from_slice(&id_bytes);
        raw_data.resize(raw_data.len() + abi::align_to_perf_record(field_size) - field_size, 0);

        /* PERF_SAMPLE_CGROUP */
        raw_data.extend_from_slice(&cgroup_id.to_ne_bytes());

        Header::write(abi::PERF_RECORD_SAMPLE, 0, raw_data.as_slice(), &mut perf_data);
        mock.push(perf_data.as_slice());

        let mut session = PerfSession::new(Box::new(mock));
        let mut e = Event::new(id as usize, "test".into());

        let cgroup_data = session.cgroup_data_ref();
        let time_data = session.time_data_ref();
        let callback_count = Arc::clone(&count);

        e.add_callback(move |data| {
            let full_data = data.full_data();

            assert_eq!(Some(time), time_data.try_get_u64(full_data));
            assert_eq!(Some(cgroup_id), cgroup_data.try_get_u64(full_data));

            callback_count.fetch_add(1, Ordering::Relaxed);
            Ok(())
        });

        session.add_event(e).unwrap();
        session.parse_all().unwrap();
        assert_eq!(1, count.load(Ordering::Relaxed));
    }

}
