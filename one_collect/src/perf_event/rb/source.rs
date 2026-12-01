// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

#[cfg(target_os = "linux")]
use std::os::fd::BorrowedFd;

use tracing::{debug, info, trace, warn};

use super::*;

type BoxedBuilderHook = Box<dyn FnOnce(&mut RingBufSessionBuilder)>;
type BoxedSessionHook = Box<dyn FnOnce(&mut PerfSession)>;

struct RingBufSessionHook {
    builder_hook: Option<BoxedBuilderHook>,
    session_hook: Option<BoxedSessionHook>,
}

impl RingBufSessionHook {
    pub(crate) fn new(
        builder_hook: impl FnOnce(&mut RingBufSessionBuilder) + 'static,
        session_hook: impl FnOnce(&mut PerfSession) + 'static) -> Self {
        Self {
            builder_hook: Some(Box::new(builder_hook)),
            session_hook: Some(Box::new(session_hook)),
        }
    }

    pub(crate) fn builder_hook(&mut self) -> Option<BoxedBuilderHook> {
        self.builder_hook.take()
    }

    pub(crate) fn session_hook(&mut self) -> Option<BoxedSessionHook> {
        self.session_hook.take()
    }
}

pub struct RingBufSessionBuilder {
    pages: usize,
    target_pids: Option<Vec<i32>>,
    target_cpus: Option<Vec<u16>>,
    wakeup_watermark: Option<u32>,
    kernel_builder: Option<RingBufBuilder<Kernel>>,
    event_builder: Option<RingBufBuilder<Tracepoint>>,
    profiling_builder: Option<RingBufBuilder<Profiling>>,
    cswitch_builder: Option<RingBufBuilder<ContextSwitches>>,
    soft_page_faults_builder: Option<RingBufBuilder<PageFaults>>,
    hard_page_faults_builder: Option<RingBufBuilder<PageFaults>>,
    bpf_builder: Option<RingBufBuilder<Bpf>>,
    hooks: Option<Vec<RingBufSessionHook>>,
}

impl Default for RingBufSessionBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl RingBufSessionBuilder {
    pub fn new() -> Self {
        Self {
            pages: 1,
            target_pids: None,
            target_cpus: None,
            wakeup_watermark: None,
            kernel_builder: None,
            event_builder: None,
            profiling_builder: None,
            cswitch_builder: None,
            soft_page_faults_builder: None,
            hard_page_faults_builder: None,
            bpf_builder: None,
            hooks: None,
        }
    }

    pub fn with_target_pid(
        &mut self,
        pid: i32) -> Self {
        let pids = match self.target_pids.take() {
            Some(mut pids) => {
                pids.push(pid);
                Some(pids)
            },
            None => {
                let mut pids = Vec::new();
                pids.push(pid);
                Some(pids)
            },
        };

        Self {
            pages: self.pages,
            target_pids: pids,
            target_cpus: self.target_cpus.take(),
            wakeup_watermark: self.wakeup_watermark,
            kernel_builder: self.kernel_builder.take(),
            event_builder: self.event_builder.take(),
            profiling_builder: self.profiling_builder.take(),
            cswitch_builder: self.cswitch_builder.take(),
            bpf_builder: self.bpf_builder.take(),
            soft_page_faults_builder: self.soft_page_faults_builder.take(),
            hard_page_faults_builder: self.hard_page_faults_builder.take(),
            hooks: self.hooks.take(),
        }
    }

    pub fn with_target_cpu(
        &mut self,
        cpu: u16) -> Self {
        let cpus = match self.target_cpus.take() {
            Some(mut cpus) => {
                cpus.push(cpu);
                Some(cpus)
            },
            None => {
                let mut cpus = Vec::new();
                cpus.push(cpu);
                Some(cpus)
            },
        };

        Self {
            pages: self.pages,
            target_pids: self.target_pids.take(),
            target_cpus: cpus,
            wakeup_watermark: self.wakeup_watermark,
            kernel_builder: self.kernel_builder.take(),
            event_builder: self.event_builder.take(),
            profiling_builder: self.profiling_builder.take(),
            cswitch_builder: self.cswitch_builder.take(),
            bpf_builder: self.bpf_builder.take(),
            soft_page_faults_builder: self.soft_page_faults_builder.take(),
            hard_page_faults_builder: self.hard_page_faults_builder.take(),
            hooks: self.hooks.take(),
        }
    }

    pub fn with_page_count(
        &mut self,
        pages: usize) -> Self {
        Self {
            pages,
            target_pids: self.target_pids.take(),
            target_cpus: self.target_cpus.take(),
            wakeup_watermark: self.wakeup_watermark,
            kernel_builder: self.kernel_builder.take(),
            event_builder: self.event_builder.take(),
            profiling_builder: self.profiling_builder.take(),
            cswitch_builder: self.cswitch_builder.take(),
            bpf_builder: self.bpf_builder.take(),
            soft_page_faults_builder: self.soft_page_faults_builder.take(),
            hard_page_faults_builder: self.hard_page_faults_builder.take(),
            hooks: self.hooks.take(),
        }
    }

    /// Configure the kernel to defer marking a per-CPU perf fd readable
    /// until at least `bytes` of data have accumulated in its ring
    /// buffer.
    ///
    /// A larger watermark amortizes wakeup cost in exchange for
    /// additional latency. Use a nonzero watermark to wake for
    /// non-sample records, such as kernel task records.
    ///
    /// The default [`PerfSession`] read loop waits on the per-CPU perf
    /// fds when drained, up to its configured read timeout. This setting
    /// also applies to consumers waiting via `epoll(2)` or
    /// `tokio::io::unix::AsyncFd`.
    ///
    /// `bytes` must be strictly smaller than the per-CPU ring data area
    /// configured by [`Self::with_page_count`]; otherwise the kernel
    /// would never reach the watermark and the fd would never be marked
    /// readable. [`Self::build`] returns an error if this constraint is
    /// violated.
    ///
    /// A value of `0` uses the kernel's default watermark behavior.
    pub fn with_wakeup_watermark(
        &mut self,
        bytes: u32) -> Self {
        Self {
            pages: self.pages,
            target_pids: self.target_pids.take(),
            target_cpus: self.target_cpus.take(),
            wakeup_watermark: Some(bytes),
            kernel_builder: self.kernel_builder.take(),
            event_builder: self.event_builder.take(),
            profiling_builder: self.profiling_builder.take(),
            cswitch_builder: self.cswitch_builder.take(),
            bpf_builder: self.bpf_builder.take(),
            soft_page_faults_builder: self.soft_page_faults_builder.take(),
            hard_page_faults_builder: self.hard_page_faults_builder.take(),
            hooks: self.hooks.take(),
        }
    }

    pub fn with_kernel_events(
        &mut self,
        builder: RingBufBuilder<Kernel>) -> Self {
        Self {
            pages: self.pages,
            target_pids: self.target_pids.take(),
            target_cpus: self.target_cpus.take(),
            wakeup_watermark: self.wakeup_watermark,
            kernel_builder: Some(builder),
            event_builder: self.event_builder.take(),
            profiling_builder: self.profiling_builder.take(),
            cswitch_builder: self.cswitch_builder.take(),
            bpf_builder: self.bpf_builder.take(),
            soft_page_faults_builder: self.soft_page_faults_builder.take(),
            hard_page_faults_builder: self.hard_page_faults_builder.take(),
            hooks: self.hooks.take(),
        }
    }

    pub fn take_kernel_events(
        &mut self) -> Option<RingBufBuilder<Kernel>> {
        self.kernel_builder.take()
    }

    pub fn replace_kernel_events(
        &mut self,
        builder: RingBufBuilder<Kernel>) -> Option<RingBufBuilder<Kernel>> {
        self.kernel_builder.replace(builder)
    }

    pub fn with_tracepoint_events(
        &mut self,
        builder: RingBufBuilder<Tracepoint>) -> Self {
        Self {
            pages: self.pages,
            target_pids: self.target_pids.take(),
            target_cpus: self.target_cpus.take(),
            wakeup_watermark: self.wakeup_watermark,
            kernel_builder: self.kernel_builder.take(),
            event_builder: Some(builder),
            profiling_builder: self.profiling_builder.take(),
            cswitch_builder: self.cswitch_builder.take(),
            bpf_builder: self.bpf_builder.take(),
            soft_page_faults_builder: self.soft_page_faults_builder.take(),
            hard_page_faults_builder: self.hard_page_faults_builder.take(),
            hooks: self.hooks.take(),
        }
    }

    pub fn take_tracepoint_events(
        &mut self) -> Option<RingBufBuilder<Tracepoint>> {
        self.event_builder.take()
    }

    pub fn replace_tracepoint_events(
        &mut self,
        builder: RingBufBuilder<Tracepoint>) -> Option<RingBufBuilder<Tracepoint>> {
        self.event_builder.replace(builder)
    }

    pub fn with_profiling_events(
        &mut self,
        builder: RingBufBuilder<Profiling>) -> Self {
        Self {
            pages: self.pages,
            target_pids: self.target_pids.take(),
            target_cpus: self.target_cpus.take(),
            wakeup_watermark: self.wakeup_watermark,
            kernel_builder: self.kernel_builder.take(),
            event_builder: self.event_builder.take(),
            profiling_builder: Some(builder),
            cswitch_builder: self.cswitch_builder.take(),
            bpf_builder: self.bpf_builder.take(),
            soft_page_faults_builder: self.soft_page_faults_builder.take(),
            hard_page_faults_builder: self.hard_page_faults_builder.take(),
            hooks: self.hooks.take(),
        }
    }

    pub fn take_profiling_events(
        &mut self) -> Option<RingBufBuilder<Profiling>> {
        self.profiling_builder.take()
    }

    pub fn replace_profiling_events(
        &mut self,
        builder: RingBufBuilder<Profiling>) -> Option<RingBufBuilder<Profiling>> {
        self.profiling_builder.replace(builder)
    }

    pub fn with_cswitch_events(
        &mut self,
        builder: RingBufBuilder<ContextSwitches>) -> Self {
        Self {
            pages: self.pages,
            target_pids: self.target_pids.take(),
            target_cpus: self.target_cpus.take(),
            wakeup_watermark: self.wakeup_watermark,
            kernel_builder: self.kernel_builder.take(),
            event_builder: self.event_builder.take(),
            profiling_builder: self.profiling_builder.take(),
            cswitch_builder: Some(builder),
            bpf_builder: self.bpf_builder.take(),
            soft_page_faults_builder: self.soft_page_faults_builder.take(),
            hard_page_faults_builder: self.hard_page_faults_builder.take(),
            hooks: self.hooks.take(),
        }
    }

    pub fn take_cswitch_events(
        &mut self) -> Option<RingBufBuilder<ContextSwitches>> {
        self.cswitch_builder.take()
    }

    pub fn replace_cswitch_events(
        &mut self,
        builder: RingBufBuilder<ContextSwitches>) -> Option<RingBufBuilder<ContextSwitches>> {
        self.cswitch_builder.replace(builder)
    }

    pub fn with_bpf_events(
        &mut self,
        builder: RingBufBuilder<Bpf>) -> Self {
        Self {
            pages: self.pages,
            target_pids: self.target_pids.take(),
            target_cpus: self.target_cpus.take(),
            wakeup_watermark: self.wakeup_watermark,
            kernel_builder: self.kernel_builder.take(),
            event_builder: self.event_builder.take(),
            profiling_builder: self.profiling_builder.take(),
            cswitch_builder: self.cswitch_builder.take(),
            bpf_builder: Some(builder),
            soft_page_faults_builder: self.soft_page_faults_builder.take(),
            hard_page_faults_builder: self.hard_page_faults_builder.take(),
            hooks: self.hooks.take(),
        }
    }

    pub fn take_bpf_events(
        &mut self) -> Option<RingBufBuilder<Bpf>> {
        self.bpf_builder.take()
    }

    pub fn replace_bpf_events(
        &mut self,
        builder: RingBufBuilder<Bpf>) -> Option<RingBufBuilder<Bpf>> {
        self.bpf_builder.replace(builder)
    }

    pub fn with_soft_page_faults_events(
        &mut self,
        builder: RingBufBuilder<PageFaults>) -> Self {
        Self {
            pages: self.pages,
            target_pids: self.target_pids.take(),
            target_cpus: self.target_cpus.take(),
            wakeup_watermark: self.wakeup_watermark,
            kernel_builder: self.kernel_builder.take(),
            event_builder: self.event_builder.take(),
            profiling_builder: self.profiling_builder.take(),
            cswitch_builder: self.cswitch_builder.take(),
            bpf_builder: self.bpf_builder.take(),
            soft_page_faults_builder: Some(builder),
            hard_page_faults_builder: self.hard_page_faults_builder.take(),
            hooks: self.hooks.take(),
        }
    }

    pub fn take_soft_page_faults_events(
        &mut self) -> Option<RingBufBuilder<PageFaults>> {
        self.soft_page_faults_builder.take()
    }

    pub fn replace_soft_page_faults_events(
        &mut self,
        builder: RingBufBuilder<PageFaults>) -> Option<RingBufBuilder<PageFaults>> {
        self.soft_page_faults_builder.replace(builder)
    }

    pub fn with_hard_page_faults_events(
        &mut self,
        builder: RingBufBuilder<PageFaults>) -> Self {
        Self {
            pages: self.pages,
            target_pids: self.target_pids.take(),
            target_cpus: self.target_cpus.take(),
            wakeup_watermark: self.wakeup_watermark,
            kernel_builder: self.kernel_builder.take(),
            event_builder: self.event_builder.take(),
            profiling_builder: self.profiling_builder.take(),
            cswitch_builder: self.cswitch_builder.take(),
            bpf_builder: self.bpf_builder.take(),
            soft_page_faults_builder: self.soft_page_faults_builder.take(),
            hard_page_faults_builder: Some(builder),
            hooks: self.hooks.take(),
        }
    }

    pub fn take_hard_page_faults_events(
        &mut self) -> Option<RingBufBuilder<PageFaults>> {
        self.hard_page_faults_builder.take()
    }

    pub fn replace_hard_page_faults_events(
        &mut self,
        builder: RingBufBuilder<PageFaults>) -> Option<RingBufBuilder<PageFaults>> {
        self.hard_page_faults_builder.replace(builder)
    }

    pub fn with_hooks(
        &mut self,
        builder_hook: impl FnOnce(&mut RingBufSessionBuilder) + 'static,
        session_hook: impl FnOnce(&mut PerfSession) + 'static) -> Self {
        let mut hooks = self.hooks.take().unwrap_or_default();

        hooks.push(
            RingBufSessionHook::new(
                Box::new(builder_hook),
                Box::new(session_hook)));

        Self {
            pages: self.pages,
            target_pids: self.target_pids.take(),
            target_cpus: self.target_cpus.take(),
            wakeup_watermark: self.wakeup_watermark,
            kernel_builder: self.kernel_builder.take(),
            event_builder: self.event_builder.take(),
            profiling_builder: self.profiling_builder.take(),
            cswitch_builder: self.cswitch_builder.take(),
            bpf_builder: self.bpf_builder.take(),
            soft_page_faults_builder: self.soft_page_faults_builder.take(),
            hard_page_faults_builder: self.hard_page_faults_builder.take(),
            hooks: Some(hooks),
        }
    }

    pub fn build(&mut self) -> IOResult<PerfSession> {
        debug!(
            "RingBufSessionBuilder::build: pages={}, target_pids={:?}",
            self.pages, self.target_pids
        );

        let mut hooks = self.hooks.take();

        if let Some(hooks) = &mut hooks {
            for hook in hooks {
                if let Some(hook) = hook.builder_hook() {
                    (hook)(self);
                }
            }
        }

        /* Apply wakeup watermark to the kernel/leader perf_event_attr. The
         * leader fd is the one the kernel wakes when data lands in its
         * per-CPU ring; all other event types redirect into the same
         * ring, so the leader's watermark covers them.
         *
         * The watermark must be strictly smaller than the per-CPU ring
         * data area (see `ring_data_bytes`). The kernel does not validate
         * this at `perf_event_open()` time and silently never wakes the fd
         * if the watermark cannot be reached, so we reject the
         * misconfiguration here. */
        if let Some(bytes) = self.wakeup_watermark.take() {
            let ring_bytes = ring_data_bytes(self.pages);

            if (bytes as usize) >= ring_bytes {
                let msg = format!(
                    "wakeup_watermark ({} bytes) must be smaller than the \
                     per-CPU ring data area ({} bytes from {} pages); the \
                     kernel would never wake the perf fds",
                    bytes, ring_bytes, self.pages);
                warn!("RingBufSessionBuilder::build: {}", msg);
                return Err(io_error(&msg));
            }

            let mut kernel = self.kernel_builder
                .take()
                .unwrap_or_else(RingBufBuilder::for_kernel);

            kernel.set_wakeup_watermark(bytes);
            self.kernel_builder = Some(kernel);

            debug!(
                "RingBufSessionBuilder::build: wakeup_watermark applied, bytes={}, ring_bytes={}",
                bytes, ring_bytes);
        }

        let mut source = RingBufDataSource::new(
            self.pages,
            self.target_pids.take(),
            self.target_cpus.take(),
            self.kernel_builder.take(),
            self.event_builder.take(),
            self.profiling_builder.take(),
            self.cswitch_builder.take(),
            self.bpf_builder.take(),
            self.soft_page_faults_builder.take(),
            self.hard_page_faults_builder.take());

        source.build()?;

        let mut session = PerfSession::new(Box::new(source));

        if let Some(hooks) = &mut hooks {
            for hook in hooks {
                if let Some(hook) = hook.session_hook() {
                    (hook)(&mut session);
                }
            }
        }

        info!("PerfSession created successfully");

        Ok(session)
    }
}

pub struct RingBufDataSource {
    readers: Vec<CpuRingReader>,
    cursors: Vec<CpuRingCursor>,
    temp: Vec<u8>,
    leader_ids: HashMap<u32, u64>,
    ring_bufs: HashMap<u64, CpuRingBuf>,
    pages: usize,
    enabled: bool,
    target_pids: Option<Vec<i32>>,
    target_cpus: Option<Vec<u16>>,
    all_cpu_events: bool,
    kernel_builder: Option<RingBufBuilder<Kernel>>,
    event_builder: Option<RingBufBuilder<Tracepoint>>,
    profiling_builder: Option<RingBufBuilder<Profiling>>,
    cswitch_builder: Option<RingBufBuilder<ContextSwitches>>,
    bpf_builder: Option<RingBufBuilder<Bpf>>,
    soft_page_faults_builder: Option<RingBufBuilder<PageFaults>>,
    hard_page_faults_builder: Option<RingBufBuilder<PageFaults>>,
    next_time: Option<u64>,
    oldest_cpu: Option<usize>,
    cpu_to_reader_index: Vec<Option<usize>>,
    // Windows rustdoc includes this module without the Linux libc dependency.
    #[cfg(target_os = "linux")]
    wait_fds: Vec<pollfd>,
    in_process_ring_buf: Option<InProcessRingBuf>,
}

impl RingBufDataSource {
    fn new(
        pages: usize,
        target_pids: Option<Vec<i32>>,
        target_cpus: Option<Vec<u16>>,
        kernel_builder: Option<RingBufBuilder<Kernel>>,
        event_builder: Option<RingBufBuilder<Tracepoint>>,
        profiling_builder: Option<RingBufBuilder<Profiling>>,
        cswitch_builder: Option<RingBufBuilder<ContextSwitches>>,
        bpf_builder: Option<RingBufBuilder<Bpf>>,
        soft_page_faults_builder: Option<RingBufBuilder<PageFaults>>,
        hard_page_faults_builder: Option<RingBufBuilder<PageFaults>>) -> Self {
        let all_cpu_events = kernel_builder.as_ref()
            .is_some_and(RingBufBuilder::captures_all_cpu_records);
        Self {
            readers: Vec::new(),
            cursors: Vec::new(),
            temp: Vec::new(),
            leader_ids: HashMap::new(),
            ring_bufs: HashMap::new(),
            pages,
            target_pids,
            target_cpus,
            all_cpu_events,
            kernel_builder,
            event_builder,
            profiling_builder,
            cswitch_builder,
            bpf_builder,
            soft_page_faults_builder,
            hard_page_faults_builder,
            next_time: None,
            oldest_cpu: None,
            cpu_to_reader_index: Vec::new(),
            #[cfg(target_os = "linux")]
            wait_fds: Vec::new(),
            enabled: false,
            in_process_ring_buf: None,
        }
    }

    fn add_cpu_bufs(
        target_pid: Option<i32>,
        target_cpus: &Option<Vec<u16>>,
        leader_ids: &HashMap<u32, u64>,
        ring_bufs: &mut HashMap<u64, CpuRingBuf>,
        common_buf: &CommonRingBuf,
        mut fds: Option<&mut Vec<PerfDataFile>>) -> IOResult<()> {
        /*
         * Utility function to allocate per-cpu buffers and
         * redirect them to the kernel leader buffers on the
         * same CPU.
         */
        for i in 0..cpu_count() {
            /* Only enable online/target CPUs */
            if let Some(target_cpus) = target_cpus {
                if !target_cpus.contains(&(i as u16)) {
                    continue;
                }
            }

            let leader_id = leader_ids[&i];
            let leader = &ring_bufs[&leader_id];
            let mut cpu_buf = common_buf.for_cpu(i);

            cpu_buf.open(target_pid)?;

            match cpu_buf.id() {
                Some(id) => {
                    cpu_buf.redirect_to(leader)?;

                    if let Some(fds) = fds.as_mut() {
                        fds.push(
                            PerfDataFile::new(
                                id,
                                cpu_buf.fd.unwrap()));
                    }

                    debug!(
                        "add_cpu_bufs: cpu={}, id={}, leader_id={}, target_pid={:?}",
                        i, id, leader_id, target_pid
                    );

                    ring_bufs.insert(id, cpu_buf);
                },
                None => {
                    warn!(
                        "add_cpu_bufs failed: no buffer ID returned, cpu={}, target_pid={:?}",
                        i, target_pid
                    );
                    return Err(io_error(
                        "Internal error getting buffer ID."));
                }
            }
        }

        Ok(())
    }

    fn set_new_bufs_filter(
        ring_bufs: &HashMap<u64, CpuRingBuf>,
        before: &HashSet<u64>,
        mut set_filter: impl FnMut(&CpuRingBuf) -> IOResult<()>) -> IOResult<()> {
        for (id, buf) in ring_bufs.iter() {
            if before.contains(id) {
                continue;
            }

            if let Err(err) = set_filter(buf) {
                warn!(
                    "set_new_bufs_filter: failed to set perf filter, cpu={}, id={}: {}",
                    buf.cpu, id, err
                );
                return Err(err);
            }
        }

        Ok(())
    }

    fn remove_new_bufs(
        ring_bufs: &mut HashMap<u64, CpuRingBuf>,
        before: &HashSet<u64>) {
        ring_bufs.retain(|id, _| before.contains(id));
    }

    fn add_process_exit_tasks(
        pids: &[i32],
        ring_bufs: &mut HashMap<u64, CpuRingBuf>,
        mut add: impl FnMut(i32, &mut HashMap<u64, CpuRingBuf>) -> IOResult<()>) -> IOResult<()> {
        for &pid in pids {
            let before = ring_bufs.keys().copied().collect();
            if let Err(error) = add(pid, ring_bufs) {
                if error.raw_os_error() != Some(libc::ESRCH) {
                    return Err(error);
                }
                Self::remove_new_bufs(ring_bufs, &before);
                debug!("Process-exit target disappeared: tid={}", pid);
            }
        }
        Ok(())
    }

    fn tasks_for_pids(pids: &mut Vec<i32>) {
        let mut tasks = HashSet::new();

        /* Find all unique tasks IDs */
        for pid in pids.drain(..) {
            tasks.insert(pid);

            procfs::iter_proc_tasks(
                pid as u32,
                |task| { tasks.insert(task as i32); });
        }

        /* Update PIDs with unique tasks */
        for task in tasks.drain() {
            pids.push(task);
        }
    }

    fn build(&mut self) -> IOResult<()> {
        debug!(
            "RingBufDataSource::build: pages={}, target_pids={:?}",
            self.pages, self.target_pids
        );

        /* Always required */
        let common = self.kernel_builder
            .get_or_insert_with(RingBufBuilder::for_kernel)
            .build();

        let empty_pids = Vec::new();

        let target_pids = &mut self.target_pids.as_mut();
        let target_cpus = &self.target_cpus;

        let pids = match target_pids {
            Some(pids) => {
                /* Populate current tasks for PIDs */
                Self::tasks_for_pids(pids);

                debug!("build: found {} task(s) for target PIDs", pids.len());

                pids
            },
            None => { &empty_pids },
        };

        self.cpu_to_reader_index.resize(cpu_count() as usize, None);

        /* Build the kernel only dummy rings first */
        for i in 0..cpu_count() {
            let mut cpu_buf = common.for_cpu(i);

            if pids.is_empty() {
                cpu_buf.open(None)?;
            } else {
                cpu_buf.open(Some(pids[0]))?;
            }

            match cpu_buf.id() {
                Some(id) => {
                    self.leader_ids.insert(i, id);

                    /* We need to map these in, and only these */
                    let reader = cpu_buf.create_reader(self.pages)?;
                    /* Record this CPU's reader index so per-CPU draining
                     * (parse_for_cpu) can locate the right reader/cursor
                     * without relying on positional ordering. */
                    let reader_index = self.readers.len();
                    self.cpu_to_reader_index[i as usize] = Some(reader_index);
                    self.readers.push(reader);
                    self.cursors.push(CpuRingCursor::default());
                    self.wait_fds.push(pollfd {
                        fd: cpu_buf.fd.unwrap() as i32,
                        events: POLLIN,
                        revents: 0,
                    });

                    debug!("build: leader ring buffer created, cpu={}, id={}", i, id);

                    self.ring_bufs.insert(id, cpu_buf);
                },
                None => {
                    warn!("build failed: no buffer ID returned for leader ring, cpu={}", i);
                    return Err(io_error(
                        "Internal error getting buffer ID."));
                }
            }
        }

        debug!(
            "build: leader ring buffers created, cpu_count={}, ring_buf_count={}",
            cpu_count(), self.ring_bufs.len()
        );

        /* Redirect other kernel events for other PIDs */
        if !pids.is_empty() {
            /* Note the skip first here */
            for pid in &pids[1..] {
                Self::add_cpu_bufs(
                    Some(*pid),
                    &None, /* Kernel events are for all CPUs */
                    &self.leader_ids,
                    &mut self.ring_bufs,
                    &common,
                    None)?;
            }
        }

        /* Add in profiling samples and redirect to kernel outputs */
        if let Some(profiling_builder) = self.profiling_builder.as_mut() {
            debug!("build: adding profiling event buffers");
            let common = profiling_builder.build();

            if pids.is_empty() {
                Self::add_cpu_bufs(
                    None,
                    target_cpus,
                    &self.leader_ids,
                    &mut self.ring_bufs,
                    &common,
                    None)?;
            } else {
                for pid in pids {
                    Self::add_cpu_bufs(
                        Some(*pid),
                        target_cpus,
                        &self.leader_ids,
                        &mut self.ring_bufs,
                        &common,
                        None)?;
                }
            }
        }

        /* Add in cswitch samples and redirect to kernel outputs */
        if let Some(cswitch_builder) = self.cswitch_builder.as_mut() {
            debug!("build: adding context switch event buffers");
            let common = cswitch_builder.build();

            if pids.is_empty() {
                Self::add_cpu_bufs(
                    None,
                    target_cpus,
                    &self.leader_ids,
                    &mut self.ring_bufs,
                    &common,
                    None)?;
            } else {
                for pid in pids {
                    Self::add_cpu_bufs(
                        Some(*pid),
                        target_cpus,
                        &self.leader_ids,
                        &mut self.ring_bufs,
                        &common,
                        None)?;
                }
            }
        }

        /* Add in page fault samples and redirect to kernel outputs */
        if let Some(faults_builder) = self.soft_page_faults_builder.as_mut() {
            debug!("build: adding soft page faults event buffers");
            let common = faults_builder.build();

            if pids.is_empty() {
                Self::add_cpu_bufs(
                    None,
                    target_cpus,
                    &self.leader_ids,
                    &mut self.ring_bufs,
                    &common,
                    None)?;
            } else {
                for pid in pids {
                    Self::add_cpu_bufs(
                        Some(*pid),
                        target_cpus,
                        &self.leader_ids,
                        &mut self.ring_bufs,
                        &common,
                        None)?;
                }
            }
        }

        if let Some(faults_builder) = self.hard_page_faults_builder.as_mut() {
            debug!("build: adding hard page faults event buffers");
            let common = faults_builder.build();

            if pids.is_empty() {
                Self::add_cpu_bufs(
                    None,
                    target_cpus,
                    &self.leader_ids,
                    &mut self.ring_bufs,
                    &common,
                    None)?;
            } else {
                for pid in pids {
                    Self::add_cpu_bufs(
                        Some(*pid),
                        target_cpus,
                        &self.leader_ids,
                        &mut self.ring_bufs,
                        &common,
                        None)?;
                }
            }
        }

        /* Create in-process ring buffer for capture_environment.
         * The reader is added to the normal readers/cursors so that
         * in-process events are processed in time order alongside
         * kernel events. */
        let mut in_process = InProcessRingBuf::new(self.pages);
        let reader = in_process.create_reader();

        self.readers.push(reader);
        self.cursors.push(CpuRingCursor::default());
        self.in_process_ring_buf = Some(in_process);

        /* Insert a dummy CpuRingBuf at id=0 so that read_time() can
         * look up the attributes for in-process records (which use
         * identifier 0). */
        let common_attrs = Rc::new(RingBufBuilder::common_attributes());
        self.ring_bufs.insert(0, CpuRingBuf::new(0, common_attrs));

        info!(
            "RingBufDataSource built successfully: ring_buf_count={}, reader_count={}",
            self.ring_bufs.len(), self.readers.len()
        );

        Ok(())
    }

    fn enable(&mut self) -> IOResult<()> {
        debug!("RingBufDataSource::enable: enabling {} ring buffers", self.ring_bufs.len());

        for rb in self.ring_bufs.values() {
            if !rb.is_open() {
                continue;
            }
            rb.enable()?;
        }

        self.enabled = true;

        info!("RingBufDataSource enabled: ring_buf_count={}", self.ring_bufs.len());

        Ok(())
    }

    fn disable(&mut self) -> IOResult<()> {
        debug!("RingBufDataSource::disable: disabling {} ring buffers", self.ring_bufs.len());

        for rb in self.ring_bufs.values() {
            if !rb.is_open() {
                continue;
            }
            rb.disable()?;
        }

        self.enabled = false;

        info!("RingBufDataSource disabled: ring_buf_count={}", self.ring_bufs.len());

        Ok(())
    }

    fn note_all_cpu_events(&mut self, all_cpus: bool, count: usize) {
        self.all_cpu_events |= all_cpus && count != 0;
    }

    /// CPUs whose leader-ring fd should be exposed by
    /// [`PerfDataSource::perf_fds`]. Yields CPUs in `leader_ids` order;
    /// [`PerfDataSource::perf_fds`] sorts the final result.
    #[cfg(target_os = "linux")]
    fn fd_cpus(&self) -> impl Iterator<Item = u32> + '_ {
        self.leader_ids
            .keys()
            .copied()
            .filter(move |cpu| self.all_cpu_events || match &self.target_cpus {
                Some(target_cpus) => target_cpus.contains(&(*cpu as u16)),
                None => true,
            })
    }

    fn wait_for_data(&mut self, timeout: Duration) {
        if timeout.is_zero() {
            return;
        }

        /* Poll every leader, including masked-out CPUs which can still
         * receive no_cpu_mask events. The in-process ring has no fd, so
         * retain the timeout as an upper bound on its latency. */
        let timeout_ms = timeout.as_millis().min(i32::MAX as u128) as i32;
        let result = unsafe {
            if timeout_ms == 0 {
                // poll would turn a positive submillisecond timeout into a busy wait.
                let timeout_spec = timespec {
                    tv_sec: 0,
                    tv_nsec: timeout.subsec_nanos() as _,
                };
                ppoll(
                    self.wait_fds.as_mut_ptr(),
                    self.wait_fds.len() as nfds_t,
                    &timeout_spec,
                    std::ptr::null())
            } else {
                poll(self.wait_fds.as_mut_ptr(), self.wait_fds.len() as nfds_t, timeout_ms)
            }
        };
        if result < 0 {
            let err = IOError::last_os_error();
            if err.kind() != std::io::ErrorKind::Interrupted {
                warn!("Waiting for perf data failed: {}", err);
                std::thread::sleep(timeout);
            }
        } else {
            self.wait_fds.retain(|fd| {
                if fd.revents & (POLLERR | POLLNVAL) != 0 {
                    warn!("Perf wait fd={} reported poll events={:#x}", fd.fd, fd.revents);
                }
                /* Exited target tasks can hang up their perf fds. Keep
                 * draining the rings, but don't spin on their readiness. */
                fd.revents & (POLLHUP | POLLERR | POLLNVAL) == 0
            });
        }
    }

    fn read_time<'a>(
        reader: &'a CpuRingReader,
        cursor: &'a mut CpuRingCursor,
        ring_bufs: &'a HashMap<u64, CpuRingBuf>) -> Option<(u64, &'a CpuRingBuf)> {
        let mut start = 0;
        let slice = reader.data_slice();

        /* No more data means no time */
        if !cursor.more() {
            return None;
        }

        match reader.peek_header(
            cursor,
            slice,
            &mut start) {
            Ok(header) => {
                /* A valid record must be large enough to hold the header plus
                 * the trailing id (and time, for non-sample records). If the
                 * size is smaller we cannot safely decode time/id; advance by
                 * at least the header size so the ring drains and return None
                 * so the caller can retry on the next pass. */
                let min_size = abi::Header::data_offset() + 16;
                if (header.size as usize) < min_size {
                    warn!(
                        "read_time: invalid header size={}, skipping record",
                        header.size
                    );
                    let skip = std::cmp::max(
                        header.size as usize,
                        abi::Header::data_offset(),
                    ) as u16;
                    cursor.advance(skip);
                    return None;
                }

                let id_offset: u16;
                let mut time_offset: Option<u16> = None;

                if header.entry_type == abi::PERF_RECORD_SAMPLE {
                    /* Sample records have a static id offset only */
                    id_offset = abi::Header::data_offset() as u16;
                } else {
                    /* Non-Sample records have both static offsets */
                    time_offset = Some(header.size - 16);
                    id_offset = header.size - 8;
                }

                /* All cases require to fetch the id */
                let id = reader.peek_u64(
                    cursor,
                    id_offset as u64);

                /* Fetch the buffer; if we don't know this id, skip just this
                 * record so we make forward progress without silently
                 * consuming any subsequent records on this CPU. */
                let Some(buf) = ring_bufs.get(&id) else {
                    warn!(
                        "read_time: no ring buffer found for id={}, skipping record",
                        id
                    );
                    cursor.advance(header.size);
                    return None;
                };

                /* Time offset is not set, must be a sample */
                if time_offset.is_none() {
                    /* Fetch per-buffer time offset */
                    time_offset = Some(buf.sample_time_offset());
                }

                /* Peek time */
                let time = reader.peek_u64(
                    cursor,
                    time_offset.unwrap() as u64);

                /* Give back time and sample format to use */
                Some((time, buf))
            },
            Err(_) => None,
        }
    }

    fn find_current_buffer(
        &mut self) {
        let mut oldest_time: Option<u64> = None;
        let mut next_time: Option<u64> = None;
        let mut oldest_cpu: Option<usize> = None;

        for i in 0..self.readers.len() {
            let reader = &mut self.readers[i];
            let cursor = &mut self.cursors[i];

            if let Some((time, _rb)) = Self::read_time(
                reader,
                cursor,
                &self.ring_bufs) {
                match oldest_time {
                    Some(prev_time) => {
                        if time < prev_time {
                            next_time = oldest_time;
                            oldest_time = Some(time);
                            oldest_cpu = Some(i);
                        } else {
                            match next_time {
                                Some(current_next_time) => {
                                    if time < current_next_time {
                                        next_time = Some(time);
                                    }
                                },
                                None => {
                                    next_time = Some(time);
                                }
                            }
                        }
                    },
                    None => {
                        oldest_time = Some(time);
                        oldest_cpu = Some(i);
                    },
                }
            }
        }

        self.oldest_cpu = oldest_cpu;
        self.next_time = next_time;

        trace!(
            "find_current_buffer: oldest_cpu={:?}, oldest_time={:?}, next_time={:?}",
            oldest_cpu, oldest_time, next_time
        );
    }
}

impl PerfDataSource for RingBufDataSource {
    fn enable(&mut self) -> IOResult<()> {
        self.enable()
    }

    fn disable(&mut self) -> IOResult<()> {
        self.disable()
    }

    fn target_pids(&self) -> Option<&[i32]> {
        match &self.target_pids {
            Some(pids) => { Some(&pids) },
            None => { None },
        }
    }

    fn create_bpf_files(
        &mut self,
        event: Option<&Event>) -> IOResult<Vec<PerfDataFile>> {
        let mut files = Vec::new();

        if let Some(bpf_builder) = self.bpf_builder.as_mut() {
            debug!("create_bpf_files: creating BPF event buffers");

            let mut common = bpf_builder.build();
            let mut target_cpus = &None;

            if let Some(event) = &event {
                debug!("create_bpf_files: event_name={}, event_id={}", event.name(), event.id());
                if event.has_no_callstack_flag() {
                    debug!("create_bpf_files: event has no_callstack flag, disabling callstack");
                    common = common.without_callstack();
                }

                if !event.has_no_cpu_mask_flag() {
                    target_cpus = &self.target_cpus;
                }
            }

            match &self.target_pids {
                None => {
                    Self::add_cpu_bufs(
                        None,
                        target_cpus,
                        &self.leader_ids,
                        &mut self.ring_bufs,
                        &common,
                        Some(&mut files))?;
                },
                Some(pids) => {
                    for pid in pids {
                        Self::add_cpu_bufs(
                            Some(*pid),
                            target_cpus,
                            &self.leader_ids,
                            &mut self.ring_bufs,
                            &common,
                            Some(&mut files))?;
                    }
                },
            }

            let all_cpus = target_cpus.is_none();
            self.note_all_cpu_events(all_cpus, files.len());
            info!("BPF files created: file_count={}", files.len());
        } else {
            warn!("create_bpf_files: no BPF builder configured");
        }

        Ok(files)
    }

    fn add_event(
        &mut self,
        event: &Event) -> IOResult<()> {
        /* Add in all the events and redirect to kernel outputs */
        if let Some(event_builder) = self.event_builder.as_mut() {
            debug!("add_event: adding event_name={}, event_id={}", event.name(), event.id());

            let mut common = event_builder.build(event.id() as u64);

            /* Mutate attributes based on flags */
            if event.has_no_callstack_flag() {
                debug!("add_event: event has no_callstack flag, disabling callstack");
                common = common.without_callstack();
            }

            let target_cpus = match event.has_no_cpu_mask_flag() {
                true => { &None },
                false => { &self.target_cpus },
            };

            let filter_cstr = event.extension().perf_filter()
                .map(std::ffi::CString::new)
                .transpose()
                .map_err(|_| io_error("Invalid perf filter string"))?;

            /* Snapshot existing ring buf keys so we can find newly created ones */
            let before: std::collections::HashSet<u64> = self.ring_bufs.keys().copied().collect();

            let result = (|| -> IOResult<()> {
                match &self.target_pids {
                    None => {
                        Self::add_cpu_bufs(
                            None,
                            target_cpus,
                            &self.leader_ids,
                            &mut self.ring_bufs,
                            &common,
                            None)?;
                    },
                    Some(pids) => {
                        for pid in pids {
                            Self::add_cpu_bufs(
                                Some(*pid),
                                target_cpus,
                                &self.leader_ids,
                                &mut self.ring_bufs,
                                &common,
                                None)?;
                        }
                    },
                }

                if let Some(filter_cstr) = &filter_cstr {
                    Self::set_new_bufs_filter(
                        &self.ring_bufs,
                        &before,
                        |buf| buf.set_filter(filter_cstr))?;

                    debug!(
                        "add_event: perf filter applied, event_name={}, filter={:?}",
                        event.name(),
                        filter_cstr
                    );
                }

                Ok(())
            })();

            /* Close partially configured fds on failure. They are already connected
             * to the tracepoint and would otherwise keep producing unfiltered samples. */
            if let Err(err) = result {
                Self::remove_new_bufs(&mut self.ring_bufs, &before);

                warn!(
                    "add_event: failed, new fds closed, event_name={}, event_id={}: {}",
                    event.name(),
                    event.id(),
                    err
                );

                return Err(err);
            }

            let count = self.ring_bufs.len() - before.len();
            self.note_all_cpu_events(event.has_no_cpu_mask_flag(), count);
            info!("Event added: event_name={}, event_id={}", event.name(), event.id());
        } else {
            warn!("add_event: no event builder configured");
        }

        Ok(())
    }

    fn add_process_exit_tracepoint(
        &mut self,
        event: &Event) -> IOResult<Vec<u64>> {
        let mut default_builder = RingBufBuilder::for_tracepoint();
        let mut common = self.event_builder.as_mut()
            .unwrap_or(&mut default_builder)
            .build(event.id() as u64);
        if event.has_no_callstack_flag() {
            common = common.without_callstack();
        }
        let target_cpus = if event.has_no_cpu_mask_flag() { &None } else { &self.target_cpus };
        let filter = event.extension().perf_filter()
            .map(std::ffi::CString::new)
            .transpose()
            .map_err(|_| io_error("Invalid perf filter string"))?;
        let before: HashSet<u64> = self.ring_bufs.keys().copied().collect();
        let mut target_pids = self.target_pids.clone();
        if let Some(pids) = &mut target_pids {
            Self::tasks_for_pids(pids);
        }
        let result = (|| -> IOResult<()> {
            match target_pids {
                None => Self::add_cpu_bufs(
                    None, target_cpus, &self.leader_ids, &mut self.ring_bufs, &common, None)?,
                Some(pids) => Self::add_process_exit_tasks(
                    &pids, &mut self.ring_bufs, |pid, ring_bufs| {
                        Self::add_cpu_bufs(
                            Some(pid), target_cpus, &self.leader_ids, ring_bufs, &common, None)
                    })?,
            }
            if let Some(filter) = &filter {
                Self::set_new_bufs_filter(&self.ring_bufs, &before, |buf| buf.set_filter(filter))?;
            }
            Ok(())
        })();
        if let Err(error) = result {
            Self::remove_new_bufs(&mut self.ring_bufs, &before);
            return Err(error);
        }
        let ids: Vec<u64> = self.ring_bufs.keys()
            .filter(|id| !before.contains(id))
            .copied()
            .collect();
        if self.enabled {
            for id in &ids {
                if let Err(error) = self.ring_bufs[id].enable() {
                    Self::remove_new_bufs(&mut self.ring_bufs, &before);
                    return Err(error);
                }
            }
        }
        self.note_all_cpu_events(event.has_no_cpu_mask_flag(), ids.len());
        Ok(ids)
    }

    fn find_pending_process_exit(
        &self,
        ids: &HashSet<u64>,
        claimed: &HashSet<(u32, u32, u64)>,
        pid: u32,
        tid: u32,
        before: u64,
        current_cpu: u32) -> IOResult<Option<u64>> {
        let current_index = self.cpu_to_reader_index
            .get(current_cpu as usize)
            .and_then(|index| *index);
        let mut latest = None;
        let mut temp = Vec::new();

        for (index, reader) in self.readers.iter().enumerate() {
            let mut cursor = CpuRingCursor::default();
            reader.begin_reading(&mut cursor);
            // The current CPU's tail may still include records already parsed.
            if Some(index) == current_index {
                cursor.set(self.cursors[index].start(), cursor.end());
            }

            while cursor.more() {
                let mut start = 0;
                let header = reader.peek_header(&cursor, reader.data_slice(), &mut start)?;
                if header.size < abi::Header::data_offset() as u16 ||
                    u64::from(header.size) > cursor.end() - cursor.start() {
                    return Err(io_error("Incomplete perf record during process-exit look-ahead"));
                }
                let raw = reader.read(&mut cursor, &mut temp)?;
                if header.entry_type != abi::PERF_RECORD_SAMPLE {
                    continue;
                }
                let offset = abi::Header::data_offset();
                let read_u64 = |offset: usize| -> IOResult<u64> {
                    let bytes = raw.get(offset..offset + 8)
                        .ok_or_else(|| io_error("Incomplete process-exit sample"))?;
                    Ok(u64::from_ne_bytes(bytes.try_into().unwrap()))
                };
                let read_u32 = |offset: usize| -> IOResult<u32> {
                    let bytes = raw.get(offset..offset + 4)
                        .ok_or_else(|| io_error("Incomplete process-exit sample"))?;
                    Ok(u32::from_ne_bytes(bytes.try_into().unwrap()))
                };
                let id = read_u64(offset)?;
                if !ids.contains(&id) {
                    continue;
                }
                let buf = self.ring_bufs.get(&id)
                    .ok_or_else(|| io_error("Unknown process-exit sample ID"))?;
                let ancillary = buf.ancillary();
                let required = abi::PERF_SAMPLE_IDENTIFIER | abi::PERF_SAMPLE_TID |
                    abi::PERF_SAMPLE_TIME;
                if ancillary.sample_type() & required != required {
                    return Err(io_error("Process-exit sample lacks identity or time"));
                }
                let mut offset = offset + 8;
                if ancillary.sample_type() & abi::PERF_SAMPLE_IP != 0 {
                    offset += 8;
                }
                let sample_pid = read_u32(offset)?;
                let sample_tid = read_u32(offset + 4)?;
                let time = read_u64(offset + 8)?;
                if sample_pid == pid && sample_tid == tid && time <= before &&
                    !claimed.contains(&(pid, tid, time)) &&
                    latest.is_none_or(|previous| time > previous) {
                    latest = Some(time);
                }
            }
        }

        Ok(latest)
    }

    fn begin_reading(&mut self) {
        trace!("begin_reading: starting read cycle for {} readers", self.readers.len());

        for i in 0..self.readers.len() {
            let reader = &mut self.readers[i];
            let cursor = &mut self.cursors[i];

            reader.begin_reading(cursor);
        }

        self.find_current_buffer();

        trace!(
            "begin_reading: oldest_cpu={:?}, next_time={:?}",
            self.oldest_cpu, self.next_time
        );
    }

    fn read(
        &mut self,
        timeout: Duration) -> Option<PerfData<'_>> {
        /* Bail if we couldn't find a current buffer */
        if self.oldest_cpu.is_none() {
            if self.enabled {
                self.wait_for_data(timeout);
            }
            return None;
        }

        let cpu = self.oldest_cpu.unwrap();
        let reader = &self.readers[cpu];
        let cursor = &mut self.cursors[cpu];
        let ancillary: AncillaryData;

        /* Ensure current entry is still under the limit */
        match Self::read_time(
            reader,
            cursor,
            &self.ring_bufs) {
            /* We have some data/time left in this buffer */
            Some((time, rb)) => {
                if let Some(next_time) = self.next_time {
                    /* If older than next oldest, stop */
                    if time > next_time {
                        trace!(
                            "read: time {} exceeds next_time {}, switching buffers",
                            time, next_time
                        );
                        return None;
                    }
                }

                /* Under limit, save off ancillary details */
                ancillary = rb.ancillary();
            },
            /* No data left, stop */
            None => {
                trace!("read: no more data in buffer for cpu={}", cpu);
                return None;
            }
        }

        /* Read perf data */
        match reader.read(
            cursor,
            &mut self.temp) {
            Ok(raw_data) => {
                trace!("read: data read from cpu={}, size={}", cpu, raw_data.len());

                let perf_data = PerfData {
                    ancillary,
                    raw_data,
                };

                Some(perf_data)
            },
            Err(e) => {
                warn!("read failed: cpu={}, error={}", cpu, e);
                None
            },
        }
    }

    fn end_reading(&mut self) {
        if let Some(oldest_cpu) = self.oldest_cpu {
            trace!("end_reading: completing read for cpu={}", oldest_cpu);

            let reader = &mut self.readers[oldest_cpu];
            let cursor = &mut self.cursors[oldest_cpu];

            reader.end_reading(cursor);
        }
    }

    fn more(&self) -> bool {
        if self.oldest_cpu.is_some() {
            return true;
        }

        self.enabled
    }

    fn begin_reading_cpu(
        &mut self,
        cpu: u32) -> Option<CpuReadContext> {
        let Some(Some(index)) = self.cpu_to_reader_index.get(cpu as usize) else {
            return None;
        };
        let index = *index;

        let reader = &self.readers[index];
        let cursor = &mut self.cursors[index];

        reader.begin_reading(cursor);

        trace!("begin_reading_cpu: primed cpu={}, index={}", cpu, index);

        Some(CpuReadContext::new(cpu, index))
    }

    fn read_cpu(
        &mut self,
        ctx: &CpuReadContext) -> Option<PerfData<'_>> {
        /* The context resolved the reader slot once in begin_reading_cpu,
         * so the per-record drain loop indexes directly without repeating
         * the CPU-to-reader lookup. */
        let index = ctx.reader_index();

        let reader = &self.readers[index];
        let cursor = &mut self.cursors[index];

        /* A single CPU ring is already time-ordered, so we read records
         * sequentially without the cross-CPU oldest/next_time merge that
         * the all-CPU read() path performs. Ancillary still varies per
         * record because multiple event types redirect into one CPU ring,
         * so it is resolved for each record rather than cached. */
        let ancillary = match Self::read_time(
            reader,
            cursor,
            &self.ring_bufs) {
            Some((_time, rb)) => rb.ancillary(),
            None => {
                trace!("read_cpu: no data for cpu={}", ctx.cpu());
                return None;
            }
        };

        match reader.read(
            cursor,
            &mut self.temp) {
            Ok(raw_data) => {
                trace!("read_cpu: data read from cpu={}, size={}", ctx.cpu(), raw_data.len());

                Some(PerfData {
                    ancillary,
                    raw_data,
                })
            },
            Err(e) => {
                warn!("read_cpu failed: cpu={}, error={}", ctx.cpu(), e);
                None
            },
        }
    }

    fn end_reading_cpu(
        &mut self,
        ctx: &CpuReadContext) {
        let index = ctx.reader_index();

        trace!("end_reading_cpu: completing read for cpu={}", ctx.cpu());

        let reader = &mut self.readers[index];
        let cursor = &mut self.cursors[index];

        reader.end_reading(cursor);
    }

    #[cfg(target_os = "linux")]
    fn perf_fds(&self) -> Vec<(u32, BorrowedFd<'_>)> {
        /* Each leader's per-CPU ring is the one the kernel marks
         * readable; non-leader event types redirect into the same ring
         * via `PERF_EVENT_IOC_SET_OUTPUT`, so their fds are not
         * separately wakeable and are intentionally not exposed.
         *
         * Expose every CPU when an event can write to every CPU ring;
         * otherwise only expose the configured target CPUs. */
        let mut fds: Vec<(u32, BorrowedFd<'_>)> = self
            .fd_cpus()
            .filter_map(|cpu| {
                let leader_id = self.leader_ids[&cpu];
                self.ring_bufs
                    .get(&leader_id)
                    .and_then(|buf| buf.borrowed_fd())
                    .map(|fd| (cpu, fd))
            })
            .collect();

        /* Deterministic ascending CPU order for consumers. */
        fds.sort_unstable_by_key(|(cpu, _)| *cpu);
        fds
    }

    fn take_in_process_writer(
        &mut self) -> Option<InProcessRingBufWriter> {
        self.in_process_ring_buf.as_mut().map(|rb| rb.writer())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::io::Write;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;

    #[test]
    fn empty_ring_wait_wakes_on_readiness() {
        let (reader, mut writer) = UnixStream::pair().unwrap();
        let mut source = RingBufDataSource::new(
            1, None, Some(vec![1]), None, None, None, None, None, None, None);
        source.enabled = true;
        source.wait_fds.push(pollfd {
            fd: reader.as_raw_fd(),
            events: POLLIN,
            revents: 0,
        });
        writer.write_all(&[1]).unwrap();

        assert!(source.read(Duration::from_secs(1)).is_none());
        assert_ne!(0, source.wait_fds[0].revents & POLLIN);
        source.wait_fds[0].revents = 0;
        assert!(source.read(Duration::from_micros(900)).is_none());
        assert_ne!(0, source.wait_fds[0].revents & POLLIN);
    }

    #[test]
    fn empty_ring_wait_removes_hung_up_fds() {
        let (reader, writer) = UnixStream::pair().unwrap();
        let mut source = RingBufDataSource::new(
            1, None, None, None, None, None, None, None, None, None);
        source.enabled = true;
        source.wait_fds.push(pollfd {
            fd: reader.as_raw_fd(),
            events: POLLIN,
            revents: 0,
        });
        drop(writer);

        assert!(source.read(Duration::from_secs(1)).is_none());
        assert!(source.wait_fds.is_empty());
    }

    #[test]
    fn empty_ring_wait_blocks_for_submillisecond_timeout() {
        let (reader, _writer) = UnixStream::pair().unwrap();
        let mut source = RingBufDataSource::new(
            1, None, None, None, None, None, None, None, None, None);
        source.enabled = true;
        source.wait_fds.push(pollfd {
            fd: reader.as_raw_fd(),
            events: POLLIN,
            revents: 0,
        });

        let start = std::time::Instant::now();
        for _ in 0..10 {
            assert!(source.read(Duration::from_micros(900)).is_none());
        }
        assert!(start.elapsed() >= Duration::from_millis(3));
    }

    #[test]
    fn config() {
        let kernel = RingBufBuilder::for_kernel()
            .with_executable_mmap_records()
            .with_comm_records()
            .with_task_records()
            .with_cswitch_records();

        let freq = 1000;

        let profiling = RingBufBuilder::for_profiling(
            freq)
            .with_callchain_data();

        let _builder = RingBufSessionBuilder::new()
            .with_page_count(1)
            .with_kernel_events(kernel)
            .with_profiling_events(profiling);
    }

    #[test]
    fn perf_fds_respects_target_cpus() {
        /* Leader rings are created for every CPU (all-CPU events redirect
         * into them), but fd_cpus must only select the CPUs in the
         * builder's target_cpus. */
        let mut source = RingBufDataSource::new(
            1,
            None,
            Some(vec![3u16, 1u16]),
            None,
            None,
            None,
            None,
            None,
            None,
            None);

        for cpu in 0..4u32 {
            source.leader_ids.insert(cpu, cpu as u64);
        }

        let mut cpus: Vec<u32> = source.fd_cpus().collect();
        cpus.sort_unstable();
        assert_eq!(vec![1u32, 3u32], cpus);
    }

    #[test]
    fn fd_cpus_returns_all_when_unmasked() {
        /* With no target_cpus, every leader CPU is selected. */
        let mut source = RingBufDataSource::new(
            1,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None);

        for cpu in [2u32, 0u32, 1u32] {
            source.leader_ids.insert(cpu, cpu as u64);
        }

        let mut cpus: Vec<u32> = source.fd_cpus().collect();
        cpus.sort_unstable();
        assert_eq!(vec![0u32, 1u32, 2u32], cpus);
    }

    #[test]
    fn fd_cpus_returns_all_for_kernel_records() {
        let builders = [
            RingBufBuilder::for_kernel().with_executable_mmap_records(),
            RingBufBuilder::for_kernel().with_all_mmap_records(),
            RingBufBuilder::for_kernel().with_comm_records(),
            RingBufBuilder::for_kernel().with_task_records(),
            RingBufBuilder::for_kernel().with_cswitch_records(),
        ];
        for builder in builders {
            let mut source = RingBufDataSource::new(
                1, None, Some(vec![1]), Some(builder), None, None, None, None, None, None);
            for cpu in 0..3 {
                source.leader_ids.insert(cpu, cpu as u64);
            }
            let mut cpus: Vec<_> = source.fd_cpus().collect();
            cpus.sort_unstable();
            assert_eq!(cpus, vec![0, 1, 2]);
        }
    }

    #[test]
    fn fd_cpus_expands_only_for_successful_all_cpu_events() {
        let mut source = RingBufDataSource::new(
            1, Some(Vec::new()), Some(vec![1]), None, None, None, None, None, None, None);
        for cpu in 0..3 {
            source.leader_ids.insert(cpu, cpu as u64);
        }
        source.note_all_cpu_events(true, 0);
        source.note_all_cpu_events(false, 1);
        assert_eq!(source.fd_cpus().collect::<Vec<_>>(), vec![1]);
        source.note_all_cpu_events(true, 1);
        let mut cpus: Vec<_> = source.fd_cpus().collect();
        cpus.sort_unstable();
        assert_eq!(cpus, vec![0, 1, 2]);
    }

    #[test]
    #[ignore = "requires perf access and at least two available CPUs"]
    fn live_all_cpu_kernel_event_is_wakeable_on_unselected_cpu() {
        use std::cell::RefCell;
        use std::os::fd::AsRawFd;

        let mut allowed: libc::cpu_set_t = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe {
            libc::sched_getaffinity(0, std::mem::size_of_val(&allowed), &mut allowed)
        }, 0);
        let cpus: Vec<_> = (0..cpu_count())
            .filter(|&cpu| unsafe { libc::CPU_ISSET(cpu as usize, &allowed) })
            .take(2)
            .collect();
        assert_eq!(cpus.len(), 2);
        let other_cpu = cpus[1];
        let mut session = RingBufSessionBuilder::new()
            .with_target_cpu(cpus[0] as u16)
            .with_wakeup_watermark(1)
            .with_kernel_events(RingBufBuilder::for_kernel().with_task_records())
            .build().unwrap();
        let exits = Rc::new(RefCell::new(Vec::new()));
        let seen = exits.clone();
        let event = session.fork_event();
        let pid_field = event.format().get_field_ref_unchecked("pid");
        event.add_callback(move |data| {
            seen.borrow_mut().push(data.format().get_u32(pid_field, data.event_data())?);
            Ok(())
        });
        session.enable().unwrap();
        let fd = session.perf_fds().into_iter()
            .find(|(cpu, _)| *cpu == other_cpu).unwrap().1.as_raw_fd();
        let pid = std::thread::spawn(move || {
            let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
            unsafe {
                libc::CPU_ZERO(&mut set);
                libc::CPU_SET(other_cpu as usize, &mut set);
                assert_eq!(libc::sched_setaffinity(0, std::mem::size_of_val(&set), &set), 0);
            }
            let mut child = std::process::Command::new("/bin/true").spawn().unwrap();
            let pid = child.id();
            assert!(child.wait().unwrap().success());
            pid
        }).join().unwrap();
        let mut poll_fd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        assert_eq!(unsafe { libc::poll(&mut poll_fd, 1, 1000) }, 1);
        session.parse_for_cpu(other_cpu).unwrap();
        assert!(exits.borrow().contains(&pid));
        session.disable().unwrap();
    }

    #[test]
    #[ignore = "requires perf and tracefs access"]
    fn live_all_cpu_tracepoint_expands_fd_set() {
        assert!(cpu_count() > 1);
        let mut session = RingBufSessionBuilder::new()
            .with_target_cpu(0)
            .with_tracepoint_events(RingBufBuilder::for_tracepoint())
            .build().unwrap();
        assert_eq!(session.perf_fds().len(), 1);

        let tracefs = crate::tracefs::TraceFS::open().unwrap();
        let event = tracefs.find_event("sched", "sched_process_fork").unwrap();
        session.add_event(event).unwrap();
        assert_eq!(session.perf_fds().len(), 1);
        let mut event = tracefs.find_event("sched", "sched_process_exec").unwrap();
        event.set_no_cpu_mask_flag();
        session.add_event(event).unwrap();
        assert_eq!(session.perf_fds().len(), cpu_count() as usize);
    }

    #[test]
    #[ignore = "requires perf and tracefs access"]
    fn live_all_cpu_private_and_bpf_events_expand_fd_set() {
        assert!(cpu_count() > 1);
        let mut source = RingBufDataSource::new(
            1, None, Some(vec![0]), None, None, None, None, None, None, None);
        source.build().unwrap();
        assert_eq!(source.perf_fds().len(), 1);
        let tracefs = crate::tracefs::TraceFS::open().unwrap();
        let mut event = tracefs.find_event("sched", "sched_process_fork").unwrap();
        event.set_no_cpu_mask_flag();
        assert!(!source.add_process_exit_tracepoint(&event).unwrap().is_empty());
        assert_eq!(source.perf_fds().len(), cpu_count() as usize);

        let mut source = RingBufDataSource::new(
            1, None, Some(vec![0]), None, None, None, None,
            Some(RingBufBuilder::for_bpf()), None, None);
        source.build().unwrap();
        assert_eq!(source.perf_fds().len(), 1);
        let event = Event::new(1, "test".into());
        assert!(!source.create_bpf_files(Some(&event)).unwrap().is_empty());
        assert_eq!(source.perf_fds().len(), 1);
        assert!(!source.create_bpf_files(None).unwrap().is_empty());
        assert_eq!(source.perf_fds().len(), cpu_count() as usize);
    }

    #[test]
    fn private_process_exit_registration_uses_default_builder() {
        let mut source = RingBufDataSource::new(
            1, Some(Vec::new()), None, None, None, None, None, None, None, None);
        let event = Event::new(1, "sched_process_exit".into());

        assert!(source.add_process_exit_tracepoint(&event).unwrap().is_empty());
        assert!(source.event_builder.is_none());
    }

    #[test]
    fn process_exit_registration_skips_departed_tasks_only() {
        let attributes = Rc::new(RingBufBuilder::common_attributes());
        let mut bufs = HashMap::new();
        bufs.insert(1, CpuRingBuf::new(0, attributes.clone()));
        RingBufDataSource::add_process_exit_tasks(
            &[2, 3], &mut bufs, |pid, bufs| {
                bufs.insert(pid as u64, CpuRingBuf::new(0, attributes.clone()));
                if pid == 2 { Err(IOError::from_raw_os_error(libc::ESRCH)) } else { Ok(()) }
            }).unwrap();
        assert_eq!(bufs.keys().copied().collect::<HashSet<_>>(), HashSet::from([1, 3]));
        let error = RingBufDataSource::add_process_exit_tasks(
            &[4], &mut bufs, |_, _| Err(IOError::from_raw_os_error(libc::EACCES))).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EACCES));
    }

    #[test]
    fn set_new_bufs_filter_failure_rolls_back_only_new() {
        let common_attrs = std::rc::Rc::new(RingBufBuilder::common_attributes());
        let mut ring_bufs = HashMap::new();

        ring_bufs.insert(1u64, CpuRingBuf::new(0, common_attrs.clone()));
        let before: HashSet<u64> = ring_bufs.keys().copied().collect();

        ring_bufs.insert(2u64, CpuRingBuf::new(0, common_attrs.clone()));
        ring_bufs.insert(3u64, CpuRingBuf::new(1, common_attrs.clone()));

        let result = RingBufDataSource::set_new_bufs_filter(
            &ring_bufs,
            &before,
            |_| Err(IOError::from_raw_os_error(libc::EINVAL)));

        assert_eq!(Some(libc::EINVAL), result.unwrap_err().raw_os_error());

        RingBufDataSource::remove_new_bufs(&mut ring_bufs, &before);

        let remaining: HashSet<u64> = ring_bufs.keys().copied().collect();
        assert_eq!(before, remaining);
    }

    #[test]
    #[ignore]
    fn add_event_filter_failure_closes_new_fds() {
        let tracefs = crate::tracefs::TraceFS::open().unwrap();

        let mut source = RingBufDataSource::new(
            1,
            None,
            None,
            None,
            Some(RingBufBuilder::for_tracepoint()),
            None,
            None,
            None,
            None,
            None);

        source.build().unwrap();

        let base = source.ring_bufs.len();

        let mut event = tracefs.find_event("syscalls", "sys_enter_sync").unwrap();
        event.extension_mut().set_perf_filter("I'm gonna blow you to smithereens!");

        assert!(source.add_event(&event).is_err());
        assert_eq!(base, source.ring_bufs.len());
    }

    #[test]
    fn read_time_skips_unknown_ring_buffer_id() {
        const TEST_RECORD_TYPE: u32 = 1024;

        let mut ring_buf = InProcessRingBuf::new(1);
        let mut writer = ring_buf.writer();
        let reader = ring_buf.create_reader();
        let mut cursor = CpuRingCursor::default();

        let mut record = Vec::new();
        let mut payload = Vec::new();

        let unknown_time = 10u64;
        let unknown_id = 99u64;
        payload.extend_from_slice(&unknown_time.to_ne_bytes());
        payload.extend_from_slice(&unknown_id.to_ne_bytes());
        abi::Header::write(TEST_RECORD_TYPE, 0, &payload, &mut record);
        writer.write(&record);

        record.clear();
        payload.clear();

        let known_time = 20u64;
        let known_id = 7u64;
        payload.extend_from_slice(&known_time.to_ne_bytes());
        payload.extend_from_slice(&known_id.to_ne_bytes());
        abi::Header::write(TEST_RECORD_TYPE, 0, &payload, &mut record);
        writer.write(&record);

        reader.begin_reading(&mut cursor);

        let mut ring_bufs = std::collections::HashMap::new();
        let common_attrs = std::rc::Rc::new(RingBufBuilder::common_attributes());
        ring_bufs.insert(known_id, CpuRingBuf::new(0, common_attrs));

        /* First call: encounters the unknown id, advances past just that one
         * record and returns None so the caller can retry. */
        let first = RingBufDataSource::read_time(
            &reader,
            &mut cursor,
            &ring_bufs);
        assert!(first.is_none());
        assert_eq!(24, cursor.start());

        /* Second call: now positioned on the known record, returns its time. */
        let (time, _buf) = RingBufDataSource::read_time(
            &reader,
            &mut cursor,
            &ring_bufs).unwrap();

        assert_eq!(known_time, time);
        assert_eq!(24, cursor.start());
    }

    #[test]
    fn process_exit_look_ahead_does_not_consume_other_cpu() {
        let mut ring = InProcessRingBuf::new(1);
        let mut writer = ring.writer();
        let reader = ring.create_reader();
        let mut payload = Vec::new();
        payload.extend_from_slice(&42u64.to_ne_bytes());
        payload.extend_from_slice(&123u32.to_ne_bytes());
        payload.extend_from_slice(&123u32.to_ne_bytes());
        payload.extend_from_slice(&11u64.to_ne_bytes());
        let mut record = Vec::new();
        abi::Header::write(abi::PERF_RECORD_SAMPLE, 0, &payload, &mut record);
        writer.write(&record);

        let mut source = RingBufDataSource::new(
            1, None, None, None, None, None, None, None, None, None);
        source.readers.push(reader);
        source.cursors.push(CpuRingCursor::default());
        let attributes = Rc::new(RingBufBuilder::common_attributes());
        source.ring_bufs.insert(42, CpuRingBuf::new(0, attributes));
        let ids = HashSet::from([42]);
        let mut claimed = HashSet::new();
        assert_eq!(
            source.find_pending_process_exit(&ids, &claimed, 123, 123, 12, 1).unwrap(),
            Some(11));
        assert_eq!(
            source.find_pending_process_exit(&ids, &claimed, 123, 123, 10, 1).unwrap(),
            None);
        claimed.insert((123, 123, 11));
        assert_eq!(
            source.find_pending_process_exit(&ids, &claimed, 123, 123, 12, 1).unwrap(),
            None);

        claimed.clear();
        source.cpu_to_reader_index = vec![Some(0)];
        source.cursors[0].set(record.len() as u64, record.len() as u64);
        assert_eq!(
            source.find_pending_process_exit(&ids, &claimed, 123, 123, 12, 0).unwrap(),
            None);

        let mut cursor = CpuRingCursor::default();
        source.readers[0].begin_reading(&mut cursor);
        let mut temp = Vec::new();
        assert_eq!(source.readers[0].read(&mut cursor, &mut temp).unwrap(), &record);
    }

    #[test]
    #[ignore]
    fn profile() {
        let freq = 1000;

        let profiling = RingBufBuilder::for_profiling(
            freq)
            .with_callchain_data();

        let mut session = RingBufSessionBuilder::new()
            .with_page_count(8)
            .with_profiling_events(profiling)
            .build()
            .unwrap();

        session.set_read_timeout(Duration::from_millis(0));

        let samples = Arc::new(AtomicUsize::new(0));

        let callback_samples = samples.clone();

        /* Context from session for callback */
        let time_data = session.time_data_ref();
        let ancillary = session.ancillary_data();

        /* Setup event logic w/context */
        let prof_event = session.cpu_profile_event();

        let atomic_time = Arc::new(AtomicUsize::new(0));

        prof_event.add_callback(move |data| {
            let full_data = data.full_data();

            let time = time_data.try_get_u64(full_data).unwrap() as usize;
            let prev = atomic_time.load(Ordering::Relaxed);
            let mut cpu: u32 = 0;

            ancillary.read(|ancillary| {
                cpu = ancillary.cpu();
            });

            /* Ensure in order */
            assert!(time >= prev);

            callback_samples.fetch_add(1, Ordering::Relaxed);
            atomic_time.store(time, Ordering::Relaxed);

            Ok(())
        });

        session.enable().unwrap();

        /* Spin for 100 ms */
        let now = std::time::Instant::now();

        while now.elapsed().as_millis() < 100 {
            /* Nothing */
        }

        session.disable().unwrap();

        let now = std::time::Instant::now();

        /* Parse all the samples */
        session.parse_all().unwrap();

        println!("Took {}us", now.elapsed().as_micros());

        /* Ensure we got at least a sample per-ms */
        let count = samples.load(Ordering::Relaxed);

        println!("Got {} samples", count);
        assert!(count >= 100);
    }

    #[test]
    fn wakeup_watermark_rejected_when_equal_to_ring_size() {
        /* A watermark equal to the data area must be rejected by build();
         * the kernel would otherwise never reach it. */
        let pages = 1;
        let ring_bytes = ring_data_bytes(pages);
        let watermark = ring_bytes as u32;
        let err = match RingBufSessionBuilder::new()
            .with_page_count(pages)
            .with_wakeup_watermark(watermark)
            .build()
        {
            Ok(_) => panic!("build() must reject watermark == ring size"),
            Err(err) => err,
        };

        let expected = format!(
            "wakeup_watermark ({} bytes) must be smaller than the per-CPU \
             ring data area ({} bytes from {} pages); the kernel would \
             never wake the perf fds",
            watermark, ring_bytes, pages);
        assert_eq!(format!("{}", err), expected);
        assert_eq!(err.kind(), std::io::ErrorKind::Other);
    }

    #[test]
    fn wakeup_watermark_rejected_when_above_ring_size() {
        /* A watermark strictly larger than the data area must also be
         * rejected. */
        let pages = 1;
        let ring_bytes = ring_data_bytes(pages);
        let watermark = (ring_bytes + 1) as u32;
        let err = match RingBufSessionBuilder::new()
            .with_page_count(pages)
            .with_wakeup_watermark(watermark)
            .build()
        {
            Ok(_) => panic!("build() must reject watermark > ring size"),
            Err(err) => err,
        };

        let expected = format!(
            "wakeup_watermark ({} bytes) must be smaller than the per-CPU \
             ring data area ({} bytes from {} pages); the kernel would \
             never wake the perf fds",
            watermark, ring_bytes, pages);
        assert_eq!(format!("{}", err), expected);
        assert_eq!(err.kind(), std::io::ErrorKind::Other);
    }

    #[test]
    fn wakeup_watermark_accepted_when_below_ring_size() {
        /* A watermark strictly smaller than the data area must pass the
         * builder-level validation. */
        let pages = 1;
        let ring_bytes = ring_data_bytes(pages);
        let watermark = (ring_bytes - 1) as u32;
        if let Err(err) = RingBufSessionBuilder::new()
            .with_page_count(pages)
            .with_wakeup_watermark(watermark)
            .build()
        {
            let msg = format!("{}", err);
            assert!(
                !msg.contains("wakeup_watermark"),
                "watermark < ring size must not trigger validation error, \
                 got: {}",
                msg);
        }
    }
}
