// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Startup snapshot of BPF programs that were already loaded when recording
//! began. KSYMBOL records only describe programs loaded or unloaded during
//! recording, so these programs are enumerated with the `bpf` syscall, named
//! from `/proc/kallsyms`, and reconciled with the KSYMBOL stream when kernel
//! mappings are added.

use super::*;

/* Loaded BPF program function as seen by snapshot_bpf_programs */
pub(super) struct LoadedBpfFunction {
    pub(super) time: u64,
    pub(super) start: u64,
    pub(super) len: u64,
    pub(super) name: String,
    pub(super) name_is_exact: bool,
    pub(super) tag_is_known: bool,
}

pub(super) struct BpfSnapshotFunction {
    pub(super) time: u64,
    pub(super) start: u64,
    pub(super) len: u64,
    pub(super) tag: [u8; 8],
    pub(super) tag_is_known: bool,
    pub(super) prog_name: String,
}

pub(super) struct PinnedBpfProgram {
    /* None when every function's tag identifies it in kallsyms. */
    pub(super) _fd: Option<OwnedFd>,
    pub(super) functions: Vec<BpfSnapshotFunction>,
}

pub(super) struct BpfSnapshotCancellation<'a>(pub(super) &'a AtomicBool);

impl Drop for BpfSnapshotCancellation<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

fn bpf_snapshot_name(
    kallsyms_name: Option<&String>,
    tag: &[u8],
    prog_name: &str) -> (String, bool) {
    let mut tag_string = String::new();
    for byte in tag {
        let _ = write!(tag_string, "{:02x}", byte);
    }

    let prefix = format!("{}{}", BPF_PROG_PREFIX, tag_string);
    match kallsyms_name {
        Some(name) if name == &prefix || name.starts_with(&format!("{}_", prefix)) => (name.clone(), true),
        _ => (format!("{}_{}", prefix, prog_name), false),
    }
}

pub(super) fn bpf_kallsyms_names(
    reader: &mut (impl BufRead + Seek),
    addresses: &HashSet<u64>,
    cancelled: &AtomicBool) -> std::io::Result<Option<HashMap<u64, String>>> {
    if cancelled.load(Ordering::Relaxed) {
        return Ok(None);
    }
    reader.seek(SeekFrom::Start(0))?;
    let mut names = HashMap::new();
    let mut line = String::new();

    while names.len() < addresses.len() {
        if cancelled.load(Ordering::Relaxed) {
            return Ok(None);
        }
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        if !line.trim_end().ends_with(BPF_MODULE) {
            continue;
        }

        let mut parts = line.split_whitespace();
        if let (Some(addr), Some(_), Some(name)) = (parts.next(), parts.next(), parts.next()) {
            if let Ok(addr) = u64::from_str_radix(addr, 16) {
                if addresses.contains(&addr) {
                    names.insert(addr, name.to_string());
                }
            }
        }
    }

    if cancelled.load(Ordering::Relaxed) {
        return Ok(None);
    }
    Ok(Some(names))
}

pub(super) fn finish_bpf_snapshot_batch(
    programs: Vec<PinnedBpfProgram>,
    cancelled: &AtomicBool,
    read_names: impl FnOnce(&HashSet<u64>) -> Option<HashMap<u64, String>>) -> Option<Vec<LoadedBpfFunction>> {
    if cancelled.load(Ordering::Relaxed) {
        return None;
    }
    let mut addresses = HashSet::new();
    for program in &programs {
        for function in &program.functions {
            if cancelled.load(Ordering::Relaxed) {
                return None;
            }
            addresses.insert(function.start);
        }
    }

    /* Each program remains pinned until all of these names have been read. */
    let names = read_names(&addresses)?;
    let mut functions = Vec::new();

    for program in programs {
        for function in program.functions {
            if cancelled.load(Ordering::Relaxed) {
                return None;
            }
            let kallsyms_name = names.get(&function.start);
            let (name, name_is_exact) = match kallsyms_name {
                Some(name) if !function.tag_is_known && name.starts_with(BPF_PROG_PREFIX) => {
                    (name.clone(), true)
                },
                _ => bpf_snapshot_name(kallsyms_name, &function.tag, &function.prog_name),
            };
            functions.push(LoadedBpfFunction {
                time: function.time,
                start: function.start,
                len: function.len,
                name,
                name_is_exact,
                tag_is_known: function.tag_is_known,
            });
        }
    }

    if cancelled.load(Ordering::Relaxed) {
        return None;
    }
    Some(functions)
}

/*
 * Enumerates loaded BPF programs and returns the extent and name of each JIT
 * compiled function. This requires CAP_SYS_ADMIN; on failure or cancellation,
 * completed batches are returned and any incomplete batch is discarded.
 */
pub(super) fn loaded_bpf_functions(cancelled: &AtomicBool) -> Option<Vec<LoadedBpfFunction>> {
    if cancelled.load(Ordering::Relaxed) {
        return None;
    }
    let kallsyms = match File::open("/proc/kallsyms") {
        Ok(file) => Some(BufReader::new(file)),
        Err(err) => {
            warn!("Unable to open kallsyms for the BPF snapshot ({}); \
                using program names where possible", err);
            None
        },
    };
    Some(loaded_bpf_functions_with(cancelled, |cmd, attr, size| unsafe {
        libc::syscall(libc::SYS_bpf, cmd, attr, size as libc::c_uint)
    }, kallsyms))
}

fn loaded_bpf_functions_with<R: BufRead + Seek>(
    cancelled: &AtomicBool,
    mut syscall: impl FnMut(libc::c_long, *mut libc::c_void, usize) -> libc::c_long,
    mut kallsyms: Option<R>) -> Vec<LoadedBpfFunction> {
    const BPF_PROG_GET_NEXT_ID: libc::c_long = 11;
    const BPF_PROG_GET_FD_BY_ID: libc::c_long = 13;
    const BPF_OBJ_GET_INFO_BY_FD: libc::c_long = 15;
    const BATCH_SIZE: usize = 32;

    /* Offsets within struct bpf_prog_info (linux/bpf.h) */
    const INFO_TAG: usize = 8;
    const INFO_NAME: usize = 64;
    const INFO_NR_JITED_KSYMS: usize = 104;
    const INFO_NR_JITED_FUNC_LENS: usize = 108;
    const INFO_JITED_KSYMS: usize = 112;
    const INFO_JITED_FUNC_LENS: usize = 120;
    const INFO_NR_PROG_TAGS: usize = 180;
    const INFO_PROG_TAGS: usize = 184;
    const INFO_LEN: usize = 192;

    #[repr(C)]
    #[derive(Default)]
    struct NextIdAttr { start_id: u32, next_id: u32, open_flags: u32 }

    #[repr(C)]
    #[derive(Default)]
    struct FdByIdAttr { prog_id: u32, next_id: u32, open_flags: u32 }

    #[repr(C)]
    #[derive(Default)]
    struct InfoAttr { bpf_fd: u32, info_len: u32, info: u64 }

    fn bpf<T>(
        syscall: &mut impl FnMut(libc::c_long, *mut libc::c_void, usize) -> libc::c_long,
        cmd: libc::c_long,
        attr: &mut T) -> libc::c_long {
        syscall(cmd, (attr as *mut T).cast(), std::mem::size_of::<T>())
    }

    fn get_info(
        syscall: &mut impl FnMut(libc::c_long, *mut libc::c_void, usize) -> libc::c_long,
        fd: i32,
        info: &mut [u8; INFO_LEN]) -> bool {
        let mut attr = InfoAttr {
            bpf_fd: fd as u32,
            info_len: INFO_LEN as u32,
            info: info.as_mut_ptr() as u64,
        };

        bpf(syscall, BPF_OBJ_GET_INFO_BY_FD, &mut attr) == 0
    }

    fn u32_at(info: &[u8], offset: usize) -> u32 {
        u32::from_ne_bytes(info[offset..offset + 4].try_into().unwrap())
    }

    fn finish_batch<R: BufRead + Seek>(
        batch: &mut Vec<PinnedBpfProgram>,
        kallsyms: &mut Option<R>,
        functions: &mut Vec<LoadedBpfFunction>,
        cancelled: &AtomicBool) -> Option<()> {
        if batch.is_empty() {
            return if cancelled.load(Ordering::Relaxed) { None } else { Some(()) };
        }

        functions.extend(finish_bpf_snapshot_batch(
            std::mem::take(batch),
            cancelled,
            |addresses| {
                match kallsyms.as_mut() {
                    Some(reader) => match bpf_kallsyms_names(reader, addresses, cancelled) {
                        Ok(names) => names,
                        Err(err) => {
                            warn!("Unable to read BPF names from kallsyms ({}); \
                                using program names where possible", err);
                            *kallsyms = None;
                            Some(HashMap::new())
                        },
                    },
                    None => Some(HashMap::new()),
                }
            })?);
        Some(())
    }

    /*
     * Each kallsyms scan costs tens of milliseconds, so only programs with a
     * function whose tag is unknown stay pinned in batches until named. The
     * rest are named by tag in one final scan.
     */
    let mut functions = Vec::new();
    let mut batch = Vec::new();
    let mut unpinned = Vec::new();
    let mut id = 0u32;

    loop {
        if cancelled.load(Ordering::Relaxed) {
            return functions;
        }
        let mut next = NextIdAttr { start_id: id, ..Default::default() };

        if bpf(&mut syscall, BPF_PROG_GET_NEXT_ID, &mut next) != 0 {
            let err = std::io::Error::last_os_error();

            if err.raw_os_error() != Some(libc::ENOENT) {
                warn!("Unable to enumerate loaded BPF programs ({}); samples in BPF \
                    programs loaded before tracing began whose unload is not recorded \
                    (they unload after recording stops but before trace finalization, \
                    or their unload record is lost) will be unknown", err);
            }

            break;
        }

        if cancelled.load(Ordering::Relaxed) {
            return functions;
        }
        id = next.next_id;

        let mut by_id = FdByIdAttr { prog_id: id, ..Default::default() };
        let mut fd = bpf(&mut syscall, BPF_PROG_GET_FD_BY_ID, &mut by_id);
        if fd < 0 &&
            matches!(std::io::Error::last_os_error().raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) &&
            !batch.is_empty() {
            if finish_batch(&mut batch, &mut kallsyms, &mut functions, cancelled).is_none() {
                return functions;
            }
            fd = bpf(&mut syscall, BPF_PROG_GET_FD_BY_ID, &mut by_id);
        }
        if fd < 0 &&
            matches!(std::io::Error::last_os_error().raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) &&
            kallsyms.is_some() {
            warn!("Unable to open a BPF program while kallsyms is open; \
                using program names where possible");
            kallsyms = None;
            fd = bpf(&mut syscall, BPF_PROG_GET_FD_BY_ID, &mut by_id);
        }
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                /* Unloaded since it was enumerated. */
                continue;
            }
            warn!("Unable to open BPF program {} for the snapshot ({}); \
                its symbols may be unknown", id, err);
            if matches!(err.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) {
                break;
            }
            continue;
        }

        let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
        if cancelled.load(Ordering::Relaxed) {
            return functions;
        }
        let mut info = [0u8; INFO_LEN];

        if get_info(&mut syscall, fd.as_raw_fd(), &mut info) {
            if cancelled.load(Ordering::Relaxed) {
                return functions;
            }
            let count = u32_at(&info, INFO_NR_JITED_KSYMS)
                .min(u32_at(&info, INFO_NR_JITED_FUNC_LENS)) as usize;

            if count != 0 {
                let mut ksyms = vec![0u64; count];
                let mut lens = vec![0u32; count];
                let tag_count = (u32_at(&info, INFO_NR_PROG_TAGS) as usize).min(count);
                let mut tags = vec![[0u8; 8]; tag_count];

                info = [0u8; INFO_LEN];
                info[INFO_NR_JITED_KSYMS..INFO_NR_JITED_KSYMS + 4]
                    .copy_from_slice(&(count as u32).to_ne_bytes());
                info[INFO_NR_JITED_FUNC_LENS..INFO_NR_JITED_FUNC_LENS + 4]
                    .copy_from_slice(&(count as u32).to_ne_bytes());
                info[INFO_JITED_KSYMS..INFO_JITED_KSYMS + 8]
                    .copy_from_slice(&(ksyms.as_mut_ptr() as u64).to_ne_bytes());
                info[INFO_JITED_FUNC_LENS..INFO_JITED_FUNC_LENS + 8]
                    .copy_from_slice(&(lens.as_mut_ptr() as u64).to_ne_bytes());
                info[INFO_NR_PROG_TAGS..INFO_NR_PROG_TAGS + 4]
                    .copy_from_slice(&(tag_count as u32).to_ne_bytes());
                info[INFO_PROG_TAGS..INFO_PROG_TAGS + 8]
                    .copy_from_slice(&(tags.as_mut_ptr() as u64).to_ne_bytes());

                if get_info(&mut syscall, fd.as_raw_fd(), &mut info) {
                    /* The open fd pins this program at the observation time. */
                    let time = ExportMachine::qpc_time();

                    let prog_name = &info[INFO_NAME..INFO_NAME + 16];
                    let prog_name_len = prog_name.iter().position(|b| *b == 0).unwrap_or(16);
                    let prog_name = String::from_utf8_lossy(&prog_name[..prog_name_len]);

                    let mut program_functions = Vec::new();
                    for (index, (start, len)) in ksyms.iter().zip(lens.iter()).enumerate() {
                        if cancelled.load(Ordering::Relaxed) {
                            return functions;
                        }
                        if *start == 0 || *len == 0 {
                            continue;
                        }

                        let tag_is_known = index == 0 ||
                            index < tag_count.min(u32_at(&info, INFO_NR_PROG_TAGS) as usize);
                        let tag = if index == 0 {
                            &info[INFO_TAG..INFO_TAG + 8]
                        } else {
                            tags.get(index).map_or(&info[INFO_TAG..INFO_TAG + 8], |tag| tag.as_slice())
                        };
                        program_functions.push(
                            BpfSnapshotFunction {
                                time,
                                start: *start,
                                len: *len as u64,
                                tag: tag.try_into().unwrap(),
                                tag_is_known,
                                prog_name: prog_name.to_string(),
                            });
                    }

                    if program_functions.iter().all(|function| function.tag_is_known) {
                        unpinned.push(PinnedBpfProgram { _fd: None, functions: program_functions });
                    } else {
                        batch.push(PinnedBpfProgram { _fd: Some(fd), functions: program_functions });
                        if batch.len() == BATCH_SIZE &&
                            finish_batch(&mut batch, &mut kallsyms, &mut functions, cancelled).is_none() {
                            return functions;
                        }
                    }
                } else {
                    warn!("Unable to read BPF JIT details for program {} ({}); \
                        its symbols may be unknown", id, std::io::Error::last_os_error());
                }
            }
        } else {
            warn!("Unable to read BPF program {} for the snapshot ({}); \
                its symbols may be unknown", id, std::io::Error::last_os_error());
        }
    }

    batch.append(&mut unpinned);
    let _ = finish_batch(&mut batch, &mut kallsyms, &mut functions, cancelled);
    functions
}

/*
 * Records BPF programs that are already loaded so that samples in them can
 * be resolved even if they unload before the trace is finalized, when no
 * register record was seen for them.
 */
pub(super) fn snapshot_bpf_programs(
    machine: &mut ExportMachine,
    symbols: &mut DynamicKernelSymbols,
    functions: Vec<LoadedBpfFunction>,
    stop_time: u64,
    system_wide_ksymbols: bool) {
    if !system_wide_ksymbols {
        warn!("BPF snapshot discarded because system-wide kernel symbol lifecycle \
            collection was unavailable");
        return;
    }
    debug!("Snapshot of loaded BPF programs: functions={}", functions.len());

    for function in functions.into_iter().filter(|function| function.time <= stop_time) {
        let name_id = machine.intern(&qualified_name(BPF_MODULE, &function.name));
        let name = if function.name_is_exact {
            SnapshotName::Exact
        } else {
            SnapshotName::Synthesized { tag_known: function.tag_is_known }
        };
        symbols.add_loaded_symbol(
            function.time,
            function.start,
            function.len,
            DynamicKernelSymbolKind::Bpf,
            name_id,
            name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEC: u64 = 1_000_000_000;
    const BPF_X: u64 = 0xffffffffc0001000;

    #[test]
    fn cancellation_during_bpf_enumeration_releases_pins() {
        use std::io::{ErrorKind, Read};
        use std::os::fd::IntoRawFd;
        use std::os::unix::net::UnixStream;

        #[repr(C)]
        struct InfoAttr { fd: u32, len: u32, info: u64 }

        let cancelled = AtomicBool::new(false);
        let mut pins = std::collections::VecDeque::new();
        let mut observers = Vec::new();
        for _ in 0..33 {
            let (pin, observer) = UnixStream::pair().unwrap();
            observer.set_nonblocking(true).unwrap();
            pins.push_back(pin);
            observers.push(observer);
        }
        let mut next_count = 0;
        let mut info_count = 0;
        let result = loaded_bpf_functions_with(&cancelled, |cmd, attr, _| {
            match cmd {
                11 => {
                    next_count += 1;
                    if next_count == 34 {
                        assert_eq!(0, observers[0].read(&mut [0]).unwrap());
                        assert_eq!(ErrorKind::WouldBlock, observers[32].read(&mut [0]).unwrap_err().kind());
                        cancelled.store(true, Ordering::Relaxed);
                    }
                    unsafe { *(attr.cast::<u32>().add(1)) = next_count; }
                },
                13 => return pins.pop_front().unwrap().into_raw_fd() as libc::c_long,
                15 => unsafe {
                    info_count += 1;
                    let info = &mut *((*attr.cast::<InfoAttr>()).info as *mut [u8; 192]);
                    if info_count % 2 == 1 {
                        /* A subprogram without a tag keeps the program pinned. */
                        info[104..108].copy_from_slice(&2u32.to_ne_bytes());
                        info[108..112].copy_from_slice(&2u32.to_ne_bytes());
                    } else {
                        let ksyms = u64::from_ne_bytes(info[112..120].try_into().unwrap()) as *mut u64;
                        let lens = u64::from_ne_bytes(info[120..128].try_into().unwrap()) as *mut u32;
                        for function in 0..2 {
                            *ksyms.add(function) = BPF_X + u64::from(next_count - 1) * 256 + function as u64 * 128;
                            *lens.add(function) = 64;
                        }
                    }
                },
                _ => panic!("unexpected BPF command {cmd}"),
            }
            0
        }, None::<std::io::Cursor<Vec<u8>>>);
        assert_eq!(64, result.len());
        assert_eq!(34, next_count);
        assert_eq!(66, info_count);
        assert_eq!(0, observers[32].read(&mut [0]).unwrap());
    }

    #[test]
    fn tagged_bpf_programs_are_named_by_one_unpinned_kallsyms_scan() {
        use std::io::{Cursor, Read};
        use std::os::fd::IntoRawFd;
        use std::os::unix::net::UnixStream;

        #[repr(C)]
        struct InfoAttr { fd: u32, len: u32, info: u64 }

        struct CountingReader {
            input: Cursor<Vec<u8>>,
            scans: usize,
        }
        impl Read for CountingReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> { self.input.read(buf) }
        }
        impl Seek for CountingReader {
            fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
                self.scans += 1;
                self.input.seek(pos)
            }
        }
        impl BufRead for CountingReader {
            fn fill_buf(&mut self) -> std::io::Result<&[u8]> { self.input.fill_buf() }
            fn consume(&mut self, amount: usize) { self.input.consume(amount); }
        }

        const COUNT: u32 = 40;
        let tag = |program: u32| {
            let mut tag = [0u8; 8];
            tag[4..].copy_from_slice(&program.to_be_bytes());
            tag
        };
        let mut lines = String::new();
        for program in 0..COUNT {
            /* The last program unloads before the scan. */
            if program + 1 != COUNT {
                lines += &format!("{:016x} t bpf_prog_{:08x}{:08x}_p{} [bpf]\n",
                    BPF_X + u64::from(program) * 128, 0, program, program);
            }
        }
        let mut reader = CountingReader { input: Cursor::new(lines.into_bytes()), scans: 0 };

        let cancelled = AtomicBool::new(false);
        let mut observers = Vec::new();
        let mut next_count = 0u32;
        let mut info_count = 0;
        let result = loaded_bpf_functions_with(&cancelled, |cmd, attr, _| {
            match cmd {
                11 => {
                    if next_count == COUNT {
                        unsafe { *libc::__errno_location() = libc::ENOENT; }
                        return -1;
                    }
                    next_count += 1;
                    unsafe { *(attr.cast::<u32>().add(1)) = next_count; }
                },
                13 => {
                    let (pin, observer) = UnixStream::pair().unwrap();
                    observer.set_nonblocking(true).unwrap();
                    observers.push(observer);
                    return pin.into_raw_fd() as libc::c_long;
                },
                15 => unsafe {
                    info_count += 1;
                    let info = &mut *((*attr.cast::<InfoAttr>()).info as *mut [u8; 192]);
                    let program = next_count - 1;
                    info[8..16].copy_from_slice(&tag(program));
                    if info_count % 2 == 1 {
                        info[104..108].copy_from_slice(&1u32.to_ne_bytes());
                        info[108..112].copy_from_slice(&1u32.to_ne_bytes());
                    } else {
                        let ksyms = u64::from_ne_bytes(info[112..120].try_into().unwrap());
                        let lens = u64::from_ne_bytes(info[120..128].try_into().unwrap());
                        *(ksyms as *mut u64) = BPF_X + u64::from(program) * 128;
                        *(lens as *mut u32) = 64;
                        info[64..64 + 2].copy_from_slice(b"pn");
                    }
                    /* Programs are not pinned beyond their own lookup. */
                    let last = observers.len() - 1;
                    for observer in &mut observers[..last] {
                        assert_eq!(0, observer.read(&mut [0]).unwrap());
                    }
                },
                _ => panic!("unexpected BPF command {cmd}"),
            }
            0
        }, Some(&mut reader));

        assert_eq!(1, reader.scans);
        assert_eq!(COUNT as usize, result.len());
        for (program, function) in result.iter().enumerate() {
            if program + 1 == COUNT as usize {
                assert_eq!(format!("bpf_prog_{:08x}{:08x}_pn", 0, program), function.name);
                assert!(!function.name_is_exact);
            } else {
                assert_eq!(format!("bpf_prog_{:08x}{:08x}_p{}", 0, program, program), function.name);
                assert!(function.name_is_exact);
            }
        }
    }

    #[test]
    fn cancellation_during_kallsyms_scan_discards_batch_and_releases_pins() {
        use std::io::{Cursor, ErrorKind, Read};
        use std::os::unix::net::UnixStream;

        struct CancellingReader<'a> {
            input: Cursor<Vec<u8>>,
            cancelled: &'a AtomicBool,
            lines: usize,
        }
        impl Read for CancellingReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.input.read(buf)
            }
        }
        impl Seek for CancellingReader<'_> {
            fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
                self.input.seek(pos)
            }
        }
        impl BufRead for CancellingReader<'_> {
            fn fill_buf(&mut self) -> std::io::Result<&[u8]> { self.input.fill_buf() }
            fn consume(&mut self, amount: usize) { self.input.consume(amount); }
            fn read_line(&mut self, line: &mut String) -> std::io::Result<usize> {
                self.lines += 1;
                let result = self.input.read_line(line);
                self.cancelled.store(true, Ordering::Relaxed);
                result
            }
        }

        let cancelled = AtomicBool::new(false);
        let mut reader = CancellingReader {
            input: Cursor::new(format!(
                "{:016x} t bpf_prog_0000000000000000_first [bpf]\n{:016x} t bpf_prog_0000000000000000_second [bpf]\n",
                BPF_X, BPF_X + 128).into_bytes()),
            cancelled: &cancelled,
            lines: 0,
        };
        let (pin, mut observer) = UnixStream::pair().unwrap();
        observer.set_nonblocking(true).unwrap();
        let program = PinnedBpfProgram {
            _fd: Some(pin.into()),
            functions: [BPF_X, BPF_X + 128].into_iter().map(|start| BpfSnapshotFunction {
                time: SEC, start, len: 64, tag: [0; 8],
                tag_is_known: true, prog_name: "test".to_string(),
            }).collect(),
        };
        let result = finish_bpf_snapshot_batch(vec![program], &cancelled, |addresses| {
            assert_eq!(ErrorKind::WouldBlock, observer.read(&mut [0]).unwrap_err().kind());
            bpf_kallsyms_names(&mut reader, addresses, &cancelled).unwrap()
        });
        assert!(result.is_none());
        assert_eq!(1, reader.lines);
        assert_eq!(0, observer.read(&mut [0]).unwrap());
    }

    #[test]
    fn snapshot_cancellation_guard_signals_on_error() {
        fn run(flag: &AtomicBool, done: std::sync::mpsc::Sender<bool>) -> Result<(), ()> {
            std::thread::scope(|scope| {
                let _guard = BpfSnapshotCancellation(flag);
                let (started, ready) = std::sync::mpsc::channel();
                scope.spawn(move || {
                    started.send(()).unwrap();
                    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
                    while !flag.load(Ordering::Relaxed) && std::time::Instant::now() < deadline {
                        std::thread::yield_now();
                    }
                    done.send(flag.load(Ordering::Relaxed)).unwrap();
                });
                ready.recv().unwrap();
                Err(())
            })
        }

        let flag = AtomicBool::new(false);
        let (done, completed) = std::sync::mpsc::channel();
        assert!(run(&flag, done).is_err());
        assert!(completed.recv().unwrap());
    }

    #[test]
    fn snapshot_symbol_uses_matching_function_tag() {
        let tag = [0x9e, 0xfe, 0x88, 0x73, 0x12, 0x07, 0x41, 0xb3];
        let subprogram = "bpf_prog_9efe8873120741b3_F".to_string();
        let stale = "bpf_prog_9683c4e123f7f629_old".to_string();
        let unnamed = "bpf_prog_9efe8873120741b3".to_string();
        assert_eq!((subprogram.clone(), true), bpf_snapshot_name(Some(&subprogram), &tag, "main"));
        assert_eq!(("bpf_prog_9efe8873120741b3_main".to_string(), false), bpf_snapshot_name(Some(&stale), &tag, "main"));
        assert_eq!((unnamed.clone(), true), bpf_snapshot_name(Some(&unnamed), &tag, "main"));
    }
}
