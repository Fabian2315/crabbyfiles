//! Windows process sampler for Task Manager: one
//! `NtQuerySystemInformation(SystemProcessInformation)` call
//! enumerates every process with pid/ppid, image name, CPU times,
//! working set / private bytes, thread and handle counts, session
//! and cumulative I/O counters — the rows the suspend/resume and
//! priority machinery in [`crate::process_control`] acts on.
//! Per-core CPU times come from the same API
//! (`SystemProcessorPerformanceInformation`), physical/pagefile
//! totals from `GlobalMemoryStatusEx`, uptime from
//! `GetTickCount64`.
//!
//! Why NT rather than Toolhelp32: `PROCESSENTRY32W` carries only
//! pid/ppid/threads/base-priority/image name, so CPU, memory and
//! handle counts would need a per-process `OpenProcess` +
//! `GetProcessTimes`/`GetProcessMemoryInfo`/
//! `GetProcessHandleCount` round-trip that fails outright for
//! protected/other-session processes. The NT snapshot needs no
//! per-process handle and lists protected processes too. The
//! price is an undocumented (but decades-stable) record layout,
//! so the parser below is pure, bounds-checked field-by-field,
//! compiled and unit-tested on every OS with synthetic buffers,
//! and refuses malformed input with an error instead of
//! inventing rows. Only the FFI that fills the buffer is
//! `cfg(windows)`; off Windows sampling refuses honestly.
//!
//! Nothing here has run on real Windows yet: evidence is the
//! synthetic-buffer tests plus a windows-gnu compile check.
//!
//! The macOS libproc sampler lives in the same module (see the
//! macOS section below) for the same reason: one place owns
//! "enumerate every process" per platform, with the same
//! pure-parser / cfg-FFI split.

use crate::process_control::ProcessIoCounters;

/// `SYSTEM_INFORMATION_CLASS::SystemProcessInformation`.
pub const SYSTEM_PROCESS_INFORMATION: u32 = 5;
/// `SYSTEM_INFORMATION_CLASS::SystemProcessorPerformanceInformation`.
pub const SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION: u32 = 8;
/// NTSTATUS returned when the output buffer is too small; the
/// caller grows it (the API reports the needed length) and retries.
pub const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
/// Hard cap on the snapshot buffer, so a corrupt length report
/// cannot make us allocate unboundedly. Real snapshots are a few
/// MiB even with thousands of processes.
pub const MAX_SNAPSHOT_BYTES: usize = 256 * 1024 * 1024;
/// Caps on parsed rows/cores: buffers are kernel-supplied, but a
/// corrupt length must not turn into millions of heap rows.
pub const MAX_PROCESSES: usize = 262_144;
pub const MAX_CORES: usize = 4096;

/// Strip control/bidi characters from a kernel-supplied process
/// name before it reaches UI/logs (terminal-escape injection via
/// a crafted image name), and cap its length.
pub fn sanitize_process_name(name: &str) -> String {
    name.chars()
        .filter(|c| !c.is_control() && !crate::dnd::is_format_char(*c))
        .take(256)
        .collect()
}

/// One process from a `SystemProcessInformation` snapshot.
/// Times are cumulative 100 ns units since process start, as the
/// kernel reports them; byte counts are bytes (not KiB).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WindowsProcessSample {
    pub pid: u32,
    pub ppid: u32,
    /// Image name only (`explorer.exe`), never a path or command
    /// line — that is all this API reports. Empty for the System
    /// Idle Process (pid 0).
    pub name: String,
    pub user_time_100ns: u64,
    pub kernel_time_100ns: u64,
    /// Resident working set.
    pub working_set_bytes: u64,
    /// Private committed bytes (`PrivatePageCount`).
    pub private_bytes: u64,
    pub virtual_bytes: u64,
    pub threads: u32,
    pub handles: u32,
    pub session_id: u32,
    /// `KPRIORITY` base priority (not the priority *class*;
    /// `GetPriorityClass` in `process_control` owns that).
    pub base_priority: i32,
    /// Threads in `Waiting` with a suspended wait reason, when
    /// the thread records fit inside the entry. `None` when the
    /// entry is too short to hold them — unknown, never guessed.
    /// `suspended_threads == Some(threads)` (and threads > 0) is
    /// what "this process is suspended" means on Windows.
    pub suspended_threads: Option<u32>,
    /// Threads in the `Running` state, same availability rule.
    pub running_threads: Option<u32>,
    /// Cumulative I/O counters (all I/O, not disk alone — see
    /// [`ProcessIoCounters`]).
    pub io: ProcessIoCounters,
}

impl WindowsProcessSample {
    pub fn cpu_time_100ns(&self) -> u64 {
        self.user_time_100ns.saturating_add(self.kernel_time_100ns)
    }

    /// CPU time in 100 Hz ticks, the unit Task Manager's
    /// cross-platform model uses (`CLK_TCK` on Linux), so CPU%
    /// deltas work identically on both samplers.
    pub fn cpu_ticks_100hz(&self) -> u64 {
        self.cpu_time_100ns() / 100_000
    }

    /// Every thread suspended (see `suspended_threads`).
    pub fn is_suspended(&self) -> bool {
        self.threads > 0 && self.suspended_threads == Some(self.threads)
    }
}

/// One core from `SystemProcessorPerformanceInformation`.
/// `kernel_time_100ns` *includes* idle time (documented NT
/// behaviour), so total = kernel + user.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WindowsCpuSample {
    pub idle_time_100ns: u64,
    pub kernel_time_100ns: u64,
    pub user_time_100ns: u64,
}

impl WindowsCpuSample {
    pub fn total_100ns(&self) -> u64 {
        self.kernel_time_100ns.saturating_add(self.user_time_100ns)
    }
}

/// Physical/pagefile totals from `GlobalMemoryStatusEx`.
/// "Pagefile" is the commit limit backing store, not swap in the
/// Unix sense; callers label it as what it is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WindowsMemoryStatus {
    pub total_phys_bytes: u64,
    pub avail_phys_bytes: u64,
    pub total_pagefile_bytes: u64,
    pub avail_pagefile_bytes: u64,
}

/// A whole Windows sample. `processes` is the point; the rest is
/// best-effort context and stays `None`/empty when its query
/// fails, rather than failing the process list with it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WindowsSystemSample {
    pub processes: Vec<WindowsProcessSample>,
    pub cores: Vec<WindowsCpuSample>,
    pub memory: Option<WindowsMemoryStatus>,
    pub uptime_secs: Option<u64>,
}

// ---- record layout ----
//
// SYSTEM_PROCESS_INFORMATION field offsets. The prefix through
// KernelTime is identical; everything after the UNICODE_STRING
// ImageName shifts with pointer size. These are the long-stable
// ntddk/phnt layouts; the parser validates every read against
// the buffer, so a layout surprise degrades to an error, not UB.

struct Layout {
    header_len: usize,
    thread_len: usize,
    image_name: usize, // UNICODE_STRING: u16 len, u16 max, ptr buffer
    base_priority: usize,
    pid: usize,
    ppid: usize,
    handle_count: usize,
    session_id: usize,
    virtual_size: usize,
    working_set: usize,
    private_bytes: usize,
    io_counters: usize, // six i64 in IO_COUNTERS order
    thread_state: usize,
    thread_wait_reason: usize,
}

fn layout(ptr_size: usize) -> Option<Layout> {
    match ptr_size {
        8 => Some(Layout {
            header_len: 256,
            thread_len: 80,
            image_name: 56,
            base_priority: 72,
            pid: 80,
            ppid: 88,
            handle_count: 96,
            session_id: 100,
            virtual_size: 120,
            working_set: 144,
            private_bytes: 200,
            io_counters: 208,
            thread_state: 68,
            thread_wait_reason: 72,
        }),
        4 => Some(Layout {
            header_len: 184,
            thread_len: 60,
            image_name: 56,
            base_priority: 64,
            pid: 68,
            ppid: 72,
            handle_count: 76,
            session_id: 80,
            virtual_size: 92,
            working_set: 104,
            private_bytes: 132,
            io_counters: 136,
            thread_state: 52,
            thread_wait_reason: 56,
        }),
        _ => None,
    }
}

// Fixed offsets shared by both layouts.
const OFF_NEXT_ENTRY: usize = 0;
const OFF_THREAD_COUNT: usize = 4;
const OFF_USER_TIME: usize = 40;
const OFF_KERNEL_TIME: usize = 48;

fn read_u16(buf: &[u8], off: usize) -> Option<u16> {
    buf.get(off..off + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
}
fn read_u32(buf: &[u8], off: usize) -> Option<u32> {
    buf.get(off..off + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}
fn read_i32(buf: &[u8], off: usize) -> Option<i32> {
    read_u32(buf, off).map(|v| v as i32)
}
fn read_u64(buf: &[u8], off: usize) -> Option<u64> {
    buf.get(off..off + 8)
        .map(|b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
}
/// Pointer-sized field (HANDLE / SIZE_T), widened to u64.
fn read_ptr(buf: &[u8], off: usize, ptr_size: usize) -> Option<u64> {
    match ptr_size {
        8 => read_u64(buf, off),
        4 => read_u32(buf, off).map(u64::from),
        _ => None,
    }
}
/// LARGE_INTEGER time/counter: negative values are corrupt (or
/// the idle process's accounting quirks); clamp to 0 rather than
/// wrapping into a huge cumulative total.
fn read_time(buf: &[u8], off: usize) -> Option<u64> {
    read_u64(buf, off).map(|v| (v as i64).max(0) as u64)
}

/// Parse a `SystemProcessInformation` buffer.
///
/// `base_addr` is the address the buffer occupied when the kernel
/// filled it: `ImageName.Buffer` is an absolute pointer into the
/// buffer, so it is rebased against `base_addr` and must land
/// inside `buf`. `ptr_size` is the pointer size of the process
/// that produced the buffer (8 on 64-bit Windows, 4 on 32-bit);
/// anything else is refused.
///
/// Structural corruption (truncated header, a `NextEntryOffset`
/// that does not strictly advance inside the buffer, a name
/// pointer outside it, a pid that does not fit u32) is an `Err`
/// for the whole parse: a half-trusted process list with wrong
/// pids is worse than an honest "sampler failed" in a tool whose
/// next step is suspend/kill.
pub fn parse_system_process_information(
    buf: &[u8],
    base_addr: u64,
    ptr_size: usize,
) -> Result<Vec<WindowsProcessSample>, String> {
    let lay = layout(ptr_size)
        .ok_or_else(|| format!("unsupported pointer size {ptr_size} for process snapshot"))?;
    if buf.is_empty() {
        return Err("empty process snapshot buffer".into());
    }
    let mut out = Vec::new();
    let mut seen_pids = std::collections::HashSet::new();
    let mut off = 0usize;
    loop {
        let entry = buf
            .get(off..)
            .ok_or_else(|| format!("process entry at offset {off} outside snapshot"))?;
        if entry.len() < lay.header_len {
            return Err(format!(
                "process entry at offset {off} truncated: {} bytes, need {}",
                entry.len(),
                lay.header_len
            ));
        }
        let bad = |what: &str| format!("process entry at offset {off}: unreadable {what}");
        let next = read_u32(entry, OFF_NEXT_ENTRY).ok_or_else(|| bad("NextEntryOffset"))?;
        let threads = read_u32(entry, OFF_THREAD_COUNT).ok_or_else(|| bad("NumberOfThreads"))?;
        let pid64 = read_ptr(entry, lay.pid, ptr_size).ok_or_else(|| bad("UniqueProcessId"))?;
        let ppid64 = read_ptr(entry, lay.ppid, ptr_size)
            .ok_or_else(|| bad("InheritedFromUniqueProcessId"))?;
        let pid = u32::try_from(pid64)
            .map_err(|_| format!("process entry at offset {off}: pid {pid64} does not fit u32"))?;
        let ppid = u32::try_from(ppid64).map_err(|_| {
            format!("process entry at offset {off}: parent pid {ppid64} does not fit u32")
        })?;

        // ImageName: UNICODE_STRING { u16 Length (bytes), u16
        // MaximumLength, [pad], PWSTR Buffer }.
        let name_len = read_u16(entry, lay.image_name).ok_or_else(|| bad("ImageName.Length"))?;
        let name_ptr_off = lay.image_name + if ptr_size == 8 { 8 } else { 4 };
        let name_ptr =
            read_ptr(entry, name_ptr_off, ptr_size).ok_or_else(|| bad("ImageName.Buffer"))?;
        let name = if name_len == 0 {
            String::new()
        } else {
            if !name_len.is_multiple_of(2) {
                return Err(format!(
                    "process entry at offset {off}: odd ImageName length {name_len}"
                ));
            }
            let start = name_ptr.checked_sub(base_addr).ok_or_else(|| {
                format!("process entry at offset {off}: ImageName pointer below snapshot base")
            })?;
            let start = usize::try_from(start).map_err(|_| {
                format!("process entry at offset {off}: ImageName pointer outside snapshot")
            })?;
            let name_end = start.checked_add(name_len as usize).ok_or_else(|| {
                format!("process entry at offset {off}: ImageName outside snapshot buffer")
            })?;
            let bytes = buf.get(start..name_end).ok_or_else(|| {
                format!("process entry at offset {off}: ImageName outside snapshot buffer")
            })?;
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            // Lossy: a lone surrogate in an image name should not
            // sink the whole snapshot; the pid is what actions use.
            sanitize_process_name(&String::from_utf16_lossy(&units))
        };

        // Thread records follow the header inside this entry.
        // Only trust them when they all fit before the next entry
        // (or the end of the buffer for the last one).
        let entry_len = if next == 0 {
            entry.len()
        } else {
            next as usize
        };
        let threads_bytes = (threads as usize).saturating_mul(lay.thread_len);
        let (suspended_threads, running_threads) =
            if lay.header_len + threads_bytes <= entry_len.min(entry.len()) {
                let (mut suspended, mut running) = (0u32, 0u32);
                for i in 0..threads as usize {
                    let t = lay.header_len + i * lay.thread_len;
                    let state = read_u32(entry, t + lay.thread_state).unwrap_or(u32::MAX);
                    let reason = read_u32(entry, t + lay.thread_wait_reason).unwrap_or(u32::MAX);
                    // KTHREAD_STATE: Running=2, Waiting=5.
                    // KWAIT_REASON: Suspended=5, WrSuspended=12.
                    if state == 2 {
                        running += 1;
                    } else if state == 5 && matches!(reason, 5 | 12) {
                        suspended += 1;
                    }
                }
                (Some(suspended), Some(running))
            } else {
                (None, None)
            };

        let mut io_raw = [0u64; 6];
        for (i, slot) in io_raw.iter_mut().enumerate() {
            *slot = read_time(entry, lay.io_counters + i * 8).ok_or_else(|| bad("I/O counters"))?;
        }

        if !seen_pids.insert(pid) {
            return Err(format!(
                "process entry at offset {off}: duplicate pid {pid} in snapshot"
            ));
        }
        out.push(WindowsProcessSample {
            pid,
            ppid,
            name,
            user_time_100ns: read_time(entry, OFF_USER_TIME).ok_or_else(|| bad("UserTime"))?,
            kernel_time_100ns: read_time(entry, OFF_KERNEL_TIME)
                .ok_or_else(|| bad("KernelTime"))?,
            working_set_bytes: read_ptr(entry, lay.working_set, ptr_size)
                .ok_or_else(|| bad("WorkingSetSize"))?,
            private_bytes: read_ptr(entry, lay.private_bytes, ptr_size)
                .ok_or_else(|| bad("PrivatePageCount"))?,
            virtual_bytes: read_ptr(entry, lay.virtual_size, ptr_size)
                .ok_or_else(|| bad("VirtualSize"))?,
            threads,
            handles: read_u32(entry, lay.handle_count).ok_or_else(|| bad("HandleCount"))?,
            session_id: read_u32(entry, lay.session_id).ok_or_else(|| bad("SessionId"))?,
            base_priority: read_i32(entry, lay.base_priority).ok_or_else(|| bad("BasePriority"))?,
            suspended_threads,
            running_threads,
            io: ProcessIoCounters::from_raw(io_raw),
        });

        if next == 0 {
            break;
        }
        let next = next as usize;
        // Must strictly advance past at least the header, stay
        // aligned, and land inside the buffer: anything else is
        // corruption that would loop or read garbage pids.
        if next < lay.header_len || !next.is_multiple_of(ptr_size) || off + next >= buf.len() {
            return Err(format!(
                "process entry at offset {off}: invalid NextEntryOffset {next} \
                 (snapshot {} bytes)",
                buf.len()
            ));
        }
        off += next;
        if out.len() > MAX_PROCESSES {
            return Err("process snapshot claims implausibly many processes".into());
        }
    }
    Ok(out)
}

/// Parse a `SystemProcessorPerformanceInformation` buffer: an
/// array of 48-byte records (five i64 times + u32 interrupt
/// count + padding), one per logical processor. A trailing
/// partial record is corruption, not a core.
pub fn parse_processor_performance_information(
    buf: &[u8],
) -> Result<Vec<WindowsCpuSample>, String> {
    const RECORD: usize = 48;
    if buf.is_empty() || !buf.len().is_multiple_of(RECORD) {
        return Err(format!(
            "processor performance buffer is {} bytes, not a multiple of {RECORD}",
            buf.len()
        ));
    }
    if buf.len() / RECORD > MAX_CORES {
        return Err("processor performance buffer claims implausibly many cores".into());
    }
    let mut out = Vec::with_capacity(buf.len() / RECORD);
    for rec in buf.as_chunks::<RECORD>().0 {
        out.push(WindowsCpuSample {
            idle_time_100ns: read_time(rec, 0).unwrap_or(0),
            kernel_time_100ns: read_time(rec, 8).unwrap_or(0),
            user_time_100ns: read_time(rec, 16).unwrap_or(0),
        });
    }
    Ok(out)
}

/// Decode a `MEMORYSTATUSEX` (64 bytes: two u32 then seven u64).
pub fn parse_memory_status_ex(buf: &[u8]) -> Option<WindowsMemoryStatus> {
    if buf.len() < 64 {
        return None;
    }
    // dwLength must describe at least the struct we decode,
    // and no more than the buffer actually holds.
    let dw_length = read_u32(buf, 0)? as usize;
    if dw_length < 64 || dw_length > buf.len() {
        return None;
    }
    // dwMemoryLoad is a percentage; >100 is corrupt, and a
    // zero physical total is a false-ready empty machine.
    if read_u32(buf, 4)? > 100 {
        return None;
    }
    let total_phys = read_u64(buf, 8)?;
    if total_phys == 0 {
        return None;
    }
    let total_pagefile = read_u64(buf, 24)?;
    Some(WindowsMemoryStatus {
        total_phys_bytes: total_phys,
        avail_phys_bytes: read_u64(buf, 16)?.min(total_phys),
        total_pagefile_bytes: total_pagefile,
        avail_pagefile_bytes: read_u64(buf, 32)?.min(total_pagefile),
    })
}

/// Next buffer size for a length-mismatch retry: the API's
/// reported need when sane, else double; `None` past the cap.
pub fn next_snapshot_capacity(current: usize, reported_needed: u32) -> Option<usize> {
    let wanted = if reported_needed as usize > current {
        reported_needed as usize
    } else {
        current.saturating_mul(2)
    };
    // Slack: the process list can grow between the two calls.
    let wanted = wanted.saturating_add(64 * 1024);
    // Must make progress and stay under the cap; at the cap the
    // caller fails honestly instead of retrying the same size.
    (wanted > current && wanted <= MAX_SNAPSHOT_BYTES).then_some(wanted)
}

/// Sample every process. Windows only; elsewhere an honest
/// refusal (Linux uses `/proc`, macOS has no sampler yet).
pub fn sample_windows_processes() -> Result<Vec<WindowsProcessSample>, String> {
    #[cfg(windows)]
    {
        win::processes()
    }
    #[cfg(not(windows))]
    {
        Err("Windows process sampler (NtQuerySystemInformation) is not \
             available on this platform"
            .into())
    }
}

/// Sample processes plus best-effort cores/memory/uptime.
/// Windows only; elsewhere an honest refusal.
pub fn sample_windows_system() -> Result<WindowsSystemSample, String> {
    #[cfg(windows)]
    {
        win::system()
    }
    #[cfg(not(windows))]
    {
        Err("Windows process sampler (NtQuerySystemInformation) is not \
             available on this platform"
            .into())
    }
}

// ---- macOS: libproc process sampler ----
//
// The macOS counterpart of the Windows sampler above, closing
// the "macOS process sampler still unsupported" gap: process
// rows from libproc (`proc_listpids` + `proc_pidinfo`
// `PROC_PIDTASKALLINFO`, executable path from `proc_pidpath`,
// username from `getpwuid_r`), per-core CPU ticks from Mach
// `host_processor_info(PROCESSOR_CPU_LOAD_INFO)`, memory from
// `host_statistics64(HOST_VM_INFO64)` + `hw.memsize` /
// `vm.swapusage` sysctls, load from `getloadavg`, uptime from
// `kern.boottime`.
//
// Two unit traps, both handled explicitly:
// - `pti_total_user`/`pti_total_system` are Mach absolute-time
//   ticks, NOT nanoseconds. On Intel the timebase is 1/1 so the
//   distinction is invisible; on Apple Silicon it is 125/3 and
//   reading ticks as ns understates CPU time ~42x. The parser
//   therefore takes the `mach_timebase_info` numer/denom and
//   converts. (An x86_64 build under Rosetta reports a 1/1
//   timebase for itself while the counters stay host ticks;
//   that combination still understates CPU time and is a known
//   limit — a native arm64 build is correct.)
// - `host_processor_info` CPU ticks are `natural_t` clock ticks
//   (100 Hz), the same unit Task Manager's model uses, but
//   32-bit: they wrap after ~497 days of uptime, which the
//   caller's saturating delta reads as one idle interval.
//
// As with Windows, the parsers are pure, bounds-checked,
// compiled and unit-tested on every OS with synthetic buffers;
// only the FFI that fills them is `cfg(target_os = "macos")`,
// and off macOS sampling refuses honestly. Nothing here has
// run on a real Mac yet: evidence is the synthetic-buffer
// tests plus apple-darwin compile checks. Per-process disk
// I/O is not reported by `proc_taskallinfo` (that needs
// `proc_pid_rusage`, a separate call with its own permission
// rules), so it stays unknown rather than zero.

/// `PROC_ALL_PIDS` (libproc.h): every pid, any user.
pub const PROC_ALL_PIDS: u32 = 1;
/// `PROC_PIDTASKALLINFO` (sys/proc_info.h): `proc_bsdinfo` +
/// `proc_taskinfo` in one call.
pub const PROC_PIDTASKALLINFO: i32 = 2;
/// `sizeof(struct proc_taskallinfo)`: 136-byte `proc_bsdinfo`
/// (12 u32, `pbi_comm[16]`, `pbi_name[32]`, 6 u32/i32, padding,
/// two u64 start times) + 96-byte `proc_taskinfo` (6 u64,
/// 12 i32).
pub const PROC_TASKALLINFO_SIZE: usize = 232;
/// `sizeof(struct vm_statistics64)`: 15 `natural_t`, padding,
/// 9 `uint64_t`.
pub const VM_STATISTICS64_SIZE: usize = 136;
/// Hard cap on enumerated pids, so a corrupt size report
/// cannot make us allocate unboundedly.
pub const MAX_MACOS_PIDS: usize = 1_000_000;

/// One process from a `PROC_PIDTASKALLINFO` record. CPU times
/// are nanoseconds (converted from Mach ticks by the parser);
/// byte counts are bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MacosProcessSample {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    /// `pbi_name` (up to 32 bytes) falling back to `pbi_comm`
    /// (16 bytes) — the executable name, never argv. May be
    /// empty for a record the kernel had no name for.
    pub name: String,
    /// Executable path from `proc_pidpath`, when readable.
    /// `None` is unknown, not "no path".
    pub path: Option<String>,
    /// Username resolved from `uid` via `getpwuid_r`, when the
    /// uid has a passwd entry.
    pub user: Option<String>,
    /// `pbi_status`: SIDL=1, SRUN=2, SSLEEP=3, SSTOP=4,
    /// SZOMB=5 (sys/proc.h).
    pub status: u32,
    pub nice: i32,
    /// Process start, seconds since the epoch (`pbi_start_tvsec`).
    pub start_tvsec: u64,
    pub virtual_bytes: u64,
    pub resident_bytes: u64,
    pub user_time_ns: u64,
    pub system_time_ns: u64,
    pub threads: u32,
    pub running_threads: u32,
    /// `pti_priority` (Mach scheduling priority, not nice).
    pub priority: i32,
    /// `pbi_nfiles`: open file descriptors.
    pub open_files: u32,
}

impl MacosProcessSample {
    pub fn cpu_time_ns(&self) -> u64 {
        self.user_time_ns.saturating_add(self.system_time_ns)
    }

    /// CPU time in 100 Hz ticks, the unit Task Manager's
    /// cross-platform model uses, so CPU% deltas work
    /// identically on every sampler.
    pub fn cpu_ticks_100hz(&self) -> u64 {
        self.cpu_time_ns() / 10_000_000
    }

    /// Single-letter state in the Linux `/proc` alphabet the
    /// cross-platform model uses. Unknown statuses stay '?'
    /// rather than being guessed into Sleeping.
    pub fn state_char(&self) -> char {
        match self.status {
            1 => 'I', // SIDL
            2 => 'R', // SRUN
            3 => 'S', // SSLEEP
            4 => 'T', // SSTOP
            5 => 'Z', // SZOMB
            _ => '?',
        }
    }
}

/// One core from `host_processor_info(PROCESSOR_CPU_LOAD_INFO)`:
/// cumulative 100 Hz clock ticks in `CPU_STATE_*` order
/// (user, system, idle, nice). 32-bit counters, widened here;
/// they wrap after ~497 days (see module note).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MacosCpuSample {
    pub user_ticks: u64,
    pub system_ticks: u64,
    pub idle_ticks: u64,
    pub nice_ticks: u64,
}

impl MacosCpuSample {
    pub fn total_ticks(&self) -> u64 {
        self.user_ticks
            .saturating_add(self.system_ticks)
            .saturating_add(self.idle_ticks)
            .saturating_add(self.nice_ticks)
    }
}

/// Physical memory + swap. macOS has no single "available"
/// figure; `avail_bytes` is the conventional approximation
/// (free + inactive + speculative pages, clamped to total),
/// and `cached_bytes` is file-backed (`external_page_count`)
/// pages. Both are labelled approximations by the caller, not
/// kernel-reported availability.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MacosMemoryStatus {
    pub total_bytes: u64,
    pub avail_bytes: u64,
    pub free_bytes: u64,
    pub cached_bytes: u64,
    pub swap_total_bytes: u64,
    pub swap_free_bytes: u64,
}

/// A whole macOS sample. `processes` is the point; the rest is
/// best-effort context and stays `None`/empty when its query
/// fails, rather than failing the process list with it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MacosSystemSample {
    pub processes: Vec<MacosProcessSample>,
    pub cores: Vec<MacosCpuSample>,
    pub memory: Option<MacosMemoryStatus>,
    pub load: Option<(f32, f32, f32)>,
    pub uptime_secs: Option<u64>,
}

/// Mach absolute-time ticks -> nanoseconds via the
/// `mach_timebase_info` ratio. `None` for a zero ratio (a
/// failed timebase query must not silently read ticks as ns).
pub fn mach_ticks_to_ns(ticks: u64, numer: u32, denom: u32) -> Option<u64> {
    if numer == 0 || denom == 0 {
        return None;
    }
    let ns = (ticks as u128) * (numer as u128) / (denom as u128);
    Some(u64::try_from(ns).unwrap_or(u64::MAX))
}

fn c_string_field(buf: &[u8]) -> String {
    let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).trim().to_string()
}

/// Parse one `proc_taskallinfo` record (little-endian on both
/// x86_64 and arm64 macOS). `timebase_numer`/`timebase_denom`
/// are the `mach_timebase_info` ratio for the CPU-time fields.
///
/// Structural corruption (short buffer, negative thread
/// counts, a zero timebase) is an `Err`: a half-trusted row
/// with a wrong pid is worse than skipping the process in a
/// tool whose next step is suspend/kill.
pub fn parse_proc_taskallinfo(
    buf: &[u8],
    timebase_numer: u32,
    timebase_denom: u32,
) -> Result<MacosProcessSample, String> {
    if buf.len() < PROC_TASKALLINFO_SIZE {
        return Err(format!(
            "proc_taskallinfo record is {} bytes, need {PROC_TASKALLINFO_SIZE}",
            buf.len()
        ));
    }
    let bad = |what: &str| format!("proc_taskallinfo: unreadable {what}");
    let u32_at = |off: usize, what: &str| read_u32(buf, off).ok_or_else(|| bad(what));
    let i32_at = |off: usize, what: &str| read_i32(buf, off).ok_or_else(|| bad(what));
    let u64_at = |off: usize, what: &str| read_u64(buf, off).ok_or_else(|| bad(what));

    // proc_bsdinfo offsets (see PROC_TASKALLINFO_SIZE).
    let name32 = c_string_field(&buf[64..96]);
    let name = sanitize_process_name(&if name32.is_empty() {
        c_string_field(&buf[48..64])
    } else {
        name32
    });
    // proc_taskinfo starts at 136.
    let threads = i32_at(136 + 84, "pti_threadnum")?;
    let running = i32_at(136 + 88, "pti_numrunning")?;
    if threads < 0 || running < 0 || running > threads {
        return Err(format!(
            "proc_taskallinfo: implausible thread counts ({threads}/{running})"
        ));
    }
    // Resident cannot exceed virtual, and nice is -20..=20;
    // either out of range means the record layout is not what
    // we think it is, so refuse rather than publish the row.
    let virtual_bytes = u64_at(136, "pti_virtual_size")?;
    let resident_bytes = u64_at(136 + 8, "pti_resident_size")?;
    if resident_bytes > virtual_bytes {
        return Err(format!(
            "proc_taskallinfo: resident {resident_bytes} exceeds virtual {virtual_bytes}"
        ));
    }
    let nice = i32_at(116, "pbi_nice")?;
    if !(-20..=20).contains(&nice) {
        return Err(format!("proc_taskallinfo: implausible nice {nice}"));
    }
    let to_ns = |ticks: u64| {
        mach_ticks_to_ns(ticks, timebase_numer, timebase_denom)
            .ok_or_else(|| format!("invalid Mach timebase {timebase_numer}/{timebase_denom}"))
    };
    Ok(MacosProcessSample {
        pid: u32_at(12, "pbi_pid")?,
        ppid: u32_at(16, "pbi_ppid")?,
        uid: u32_at(20, "pbi_uid")?,
        gid: u32_at(24, "pbi_gid")?,
        name,
        path: None,
        user: None,
        status: u32_at(4, "pbi_status")?,
        nice,
        start_tvsec: u64_at(120, "pbi_start_tvsec")?,
        virtual_bytes,
        resident_bytes,
        user_time_ns: to_ns(u64_at(136 + 16, "pti_total_user")?)?,
        system_time_ns: to_ns(u64_at(136 + 24, "pti_total_system")?)?,
        threads: threads as u32,
        running_threads: running as u32,
        priority: i32_at(136 + 92, "pti_priority")?,
        open_files: u32_at(96, "pbi_nfiles")?,
    })
}

/// Parse a `proc_listpids` buffer: an array of `pid_t` (i32).
/// Negative entries are corruption and dropped; pid 0
/// (kernel_task) is kept. Sorted and deduplicated so rows are
/// stable between samples. A trailing partial entry is an
/// error, not a pid.
pub fn parse_pid_list(buf: &[u8]) -> Result<Vec<u32>, String> {
    if !buf.len().is_multiple_of(4) {
        return Err(format!(
            "pid list is {} bytes, not a multiple of 4",
            buf.len()
        ));
    }
    if buf.len() / 4 > MAX_MACOS_PIDS {
        return Err(format!(
            "pid list claims over {MAX_MACOS_PIDS} processes; refusing"
        ));
    }
    let mut pids: Vec<u32> = buf
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| i32::from_le_bytes(*c))
        .filter(|pid| *pid >= 0)
        .map(|pid| pid as u32)
        .collect();
    pids.sort_unstable();
    pids.dedup();
    Ok(pids)
}

/// Parse a `host_processor_info(PROCESSOR_CPU_LOAD_INFO)`
/// buffer: per core, four `natural_t` tick counts in
/// user/system/idle/nice order.
pub fn parse_processor_cpu_load(buf: &[u8]) -> Result<Vec<MacosCpuSample>, String> {
    const RECORD: usize = 16;
    if buf.is_empty() || !buf.len().is_multiple_of(RECORD) {
        return Err(format!(
            "processor cpu load buffer is {} bytes, not a multiple of {RECORD}",
            buf.len()
        ));
    }
    if buf.len() / RECORD > MAX_CORES {
        return Err("processor cpu load buffer claims implausibly many cores".into());
    }
    let mut out = Vec::with_capacity(buf.len() / RECORD);
    for rec in buf.as_chunks::<RECORD>().0 {
        out.push(MacosCpuSample {
            user_ticks: read_u32(rec, 0).unwrap_or(0) as u64,
            system_ticks: read_u32(rec, 4).unwrap_or(0) as u64,
            idle_ticks: read_u32(rec, 8).unwrap_or(0) as u64,
            nice_ticks: read_u32(rec, 12).unwrap_or(0) as u64,
        });
    }
    Ok(out)
}

/// Decode `vm_statistics64` page counts into bytes.
/// `total_bytes` comes from `hw.memsize` (the statistics carry
/// no total) and `swap_*` from `vm.swapusage`; both are passed
/// in so this stays a pure decode. Returns `None` on a short
/// buffer or a zero page size.
pub fn parse_vm_statistics64(
    buf: &[u8],
    page_size: u64,
    total_bytes: u64,
    swap_total_bytes: u64,
    swap_free_bytes: u64,
) -> Option<MacosMemoryStatus> {
    if buf.len() < VM_STATISTICS64_SIZE
        || page_size == 0
        || !page_size.is_power_of_two()
        || page_size > 1024 * 1024
        || total_bytes == 0
    {
        return None;
    }
    // natural_t fields: free, active, inactive, wire, ...,
    // purgeable (12), speculative (14).
    let pages = |idx: usize| read_u32(buf, idx * 4).unwrap_or(0) as u64;
    let free = pages(0);
    let inactive = pages(2);
    let speculative = pages(14);
    // uint64_t fields start at 64: decompressions, compressions,
    // swapins, swapouts, compressor_page_count, throttled_count,
    // external_page_count (file-backed), internal_page_count, ...
    let external = read_u64(buf, 64 + 6 * 8).unwrap_or(0);
    let bytes = |n: u64| n.saturating_mul(page_size);
    Some(MacosMemoryStatus {
        total_bytes,
        avail_bytes: bytes(free + inactive + speculative).min(total_bytes),
        free_bytes: bytes(free).min(total_bytes),
        cached_bytes: bytes(external).min(total_bytes),
        swap_total_bytes,
        swap_free_bytes: swap_free_bytes.min(swap_total_bytes),
    })
}

/// Decode `struct xsw_usage` (`vm.swapusage` sysctl): three
/// u64 (total, available, used) then page size / encrypted.
/// Returns (total, free); `None` on a short buffer.
pub fn parse_xsw_usage(buf: &[u8]) -> Option<(u64, u64)> {
    if buf.len() < 24 {
        return None;
    }
    let total = read_u64(buf, 0)?;
    let avail = read_u64(buf, 8)?;
    let used = read_u64(buf, 16)?;
    // The three fields must cohere; a lying used/avail pair is
    // corrupt, not something to clamp into a plausible swap row.
    if avail > total || used != total - avail {
        return None;
    }
    Some((total, avail))
}

/// Sample every process. macOS only; elsewhere an honest
/// refusal (Linux uses `/proc`, Windows the NT sampler above).
pub fn sample_macos_processes() -> Result<Vec<MacosProcessSample>, String> {
    #[cfg(target_os = "macos")]
    {
        mac::processes()
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err("macOS process sampler (libproc) is not available on this platform".into())
    }
}

/// Sample processes plus best-effort cores/memory/load/uptime.
/// macOS only; elsewhere an honest refusal.
pub fn sample_macos_system() -> Result<MacosSystemSample, String> {
    #[cfg(target_os = "macos")]
    {
        mac::system()
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err("macOS process sampler (libproc) is not available on this platform".into())
    }
}

#[cfg(target_os = "macos")]
mod mac {
    use super::{
        parse_pid_list, parse_proc_taskallinfo, parse_processor_cpu_load, parse_vm_statistics64,
        parse_xsw_usage, MacosCpuSample, MacosMemoryStatus, MacosProcessSample, MacosSystemSample,
        MAX_MACOS_PIDS, PROC_ALL_PIDS, PROC_PIDTASKALLINFO, PROC_TASKALLINFO_SIZE,
        VM_STATISTICS64_SIZE,
    };
    use std::collections::HashMap;
    use std::ffi::{c_char, c_int, c_void, CStr, CString};

    extern "C" {
        fn proc_listpids(
            type_: u32,
            typeinfo: u32,
            buffer: *mut c_void,
            buffersize: c_int,
        ) -> c_int;
        fn proc_pidinfo(
            pid: c_int,
            flavor: c_int,
            arg: u64,
            buffer: *mut c_void,
            buffersize: c_int,
        ) -> c_int;
        fn proc_pidpath(pid: c_int, buffer: *mut c_void, buffersize: u32) -> c_int;
        fn mach_timebase_info(info: *mut u32) -> c_int;
        fn mach_host_self() -> u32;
        fn host_processor_info(
            host: u32,
            flavor: c_int,
            processor_count: *mut u32,
            processor_info: *mut *mut c_int,
            processor_info_count: *mut u32,
        ) -> c_int;
        fn host_statistics64(
            host: u32,
            flavor: c_int,
            host_info: *mut c_int,
            host_info_count: *mut u32,
        ) -> c_int;
        fn host_page_size(host: u32, page_size: *mut usize) -> c_int;
        fn vm_deallocate(task: u32, address: usize, size: usize) -> c_int;
        fn sysctlbyname(
            name: *const c_char,
            oldp: *mut c_void,
            oldlenp: *mut usize,
            newp: *mut c_void,
            newlen: usize,
        ) -> c_int;
        fn getloadavg(loadavg: *mut f64, nelem: c_int) -> c_int;
        fn getpwuid_r(
            uid: u32,
            pwd: *mut c_void,
            buffer: *mut c_char,
            bufsize: usize,
            result: *mut *mut c_void,
        ) -> c_int;
        fn __error() -> *mut c_int;
    }
    extern "C" {
        // The current task port (mach_task_self() is a macro
        // over this global in the headers).
        static mach_task_self_: u32;
    }

    fn errno() -> c_int {
        // SAFETY: __error returns this thread's errno slot.
        unsafe { *__error() }
    }

    fn timebase() -> Result<(u32, u32), String> {
        let mut info = [0u32; 2]; // numer, denom
                                  // SAFETY: info is a live two-u32 out buffer, the
                                  // documented mach_timebase_info_data_t layout.
        let kr = unsafe { mach_timebase_info(info.as_mut_ptr()) };
        if kr != 0 || info[0] == 0 || info[1] == 0 {
            return Err(format!(
                "mach_timebase_info failed (kern_return {kr}, {}/{})",
                info[0], info[1]
            ));
        }
        Ok((info[0], info[1]))
    }

    fn pid_list() -> Result<Vec<u32>, String> {
        // Size query first, then fill, retrying if the table
        // grew between calls (a full buffer may be truncated).
        for _ in 0..4 {
            // SAFETY: null buffer is the documented size query.
            let needed = unsafe { proc_listpids(PROC_ALL_PIDS, 0, std::ptr::null_mut(), 0) };
            if needed <= 0 {
                return Err(format!(
                    "proc_listpids size query failed: errno {}",
                    errno()
                ));
            }
            let needed = needed as usize;
            if needed / 4 > MAX_MACOS_PIDS {
                return Err(format!("proc_listpids reports {needed} bytes; refusing"));
            }
            // Slack for processes started between the two calls.
            let capacity = needed + 64 * 4;
            let mut buf = vec![0u8; capacity];
            // SAFETY: buf has `capacity` writable bytes.
            let filled = unsafe {
                proc_listpids(
                    PROC_ALL_PIDS,
                    0,
                    buf.as_mut_ptr() as *mut c_void,
                    capacity as c_int,
                )
            };
            if filled <= 0 {
                return Err(format!("proc_listpids failed: errno {}", errno()));
            }
            let filled = filled as usize;
            if filled >= capacity {
                continue; // possibly truncated; re-size and retry
            }
            buf.truncate(filled);
            return parse_pid_list(&buf);
        }
        Err("proc_listpids table kept growing between size queries".into())
    }

    fn username(uid: u32, cache: &mut HashMap<u32, Option<String>>) -> Option<String> {
        if let Some(hit) = cache.get(&uid) {
            return hit.clone();
        }
        // struct passwd is 72 bytes on macOS (pw_name first);
        // only pw_name is read, from the caller-owned buffer
        // getpwuid_r fills, so no static-storage race.
        let mut pwd = [0usize; 9];
        let mut buf = vec![0 as c_char; 1024];
        let mut result: *mut c_void = std::ptr::null_mut();
        // SAFETY: pwd/buf/result are live out buffers of the
        // documented shapes; result is null when no entry.
        let rc = unsafe {
            getpwuid_r(
                uid,
                pwd.as_mut_ptr() as *mut c_void,
                buf.as_mut_ptr(),
                buf.len(),
                &mut result,
            )
        };
        let name = if rc == 0 && !result.is_null() && pwd[0] != 0 {
            // SAFETY: pw_name points into buf, NUL-terminated
            // by getpwuid_r; copied out before buf drops.
            let s = unsafe { CStr::from_ptr(pwd[0] as *const c_char) }
                .to_string_lossy()
                .trim()
                .to_string();
            (!s.is_empty()).then_some(s)
        } else {
            None
        };
        cache.insert(uid, name.clone());
        name
    }

    pub fn processes() -> Result<Vec<MacosProcessSample>, String> {
        let (numer, denom) = timebase()?;
        let pids = pid_list()?;
        let mut users: HashMap<u32, Option<String>> = HashMap::new();
        let mut out = Vec::with_capacity(pids.len());
        let mut skipped = 0usize;
        for pid in &pids {
            let mut buf = [0u8; PROC_TASKALLINFO_SIZE];
            // SAFETY: buf is exactly proc_taskallinfo-sized.
            let rc = unsafe {
                proc_pidinfo(
                    *pid as c_int,
                    PROC_PIDTASKALLINFO,
                    0,
                    buf.as_mut_ptr() as *mut c_void,
                    buf.len() as c_int,
                )
            };
            if rc != PROC_TASKALLINFO_SIZE as c_int {
                // Exited mid-scan, or a process libproc will not
                // describe to this user. Skipping is honest;
                // inventing a zero row is not.
                skipped += 1;
                continue;
            }
            let mut sample = match parse_proc_taskallinfo(&buf, numer, denom) {
                Ok(s) => s,
                Err(_) => {
                    skipped += 1;
                    continue;
                }
            };
            // The record's own pid is authoritative; if it does
            // not match the pid we asked about, the row cannot
            // be trusted for suspend/kill.
            if sample.pid != *pid {
                skipped += 1;
                continue;
            }
            let mut path_buf = vec![0 as c_char; 4096];
            // SAFETY: path_buf is writable; the return is the
            // path length, 0/negative on failure.
            let len = unsafe {
                proc_pidpath(
                    *pid as c_int,
                    path_buf.as_mut_ptr() as *mut c_void,
                    path_buf.len() as u32,
                )
            };
            if len > 0 {
                // SAFETY: proc_pidpath NUL-terminates within
                // the buffer on success.
                let path = unsafe { CStr::from_ptr(path_buf.as_ptr()) }
                    .to_string_lossy()
                    .trim()
                    .to_string();
                if !path.is_empty() {
                    sample.path = Some(path);
                }
            }
            sample.user = username(sample.uid, &mut users);
            out.push(sample);
        }
        if out.is_empty() && !pids.is_empty() {
            return Err(format!(
                "libproc described none of {} processes ({skipped} skipped)",
                pids.len()
            ));
        }
        Ok(out)
    }

    fn cores() -> Vec<MacosCpuSample> {
        let mut count: u32 = 0;
        let mut info: *mut c_int = std::ptr::null_mut();
        let mut info_count: u32 = 0;
        // SAFETY: out-pointers are live; on success `info` is a
        // Mach-allocated array of info_count c_int, freed with
        // vm_deallocate below.
        let kr = unsafe {
            host_processor_info(
                mach_host_self(),
                2, // PROCESSOR_CPU_LOAD_INFO
                &mut count,
                &mut info,
                &mut info_count,
            )
        };
        if kr != 0 || info.is_null() || count == 0 {
            return Vec::new();
        }
        let bytes = (info_count as usize).saturating_mul(4);
        // SAFETY: info holds info_count readable c_int.
        let buf = unsafe { std::slice::from_raw_parts(info as *const u8, bytes) }.to_vec();
        // SAFETY: releasing the Mach allocation exactly once.
        unsafe { vm_deallocate(mach_task_self_, info as usize, bytes) };
        // Trust the record count over the byte count: a short
        // array is dropped whole by the parser's length check.
        let want = count as usize * 16;
        if buf.len() < want {
            return Vec::new();
        }
        parse_processor_cpu_load(&buf[..want]).unwrap_or_default()
    }

    fn sysctl_bytes(name: &str, capacity: usize) -> Option<Vec<u8>> {
        let cname = CString::new(name).ok()?;
        let mut buf = vec![0u8; capacity];
        let mut len = capacity;
        // SAFETY: buf has `capacity` writable bytes and len is
        // the live in/out length.
        let rc = unsafe {
            sysctlbyname(
                cname.as_ptr(),
                buf.as_mut_ptr() as *mut c_void,
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 {
            return None;
        }
        buf.truncate(len.min(capacity));
        Some(buf)
    }

    fn memory() -> Option<MacosMemoryStatus> {
        let total = sysctl_bytes("hw.memsize", 8).and_then(|b| {
            b.get(..8)
                .map(|s| u64::from_le_bytes(s.try_into().unwrap()))
        })?;
        let (swap_total, swap_free) = sysctl_bytes("vm.swapusage", 32)
            .and_then(|b| parse_xsw_usage(&b))
            .unwrap_or((0, 0));
        let mut page_size: usize = 0;
        // SAFETY: page_size is a live out-pointer.
        if unsafe { host_page_size(mach_host_self(), &mut page_size) } != 0 || page_size == 0 {
            return None;
        }
        let mut buf = [0u8; VM_STATISTICS64_SIZE];
        let mut count = (VM_STATISTICS64_SIZE / 4) as u32; // HOST_VM_INFO64_COUNT
                                                           // SAFETY: buf is vm_statistics64-sized; count is the
                                                           // documented in/out natural_t count.
        let kr = unsafe {
            host_statistics64(
                mach_host_self(),
                4, // HOST_VM_INFO64
                buf.as_mut_ptr() as *mut c_int,
                &mut count,
            )
        };
        if kr != 0 {
            return None;
        }
        parse_vm_statistics64(&buf, page_size as u64, total, swap_total, swap_free)
    }

    fn load() -> Option<(f32, f32, f32)> {
        let mut avg = [0f64; 3];
        // SAFETY: avg is a live three-f64 out buffer.
        if unsafe { getloadavg(avg.as_mut_ptr(), 3) } != 3 {
            return None;
        }
        Some((avg[0] as f32, avg[1] as f32, avg[2] as f32))
    }

    fn uptime() -> Option<u64> {
        // kern.boottime: struct timeval { i64 tv_sec; i32 tv_usec; }
        let boot = sysctl_bytes("kern.boottime", 16)?;
        let boot_secs = i64::from_le_bytes(boot.get(..8)?.try_into().ok()?);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs() as i64;
        u64::try_from(now.saturating_sub(boot_secs)).ok()
    }

    pub fn system() -> Result<MacosSystemSample, String> {
        Ok(MacosSystemSample {
            processes: processes()?,
            cores: cores(),
            memory: memory(),
            load: load(),
            uptime_secs: uptime(),
        })
    }
}

#[cfg(windows)]
mod win {
    use super::{
        next_snapshot_capacity, parse_memory_status_ex, parse_processor_performance_information,
        parse_system_process_information, WindowsCpuSample, WindowsMemoryStatus,
        WindowsProcessSample, WindowsSystemSample, STATUS_INFO_LENGTH_MISMATCH,
        SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION, SYSTEM_PROCESS_INFORMATION,
    };
    use std::ffi::c_void;

    type Handle = *mut c_void;
    type Dword = u32;
    type Bool = i32;
    type NtStatus = i32;
    type NtQueryFn = unsafe extern "system" fn(u32, *mut c_void, u32, *mut u32) -> NtStatus;

    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryW(name: *const u16) -> Handle;
        fn GetProcAddress(module: Handle, name: *const u8) -> *mut c_void;
        fn GetLastError() -> Dword;
        fn GlobalMemoryStatusEx(status: *mut u8) -> Bool;
        fn GetTickCount64() -> u64;
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Resolve `NtQuerySystemInformation` from ntdll.dll at call
    /// time (same pattern as `process_control`): a missing export
    /// is an honest error, never a load-time failure. The library
    /// handle is deliberately not freed; ntdll lives as long as
    /// the process.
    fn nt_query_fn() -> Result<NtQueryFn, String> {
        // SAFETY: NUL-terminated strings; a non-null result is
        // the NT export with the documented signature.
        unsafe {
            let ntdll = LoadLibraryW(wide("ntdll.dll").as_ptr());
            if ntdll.is_null() {
                return Err(format!(
                    "could not load ntdll.dll to resolve NtQuerySystemInformation: \
                     Windows error {}",
                    GetLastError()
                ));
            }
            let addr = GetProcAddress(ntdll, b"NtQuerySystemInformation\0".as_ptr());
            if addr.is_null() {
                return Err("NtQuerySystemInformation is not exported by ntdll.dll \
                     on this Windows version"
                    .into());
            }
            Ok(std::mem::transmute::<*mut c_void, NtQueryFn>(addr))
        }
    }

    /// Query one information class, growing the buffer while the
    /// kernel reports `STATUS_INFO_LENGTH_MISMATCH`. Returns the
    /// buffer and its base address (name pointers inside a
    /// process snapshot are absolute; the Vec must not move
    /// between the call and parsing, and it does not).
    fn query(class: u32, initial: usize) -> Result<Vec<u8>, String> {
        let f = nt_query_fn()?;
        let mut capacity = initial;
        loop {
            let mut buf = vec![0u8; capacity];
            let mut returned: u32 = 0;
            // SAFETY: buf is `capacity` writable bytes; returned
            // is a live u32. The kernel writes at most `capacity`.
            let status = unsafe {
                f(
                    class,
                    buf.as_mut_ptr() as *mut c_void,
                    capacity as u32,
                    &mut returned,
                )
            };
            if status >= 0 {
                buf.truncate((returned as usize).min(capacity));
                return Ok(buf);
            }
            if status == STATUS_INFO_LENGTH_MISMATCH {
                capacity = next_snapshot_capacity(capacity, returned).ok_or_else(|| {
                    format!(
                        "system information class {class} needs over {} MiB; refusing",
                        super::MAX_SNAPSHOT_BYTES / (1024 * 1024)
                    )
                })?;
                continue;
            }
            return Err(format!(
                "NtQuerySystemInformation(class {class}) failed: NTSTATUS 0x{:08X}",
                status as u32
            ));
        }
    }

    pub fn processes() -> Result<Vec<WindowsProcessSample>, String> {
        let buf = query(SYSTEM_PROCESS_INFORMATION, 1024 * 1024)?;
        parse_system_process_information(&buf, buf.as_ptr() as u64, std::mem::size_of::<usize>())
    }

    fn cores() -> Vec<WindowsCpuSample> {
        // 256 cores * 48 bytes fits the first try on any real
        // machine; query() grows if the kernel disagrees.
        query(SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION, 256 * 48)
            .and_then(|buf| parse_processor_performance_information(&buf))
            .unwrap_or_default()
    }

    fn memory() -> Option<WindowsMemoryStatus> {
        let mut buf = [0u8; 64];
        buf[0..4].copy_from_slice(&64u32.to_le_bytes()); // dwLength
                                                         // SAFETY: buf is exactly MEMORYSTATUSEX-sized and
                                                         // dwLength is set as the API requires.
        if unsafe { GlobalMemoryStatusEx(buf.as_mut_ptr()) } == 0 {
            return None;
        }
        parse_memory_status_ex(&buf)
    }

    pub fn system() -> Result<WindowsSystemSample, String> {
        Ok(WindowsSystemSample {
            processes: processes()?,
            cores: cores(),
            memory: memory(),
            // SAFETY: GetTickCount64 has no preconditions.
            uptime_secs: Some(unsafe { GetTickCount64() } / 1000),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0x0000_7FF6_0000_0000;

    fn put_u16(buf: &mut [u8], off: usize, v: u16) {
        buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn put_u32(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put_i32(buf: &mut [u8], off: usize, v: i32) {
        put_u32(buf, off, v as u32);
    }
    fn put_u64(buf: &mut [u8], off: usize, v: u64) {
        buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }
    fn put_ptr(buf: &mut [u8], off: usize, ptr_size: usize, v: u64) {
        if ptr_size == 8 {
            put_u64(buf, off, v);
        } else {
            put_u32(buf, off, v as u32);
        }
    }

    /// Build one synthetic entry at `off` in `buf`, name stored
    /// right after the thread records; returns entry length.
    #[allow(clippy::too_many_arguments)]
    fn entry(
        buf: &mut [u8],
        off: usize,
        ptr_size: usize,
        pid: u32,
        ppid: u32,
        name: &str,
        threads: &[(u32, u32)], // (state, wait_reason)
        next: bool,
    ) -> usize {
        let lay = layout(ptr_size).unwrap();
        let name_units: Vec<u16> = name.encode_utf16().collect();
        let name_off = off + lay.header_len + threads.len() * lay.thread_len;
        let total = lay.header_len + threads.len() * lay.thread_len + name_units.len() * 2;
        // Entries are pointer-aligned in the real buffer.
        let total = total.div_ceil(ptr_size) * ptr_size;
        let e = &mut buf[off..off + total];
        put_u32(e, OFF_NEXT_ENTRY, if next { total as u32 } else { 0 });
        put_u32(e, OFF_THREAD_COUNT, threads.len() as u32);
        put_u64(e, OFF_USER_TIME, 3_000_000); // 0.3 s
        put_u64(e, OFF_KERNEL_TIME, 2_000_000); // 0.2 s
        put_u16(e, lay.image_name, (name_units.len() * 2) as u16);
        put_u16(e, lay.image_name + 2, (name_units.len() * 2) as u16);
        let name_ptr_off = lay.image_name + if ptr_size == 8 { 8 } else { 4 };
        let base = if ptr_size == 8 { BASE } else { 0x1000_0000 };
        put_ptr(e, name_ptr_off, ptr_size, base + name_off as u64);
        put_i32(e, lay.base_priority, 8);
        put_ptr(e, lay.pid, ptr_size, pid as u64);
        put_ptr(e, lay.ppid, ptr_size, ppid as u64);
        put_u32(e, lay.handle_count, 321);
        put_u32(e, lay.session_id, 1);
        put_ptr(e, lay.virtual_size, ptr_size, 512 * 1024 * 1024);
        put_ptr(e, lay.working_set, ptr_size, 64 * 1024 * 1024);
        put_ptr(e, lay.private_bytes, ptr_size, 48 * 1024 * 1024);
        for i in 0..6 {
            put_u64(e, lay.io_counters + i * 8, (i as u64 + 1) * 1000);
        }
        for (i, (state, reason)) in threads.iter().enumerate() {
            let t = lay.header_len + i * lay.thread_len;
            put_u32(e, t + lay.thread_state, *state);
            put_u32(e, t + lay.thread_wait_reason, *reason);
        }
        for (i, u) in name_units.iter().enumerate() {
            put_u16(buf, name_off + i * 2, *u);
        }
        total
    }

    fn synthetic(ptr_size: usize) -> Vec<u8> {
        let mut buf = vec![0u8; 8192];
        // Idle (pid 0, no name), a running app, a fully suspended
        // app (both threads Waiting/Suspended + WrSuspended).
        let a = entry(&mut buf, 0, ptr_size, 0, 0, "", &[(5, 0)], true);
        let b = entry(
            &mut buf,
            a,
            ptr_size,
            4242,
            1000,
            "crabbyfiles.exe",
            &[(2, 0), (5, 6), (5, 5)],
            true,
        );
        let c = entry(
            &mut buf,
            a + b,
            ptr_size,
            777,
            4242,
            "suspended.exe",
            &[(5, 5), (5, 12)],
            false,
        );
        buf.truncate(a + b + c);
        buf
    }

    #[test]
    fn parses_64bit_snapshot() {
        let buf = synthetic(8);
        let rows = parse_system_process_information(&buf, BASE, 8).unwrap();
        assert_eq!(rows.len(), 3);

        assert_eq!(rows[0].pid, 0);
        assert_eq!(rows[0].name, "");

        let app = &rows[1];
        assert_eq!((app.pid, app.ppid), (4242, 1000));
        assert_eq!(app.name, "crabbyfiles.exe");
        assert_eq!(app.threads, 3);
        assert_eq!(app.handles, 321);
        assert_eq!(app.session_id, 1);
        assert_eq!(app.base_priority, 8);
        assert_eq!(app.working_set_bytes, 64 * 1024 * 1024);
        assert_eq!(app.private_bytes, 48 * 1024 * 1024);
        assert_eq!(app.virtual_bytes, 512 * 1024 * 1024);
        assert_eq!(app.cpu_time_100ns(), 5_000_000);
        assert_eq!(app.cpu_ticks_100hz(), 50);
        assert_eq!(app.running_threads, Some(1));
        assert_eq!(app.suspended_threads, Some(1));
        assert!(!app.is_suspended());
        assert_eq!(app.io.read_operations, 1000);
        assert_eq!(app.io.other_transfer_bytes, 6000);

        let frozen = &rows[2];
        assert_eq!(frozen.name, "suspended.exe");
        assert_eq!(frozen.suspended_threads, Some(2));
        assert!(frozen.is_suspended());
    }

    #[test]
    fn parses_32bit_snapshot() {
        let buf = synthetic(4);
        let rows = parse_system_process_information(&buf, 0x1000_0000, 4).unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[1].pid, 4242);
        assert_eq!(rows[1].name, "crabbyfiles.exe");
        assert_eq!(rows[1].handles, 321);
        assert!(rows[2].is_suspended());
    }

    #[test]
    fn rejects_corrupt_snapshots() {
        // Empty / bad pointer size / truncated header.
        assert!(parse_system_process_information(&[], BASE, 8).is_err());
        assert!(parse_system_process_information(&[0u8; 512], BASE, 2).is_err());
        assert!(parse_system_process_information(&[0u8; 100], BASE, 8).is_err());

        // NextEntryOffset that does not advance past the header.
        let mut buf = synthetic(8);
        put_u32(&mut buf, OFF_NEXT_ENTRY, 8);
        let e = parse_system_process_information(&buf, BASE, 8).unwrap_err();
        assert!(e.contains("NextEntryOffset"), "{e}");

        // NextEntryOffset past the end of the buffer.
        let mut buf = synthetic(8);
        put_u32(&mut buf, OFF_NEXT_ENTRY, 1_000_000);
        assert!(parse_system_process_information(&buf, BASE, 8).is_err());

        // Name pointer outside the buffer (wrong base).
        let buf = synthetic(8);
        let e = parse_system_process_information(&buf, BASE + 0x10_0000, 8).unwrap_err();
        assert!(e.contains("ImageName"), "{e}");
    }

    #[test]
    fn thread_records_that_do_not_fit_are_unknown_not_guessed() {
        // Claim far more threads than the entry holds.
        let mut buf = synthetic(8);
        put_u32(&mut buf, OFF_THREAD_COUNT, 10_000);
        let rows = parse_system_process_information(&buf, BASE, 8).unwrap();
        assert_eq!(rows[0].suspended_threads, None);
        assert_eq!(rows[0].running_threads, None);
        assert!(!rows[0].is_suspended());
    }

    #[test]
    fn processor_and_memory_models() {
        let mut buf = vec![0u8; 96];
        // Core 0: idle 8s, kernel 10s (incl. idle), user 2s.
        put_u64(&mut buf, 0, 80_000_000);
        put_u64(&mut buf, 8, 100_000_000);
        put_u64(&mut buf, 16, 20_000_000);
        let cores = parse_processor_performance_information(&buf).unwrap();
        assert_eq!(cores.len(), 2);
        assert_eq!(cores[0].total_100ns(), 120_000_000);
        assert!(parse_processor_performance_information(&buf[..50]).is_err());
        assert!(parse_processor_performance_information(&[]).is_err());

        let mut mem = [0u8; 64];
        put_u32(&mut mem, 0, 64);
        put_u64(&mut mem, 8, 16 << 30);
        put_u64(&mut mem, 16, 8 << 30);
        put_u64(&mut mem, 24, 20 << 30);
        put_u64(&mut mem, 32, 12 << 30);
        let m = parse_memory_status_ex(&mem).unwrap();
        assert_eq!(m.total_phys_bytes, 16 << 30);
        assert_eq!(m.avail_pagefile_bytes, 12 << 30);
        assert_eq!(parse_memory_status_ex(&mem[..32]), None);
    }

    #[test]
    fn capacity_growth_is_bounded() {
        assert_eq!(next_snapshot_capacity(1024, 4096), Some(4096 + 64 * 1024));
        // Reported need not larger: double instead.
        assert_eq!(next_snapshot_capacity(1024, 512), Some(2048 + 64 * 1024));
        assert_eq!(next_snapshot_capacity(MAX_SNAPSHOT_BYTES, u32::MAX), None);
    }

    #[cfg(not(windows))]
    #[test]
    fn off_windows_refuses_honestly() {
        let e = sample_windows_processes().unwrap_err();
        assert!(e.contains("not available on this platform"), "{e}");
        assert!(sample_windows_system().is_err());
    }

    fn mac_record() -> Vec<u8> {
        let mut buf = vec![0u8; PROC_TASKALLINFO_SIZE];
        put_u32(&mut buf, 4, 2); // pbi_status = SRUN
        put_u32(&mut buf, 12, 4242); // pbi_pid
        put_u32(&mut buf, 16, 1); // pbi_ppid
        put_u32(&mut buf, 20, 501); // pbi_uid
        put_u32(&mut buf, 24, 20); // pbi_gid
        buf[48..48 + 6].copy_from_slice(b"crabby"); // pbi_comm
        buf[64..64 + 16].copy_from_slice(b"crabby-task-mana"); // pbi_name (truncated at 32 in kernel)
        put_u32(&mut buf, 96, 17); // pbi_nfiles
        put_i32(&mut buf, 116, 5); // pbi_nice
        put_u64(&mut buf, 120, 1_700_000_000); // pbi_start_tvsec
        put_u64(&mut buf, 136, 2 << 30); // pti_virtual_size
        put_u64(&mut buf, 144, 128 << 20); // pti_resident_size
                                           // Mach ticks: at 125/3, 24_000 ticks = 1_000_000 ns.
        put_u64(&mut buf, 152, 24_000); // pti_total_user
        put_u64(&mut buf, 160, 12_000); // pti_total_system
        put_i32(&mut buf, 136 + 84, 9); // pti_threadnum
        put_i32(&mut buf, 136 + 88, 2); // pti_numrunning
        put_i32(&mut buf, 136 + 92, 31); // pti_priority
        buf
    }

    #[test]
    fn parses_macos_taskallinfo_with_timebase() {
        // Apple Silicon timebase: ticks are not nanoseconds.
        let s = parse_proc_taskallinfo(&mac_record(), 125, 3).unwrap();
        assert_eq!((s.pid, s.ppid, s.uid, s.gid), (4242, 1, 501, 20));
        assert_eq!(s.name, "crabby-task-mana");
        assert_eq!(s.state_char(), 'R');
        assert_eq!(s.nice, 5);
        assert_eq!(s.open_files, 17);
        assert_eq!(s.threads, 9);
        assert_eq!(s.running_threads, 2);
        assert_eq!(s.priority, 31);
        assert_eq!(s.resident_bytes, 128 << 20);
        assert_eq!(s.virtual_bytes, 2 << 30);
        assert_eq!(s.user_time_ns, 1_000_000);
        assert_eq!(s.system_time_ns, 500_000);
        assert_eq!(s.cpu_time_ns(), 1_500_000);
        // Intel timebase is identity.
        let s = parse_proc_taskallinfo(&mac_record(), 1, 1).unwrap();
        assert_eq!(s.user_time_ns, 24_000);
        // pbi_name empty falls back to pbi_comm.
        let mut buf = mac_record();
        buf[64..96].fill(0);
        assert_eq!(parse_proc_taskallinfo(&buf, 1, 1).unwrap().name, "crabby");
        // Status alphabet, unknown stays unknown.
        for (status, ch) in [(1, 'I'), (3, 'S'), (4, 'T'), (5, 'Z'), (99, '?')] {
            let mut buf = mac_record();
            put_u32(&mut buf, 4, status);
            assert_eq!(parse_proc_taskallinfo(&buf, 1, 1).unwrap().state_char(), ch);
        }
    }

    #[test]
    fn rejects_corrupt_macos_records() {
        assert!(parse_proc_taskallinfo(&[0u8; 100], 1, 1).is_err());
        // Zero timebase must not read ticks as nanoseconds.
        assert!(parse_proc_taskallinfo(&mac_record(), 0, 1).is_err());
        assert!(parse_proc_taskallinfo(&mac_record(), 125, 0).is_err());
        assert_eq!(mach_ticks_to_ns(100, 0, 0), None);
        // Negative thread counts are corruption.
        let mut buf = mac_record();
        put_i32(&mut buf, 136 + 84, -1);
        assert!(parse_proc_taskallinfo(&buf, 1, 1).is_err());
        // Saturating conversion, no wrap.
        assert_eq!(mach_ticks_to_ns(u64::MAX, 125, 3), Some(u64::MAX));
    }

    #[test]
    fn macos_pid_list_cpu_and_memory_models() {
        let mut buf = Vec::new();
        for pid in [4242i32, 0, 1, 4242, -7] {
            buf.extend_from_slice(&pid.to_le_bytes());
        }
        assert_eq!(parse_pid_list(&buf).unwrap(), vec![0, 1, 4242]);
        assert!(parse_pid_list(&buf[..6]).is_err());
        assert_eq!(parse_pid_list(&[]).unwrap(), Vec::<u32>::new());

        let mut cpu = vec![0u8; 32];
        put_u32(&mut cpu, 0, 100); // user
        put_u32(&mut cpu, 4, 50); // system
        put_u32(&mut cpu, 8, 800); // idle
        put_u32(&mut cpu, 12, 10); // nice
        let cores = parse_processor_cpu_load(&cpu).unwrap();
        assert_eq!(cores.len(), 2);
        assert_eq!(cores[0].total_ticks(), 960);
        assert_eq!(cores[0].idle_ticks, 800);
        assert!(parse_processor_cpu_load(&cpu[..20]).is_err());
        assert!(parse_processor_cpu_load(&[]).is_err());

        let mut vm = vec![0u8; VM_STATISTICS64_SIZE];
        put_u32(&mut vm, 0, 1000); // free pages
        put_u32(&mut vm, 8, 2000); // inactive
        put_u32(&mut vm, 56, 500); // speculative (index 14)
        put_u64(&mut vm, 64 + 48, 3000); // external (file-backed)
        let page = 16384u64;
        let m = parse_vm_statistics64(&vm, page, 16 << 30, 2 << 30, 1 << 30).unwrap();
        assert_eq!(m.free_bytes, 1000 * page);
        assert_eq!(m.avail_bytes, 3500 * page);
        assert_eq!(m.cached_bytes, 3000 * page);
        assert_eq!(m.swap_free_bytes, 1 << 30);
        assert_eq!(parse_vm_statistics64(&vm[..64], page, 1, 0, 0), None);
        assert_eq!(parse_vm_statistics64(&vm, 0, 1, 0, 0), None);

        let mut swap = vec![0u8; 32];
        put_u64(&mut swap, 0, 4 << 30);
        put_u64(&mut swap, 8, 3 << 30);
        put_u64(&mut swap, 16, 1 << 30); // used = total - avail (proof80 coherence)
        assert_eq!(parse_xsw_usage(&swap), Some((4 << 30, 3 << 30)));
        assert_eq!(parse_xsw_usage(&swap[..16]), None);
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn off_macos_refuses_honestly() {
        let e = sample_macos_processes().unwrap_err();
        assert!(e.contains("not available on this platform"), "{e}");
        assert!(sample_macos_system().is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_snapshot_lists_own_process() {
        // Read-only: enumerate and find ourselves.
        let rows = sample_macos_processes().expect("process snapshot");
        let me = rows
            .iter()
            .find(|r| r.pid == std::process::id())
            .expect("own process in snapshot");
        assert!(me.threads >= 1);
        assert!(!me.name.is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn windows_snapshot_lists_own_process() {
        // Read-only: enumerate and find ourselves.
        let rows = sample_windows_processes().expect("process snapshot");
        let me = rows
            .iter()
            .find(|r| r.pid == std::process::id())
            .expect("own process in snapshot");
        assert!(me.threads >= 1);
        assert!(me.handles >= 1);
        assert!(!me.name.is_empty());
    }

    #[test]
    fn hostile_sampler_inputs() {
        assert_eq!(sanitize_process_name("a\u{1b}[31mb\u{202e}c"), "a[31mbc");
        // Memory status: bad dwLength, avail clamped to total.
        let mut buf = vec![0u8; 64];
        buf[0..4].copy_from_slice(&64u32.to_le_bytes());
        buf[8..16].copy_from_slice(&100u64.to_le_bytes());
        buf[16..24].copy_from_slice(&999u64.to_le_bytes());
        let mem = parse_memory_status_ex(&buf).unwrap();
        assert_eq!(mem.avail_phys_bytes, 100);
        buf[0..4].copy_from_slice(&8u32.to_le_bytes());
        assert!(parse_memory_status_ex(&buf).is_none());
        // Capacity always progresses or refuses.
        assert!(next_snapshot_capacity(0, 0).unwrap() > 0);
        assert_eq!(next_snapshot_capacity(MAX_SNAPSHOT_BYTES, u32::MAX), None);
        // Core-count caps.
        assert!(parse_processor_performance_information(&vec![0u8; 48 * (MAX_CORES + 1)]).is_err());
        assert!(parse_processor_cpu_load(&vec![0u8; 16 * (MAX_CORES + 1)]).is_err());
        // vm statistics validation.
        assert!(parse_vm_statistics64(&vec![0u8; VM_STATISTICS64_SIZE], 3, 100, 0, 0).is_none());
        assert!(parse_vm_statistics64(&vec![0u8; VM_STATISTICS64_SIZE], 4096, 0, 0, 0).is_none());
        // Truncation/mutation sweep on the process parser: no panic.
        let buf = vec![0xffu8; 512];
        for len in 0..buf.len() {
            let _ = parse_system_process_information(&buf[..len], 0, 8);
            let _ = parse_system_process_information(&buf[..len], u64::MAX - 10, 8);
        }
    }
}

#[cfg(test)]
mod proof80_tests {
    use super::*;

    #[test]
    fn proof80_memory_status_incoherent_refused() {
        let mut buf = vec![0u8; 64];
        buf[0..4].copy_from_slice(&64u32.to_le_bytes());
        // total_phys = 0: false-ready zero machine.
        assert!(parse_memory_status_ex(&buf).is_none());
        buf[8..16].copy_from_slice(&100u64.to_le_bytes());
        buf[16..24].copy_from_slice(&50u64.to_le_bytes());
        assert!(parse_memory_status_ex(&buf).is_some());
        // dwLength claims more than the buffer holds.
        buf[0..4].copy_from_slice(&4096u32.to_le_bytes());
        assert!(parse_memory_status_ex(&buf).is_none());
        // dwMemoryLoad > 100.
        buf[0..4].copy_from_slice(&64u32.to_le_bytes());
        buf[4..8].copy_from_slice(&101u32.to_le_bytes());
        assert!(parse_memory_status_ex(&buf).is_none());
    }

    #[test]
    fn proof80_vm_stats_clamped_to_total() {
        let mut buf = vec![0u8; VM_STATISTICS64_SIZE];
        // free = 1M pages, external = huge: both exceed total.
        buf[0..4].copy_from_slice(&1_000_000u32.to_le_bytes());
        buf[64 + 6 * 8..64 + 7 * 8].copy_from_slice(&u64::MAX.to_le_bytes());
        let mem = parse_vm_statistics64(&buf, 4096, 100 * 4096, 0, 0).unwrap();
        assert!(mem.free_bytes <= mem.total_bytes, "{mem:?}");
        assert!(mem.cached_bytes <= mem.total_bytes, "{mem:?}");
        assert!(mem.avail_bytes <= mem.total_bytes);
    }

    #[test]
    fn proof80_xsw_incoherent_refused() {
        let mut buf = vec![0u8; 32];
        buf[0..8].copy_from_slice(&100u64.to_le_bytes()); // total
        buf[8..16].copy_from_slice(&30u64.to_le_bytes()); // avail
        buf[16..24].copy_from_slice(&10u64.to_le_bytes()); // used != total-avail
        assert!(parse_xsw_usage(&buf).is_none());
        buf[16..24].copy_from_slice(&70u64.to_le_bytes());
        assert_eq!(parse_xsw_usage(&buf), Some((100, 30)));
    }

    #[test]
    fn proof80_taskallinfo_implausible_refused() {
        let mut buf = vec![0u8; PROC_TASKALLINFO_SIZE];
        buf[12..16].copy_from_slice(&42u32.to_le_bytes()); // pid
        buf[136..144].copy_from_slice(&1000u64.to_le_bytes()); // virtual
        buf[144..152].copy_from_slice(&2000u64.to_le_bytes()); // resident > virtual
        assert!(parse_proc_taskallinfo(&buf, 1, 1).is_err());
        buf[144..152].copy_from_slice(&500u64.to_le_bytes());
        buf[116..120].copy_from_slice(&999i32.to_le_bytes()); // nice out of range
        assert!(parse_proc_taskallinfo(&buf, 1, 1).is_err());
        buf[116..120].copy_from_slice(&0i32.to_le_bytes());
        assert!(parse_proc_taskallinfo(&buf, 1, 1).is_ok());
    }
}
