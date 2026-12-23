//! Crabby Task Manager core: system + process sampling, CPU% deltas,
//! sorting/filtering, guarded kill, history, and a tiny PNG writer for
//! headless screenshots. Pure std (no new dependencies); the binary
//! (`main.rs`) renders this with the Crabby UI engine (own
//! platform/render/text/theme crates, no frameworks).
//!
//! Linux reads `/proc` directly; Windows enumerates via
//! `NtQuerySystemInformation` in the platform layer
//! (`platform::process_sampler`) and reads network/disk I/O
//! counters via IP Helper `GetIfTable2` +
//! `IOCTL_DISK_PERFORMANCE` (`platform::system_io`, mapped in
//! `resource::windows_resource_snapshot`); macOS reads the
//! same counters via `NET_RT_IFLIST2` + IOKit
//! `IOBlockStorageDriver` statistics (mapped in
//! `resource::macos_resource_snapshot`) and enumerates
//! processes via libproc (`platform::process_sampler`); other
//! platforms get an empty, labelled-unsupported snapshot (see
//! `sample_system`/`SamplerKind`).
//! Kill uses
//! The Startup tab (`startup` module) reads Linux XDG autostart
//! `.desktop` files with user-shadows-system precedence and
//! enables/disables by writing the user override, macOS
//! LaunchAgents (XML and binary plists), and the Windows
//! Startup folders plus registry Run/RunOnce keys with
//! `StartupApproved` state (`.lnk` targets resolved for
//! display by the `startup_binary` parsers). Kill uses
//! `taskkill` on Windows and `kill(1)` on Unix. Suspend/resume and
//! set-priority work on both: SIGSTOP/SIGCONT + `renice` on Unix,
//! `NtSuspendProcess`/`NtResumeProcess` + `SetPriorityClass` on
//! Windows via the platform layer (`platform::process_control`).

pub mod agent;
pub mod bounded;
pub mod history;
pub mod insights;
pub mod inspector;
pub mod proctree;
pub mod report;
pub mod resource;
pub mod startup;
pub mod startup_binary;

pub use resource::{
    filter_disks,
    filter_net,
    group_by_name,
    human_rate,
    is_whole_disk_name,
    macos_resource_snapshot,
    parse_diskstats,
    parse_net_dev,
    parse_pressure,
    // Aliased: this crate root already has `parse_proc_io` (Option
    // pair, per-process) and `Pressure` (per-resource PSI summary)
    // from the system-tools round; the resource module's versions
    // (full counters / single PSI file) keep distinct names.
    parse_proc_io as parse_proc_io_counters,
    rate_label,
    sample_resources,
    sort_disk_rates,
    sort_net_rates,
    windows_resource_snapshot,
    CounterSource,
    DiskRate,
    DiskStat,
    NetDev,
    NetRate,
    Pressure as ResourcePressure,
    ProcIo,
    ResourceSnapshot,
    ResourceTracker,
    RingBuffer,
};

pub use history::{
    app_usage_label, export_history_csv, history_path_from_env, load_history, sample_history,
    save_history, AppUsage, SystemPoint, UsageHistory, GAP_SECS, MAX_CREDIT_SECS, MAX_HISTORY_APPS,
    MAX_HISTORY_BYTES, MAX_HISTORY_POINTS,
};

pub use insights::{
    ancestor_chain, evaluate_health, export_findings_csv, rollup_by_name, rollup_by_user,
    state_counts, subtree_summary, AlertThresholds, Finding, HealthReport, Rollup, Severity,
    StateCounts, SubtreeSummary, MAX_FINDINGS_PER_KIND,
};

pub use proctree::{canonical_rows, parent_link_plausible, protected_reason};

pub use inspector::{
    classify_fd_target, decode_signal_mask, format_cpu_list, inspect_process,
    inspect_process_verified, parse_cgroup, parse_cpu_list, parse_limits, parse_smaps_rollup,
    parse_status_fields, parse_thread_stat, FdInfo, FdKind, LimitInfo, MemoryComposition,
    ProcessInspection, SignalMasks, StatusFields, ThreadInfo, MAX_CGROUP_CHARS, MAX_FDS_LISTED,
    MAX_INSPECT_DIR_ITEMS, MAX_PATH_CHARS, MAX_THREADS_LISTED,
};

pub use bounded::{
    read_capped, read_capped_text, redact_cmdline, truncate_chars, MAX_ARGS, MAX_ARG_CHARS,
    MAX_CMDLINE_BYTES, MAX_CMDLINE_CHARS, MAX_FD_COUNT, MAX_NAME_CHARS, MAX_PASSWD_BYTES,
    MAX_PROCESSES, MAX_PROC_DIR_ITEMS, MAX_PROC_ENTRY_BYTES, MAX_PROC_SYSTEM_BYTES, MAX_SCAN_BYTES,
    MAX_USER_CHARS,
};

pub use agent::{
    ActionInfo as AgentActionInfo, AffinityChange, AgentApi, AgentPermissions,
    AuditEntry as AgentAuditEntry, EfficiencyChange, HistorySummary, InspectorSummary,
    PriorityChange, PriorityStep, ProcessSummary, ProcessTreeSummary, ResourceSummary,
    StartupSummary, SystemSummary,
};

pub use report::{
    build_process_report, ProcessReport, ReportOptions, MAX_REPORT_CHARS, MAX_REPORT_FDS,
    MAX_REPORT_THREADS,
};

pub use startup::{
    autostart_dirs_from_env, build_windows_registry_entries, decode_registry_string,
    decode_startup_approved, dedupe_windows_run_records, filetime_from_unix, filetime_to_unix,
    filter_startup, launch_agent_dirs_from_env, launch_daemon_dirs,
    merge_windows_registry_into_scan, parse_desktop_entry, parse_launch_agent,
    parse_launch_agent_bytes, parse_launch_daemon, parse_launch_daemon_bytes, parse_plist_dict,
    parse_windows_run_command, parse_windows_run_record, parse_xdg_exec_command, plist_get,
    scan_launch_agents_in, scan_launch_daemons_in, scan_macos_launchd_in, scan_startup,
    scan_startup_in, scan_windows_startup, scan_windows_startup_dirs, set_desktop_key,
    set_plist_disabled, set_startup_enabled, windows_registry_scope_of,
    windows_startup_dirs_from_env, ParsedDesktop, ParsedLaunchAgent, ParsedStartupCommand,
    PlistValue, RegistryValueIssue, StartupApprovedState, StartupCommandIssue, StartupEntry,
    StartupKind, StartupScan, StartupSource, StartupStatus, WindowsRegistryKeyData,
    WindowsRegistryScanStats, WindowsRegistryValue, WindowsRunRecord, WindowsRunScope,
    MAX_LNK_BYTES, MAX_REGISTRY_VALUES_PER_KEY, MAX_REGISTRY_VALUE_BYTES, REG_BINARY,
    REG_EXPAND_SZ, REG_SZ,
};

pub use startup_binary::{
    parse_binary_plist_dict, parse_windows_shortcut, set_binary_plist_disabled,
    write_binary_plist_dict, ParsedWindowsShortcut,
};

/// Windows priority class (platform layer). Re-exported so the UI
/// and agent can name classes without depending on the platform
/// crate's module layout; on Unix it is only the display mapping
/// behind [`priority_label`]/[`PriorityClass::for_nice`].
pub use platform::process_control::PriorityClass;

use std::collections::HashMap;

/// Canonical kernel decimal: digits only, no sign, no leading
/// zero unless the value is exactly `0`. Rust's `parse` also
/// accepts `+1`/`001`, which `/proc` never prints — accepting
/// them lets a fake/hostile file pass as kernel output.
fn canon_u64(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

fn canon_u32(s: &str) -> Option<u32> {
    canon_u64(s).and_then(|v| u32::try_from(v).ok())
}

/// Canonical kernel fixed-point with exactly two decimals
/// (`12.34`, loadavg/PSI form), bounded by `max`.
fn canon_decimal2(s: &str, max: f32) -> Option<f32> {
    let (int, frac) = s.split_once('.')?;
    if frac.len() != 2 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    canon_u64(int)?;
    let v: f32 = s.parse().ok()?;
    (v.is_finite() && (0.0..=max).contains(&v)).then_some(v)
}

/// Control / invisible-format / bidi / noncharacter code points
/// that must never ride in a displayed kernel-supplied name.
fn is_hostile_name_char(c: char) -> bool {
    let u = c as u32;
    c.is_control()
        || matches!(u,
            0x00AD | 0x061C | 0x180E | 0x200B..=0x200F | 0x202A..=0x202E
            | 0x2060..=0x2064 | 0x2066..=0x206F | 0xFEFF | 0xFFF0..=0xFFFF
            | 0xFDD0..=0xFDEF)
        || (u & 0xFFFE) == 0xFFFE
}

/// Parse `/proc/<pid>/io`. Only `read_bytes`/`write_bytes` (bytes
/// that reached the storage layer) are kept; the char-level
/// counters include pipes/terminals and would mislead as "disk I/O".
pub fn parse_proc_io(text: &str) -> (Option<u64>, Option<u64>) {
    // A duplicate key poisons that counter (even a malformed
    // second line): last-wins would let a fake tail overwrite
    // the kernel's value, first-wins the reverse.
    let mut read = None;
    let mut write = None;
    let mut seen_read = false;
    let mut seen_write = false;
    for line in text.lines().take(64) {
        if line.starts_with("read_bytes:") {
            if seen_read {
                read = None;
            } else {
                seen_read = true;
                read = line.strip_prefix("read_bytes: ").and_then(canon_u64);
            }
        } else if line.starts_with("write_bytes:") {
            if seen_write {
                write = None;
            } else {
                seen_write = true;
                write = line.strip_prefix("write_bytes: ").and_then(canon_u64);
            }
        }
    }
    (read, write)
}

/// Linux Pressure Stall Information (`/proc/pressure/{cpu,memory,io}`):
/// the `some avg10` value is the share of the last 10s in which at
/// least one task stalled on that resource. `None` per resource
/// when PSI is not compiled in / not readable — never invented.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Pressure {
    pub cpu_some_avg10: Option<f32>,
    pub memory_some_avg10: Option<f32>,
    pub io_some_avg10: Option<f32>,
}

impl Pressure {
    pub fn any(&self) -> bool {
        self.cpu_some_avg10.is_some()
            || self.memory_some_avg10.is_some()
            || self.io_some_avg10.is_some()
    }
    /// Worst (largest) stall share across resources, for colouring.
    pub fn worst(&self) -> Option<f32> {
        [
            self.cpu_some_avg10,
            self.memory_some_avg10,
            self.io_some_avg10,
        ]
        .into_iter()
        .flatten()
        .reduce(f32::max)
    }
}

/// Extract `some avg10=` from one `/proc/pressure/*` file body.
pub fn parse_pressure_some_avg10(text: &str) -> Option<f32> {
    // Exactly one `some` line carrying exactly one canonical
    // avg10 in 0..=100: NaN/inf/negative/over-100/scientific
    // values and duplicates are unavailable, never a stall %.
    let mut found: Option<f32> = None;
    let mut saw_some = false;
    for line in text.lines().take(64) {
        if line != "some" && !line.starts_with("some ") {
            continue;
        }
        if saw_some {
            return None;
        }
        saw_some = true;
        for field in line.split_whitespace().skip(1).take(16) {
            if let Some(v) = field.strip_prefix("avg10=") {
                if found.is_some() {
                    return None;
                }
                found = canon_decimal2(v, 100.0);
                if found.is_none() {
                    return None;
                }
            }
        }
    }
    found
}

/// Clock ticks per second (`USER_HZ`). 100 on Linux x86_64/arm64, which
/// is what `/proc/<pid>/stat` utime/stime are reported in.
pub const CLK_TCK: f64 = 100.0;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProcInfo {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    /// Full command line (space-joined argv); `[name]` for kernel threads.
    pub cmdline: String,
    pub user: String,
    pub uid: u32,
    /// Single-letter state from stat field 3 (R, S, D, Z, T, ...).
    pub state: char,
    /// utime+stime in clock ticks (for CPU% deltas and total CPU time).
    pub ticks: u64,
    pub rss_kb: u64,
    pub vsize_kb: u64,
    pub swap_kb: u64,
    pub threads: u32,
    /// Process start time in clock ticks since boot
    /// (`/proc/<pid>/stat` field 22 on Linux). Together with
    /// the pid this identifies one process *instance*: a
    /// reused pid has a different start time, so identity
    /// checks before signalling compare both. `0` = unknown
    /// (Windows/macOS samplers do not report it here), in
    /// which case only the name check applies — an honest
    /// limit, documented in the README.
    pub start_ticks: u64,
    /// Storage bytes actually read/written (`read_bytes` /
    /// `write_bytes` in `/proc/<pid>/io`). `None` when the file is
    /// unreadable (other users' processes without ptrace access) —
    /// shown as unavailable, never as zero.
    pub io_read_bytes: Option<u64>,
    pub io_write_bytes: Option<u64>,
    /// Open file descriptors (`/proc/<pid>/fd` entry count).
    /// `None` when not readable for this process.
    pub fd_count: Option<u32>,
    /// Open handles (Windows `HandleCount`). `None` off Windows —
    /// handles and Unix fds are different namespaces, so they are
    /// never conflated into one field.
    pub handle_count: Option<u32>,
}

impl ProcInfo {
    pub fn state_label(&self) -> &'static str {
        match self.state {
            'R' => "Running",
            'S' => "Sleeping",
            'D' => "Disk sleep",
            'Z' => "Zombie",
            'T' | 't' => "Stopped",
            'I' => "Idle",
            'X' | 'x' => "Dead",
            _ => "Unknown",
        }
    }
    pub fn cpu_time_secs(&self) -> f64 {
        self.ticks as f64 / CLK_TCK
    }
}

/// A process row with its sampled CPU percentage attached.
/// 100% == one fully busy core (so multi-threaded work can exceed it).
#[derive(Clone, Debug, PartialEq)]
pub struct ProcRow {
    pub proc: ProcInfo,
    pub cpu_pct: f32,
}

/// Parse `/proc/<pid>/stat`. `comm` may contain spaces and parens, so
/// fields are taken relative to the *last* `)`.
/// Field numbers (proc_pid_stat(5)): ppid=4, utime=14, stime=15,
/// num_threads=20, vsize=23. After `)`, index = field - 3.
pub fn parse_stat(stat: &str) -> Option<ProcInfo> {
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    if close <= open {
        return None;
    }
    // Kernel form is `<pid> (<comm>) <state> ...`: canonical
    // non-zero pid, comm non-empty with no control/format
    // spoofing chars (comm is kernel-capped at 15 chars, but
    // the parser must not trust that for length either).
    let pid = canon_u32(stat[..open].strip_suffix(' ')?).filter(|p| *p > 0)?;
    let raw_name = &stat[open + 1..close];
    if raw_name.is_empty() || raw_name.chars().any(is_hostile_name_char) {
        return None;
    }
    let name = bounded::truncate_chars(raw_name, bounded::MAX_NAME_CHARS);
    let rest: Vec<&str> = stat[close + 1..].split_whitespace().take(64).collect();
    // Fields through vsize (23) must all be present; a short
    // line is not a process row with invented defaults.
    if rest.len() < 21 {
        return None;
    }
    let get = |field: usize| rest.get(field - 3).copied();
    let num = |field: usize| get(field).and_then(canon_u64);
    let state_token = get(3)?;
    let mut state_chars = state_token.chars();
    let state = state_chars.next()?;
    if state_chars.next().is_some()
        || !matches!(
            state,
            'R' | 'S' | 'D' | 'Z' | 'T' | 't' | 'W' | 'X' | 'x' | 'K' | 'P' | 'I'
        )
    {
        return None;
    }
    Some(ProcInfo {
        pid,
        ppid: u32::try_from(num(4)?).ok()?,
        start_ticks: num(22)?,
        name,
        cmdline: String::new(),
        user: String::new(),
        uid: 0,
        state,
        ticks: num(14)?.saturating_add(num(15)?),
        rss_kb: 0,
        vsize_kb: num(23)? / 1024,
        swap_kb: 0,
        threads: u32::try_from(num(20)?).ok()?,
        io_read_bytes: None,
        io_write_bytes: None,
        fd_count: None,
        handle_count: None,
    })
}

/// Fold `/proc/<pid>/status` fields (VmRSS, VmSwap, Uid, Threads) in.
pub fn apply_status(p: &mut ProcInfo, status: &str) {
    // Duplicate keys poison that field back to its pre-existing
    // value; a malformed/wrong-unit value leaves it untouched.
    // Neither last-wins nor an invented zero is kernel truth.
    let original = (p.rss_kb, p.swap_kb, p.uid, p.threads);
    let mut seen = [false; 4];
    for line in status.lines().take(256) {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let slot = match k {
            "VmRSS" => 0,
            "VmSwap" => 1,
            "Uid" => 2,
            "Threads" => 3,
            _ => continue,
        };
        if seen[slot] {
            match slot {
                0 => p.rss_kb = original.0,
                1 => p.swap_kb = original.1,
                2 => p.uid = original.2,
                _ => p.threads = original.3,
            }
            continue;
        }
        seen[slot] = true;
        if !v.starts_with(['\t', ' ']) {
            continue;
        }
        let fields: Vec<&str> = v.split_whitespace().take(8).collect();
        // An all-digits canonical value too large for u64
        // saturates instead of becoming an invented 0.
        let sat_kb = |f: &[&str]| -> Option<u64> {
            if f.len() != 2 || f[1] != "kB" {
                return None;
            }
            let n = f[0];
            if n.is_empty()
                || !n.bytes().all(|b| b.is_ascii_digit())
                || (n.len() > 1 && n.starts_with('0'))
            {
                return None;
            }
            Some(n.parse().unwrap_or(u64::MAX))
        };
        match slot {
            0 => {
                if let Some(n) = sat_kb(&fields) {
                    p.rss_kb = n;
                }
            }
            1 => {
                if let Some(n) = sat_kb(&fields) {
                    p.swap_kb = n;
                }
            }
            2 => {
                // Real, effective, saved, fs uids: 1..=4, all
                // canonical, or the line is not trusted at all.
                if (1..=4).contains(&fields.len()) && fields.iter().all(|f| canon_u32(f).is_some())
                {
                    p.uid = canon_u32(fields[0]).unwrap_or(p.uid);
                }
            }
            _ => {
                if fields.len() == 1 {
                    if let Some(n) = canon_u32(fields[0]) {
                        p.threads = n;
                    }
                }
            }
        }
    }
}

/// `/proc/<pid>/cmdline` is NUL-separated argv; empty means kernel thread.
/// Bounded and redacted at ingestion (Leap-4): at most
/// [`bounded::MAX_ARGS`] args of [`bounded::MAX_ARG_CHARS`]
/// chars, [`bounded::MAX_CMDLINE_CHARS`] overall, and
/// credential-shaped values masked by
/// [`bounded::redact_cmdline`] before the string can reach
/// the display, search, export or agent surfaces. Truncation
/// is marked with `…`, never silent.
pub fn parse_cmdline(raw: &[u8], name: &str) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut truncated = false;
    for part in raw.split(|b| *b == 0).filter(|s| !s.is_empty()) {
        if parts.len() >= bounded::MAX_ARGS {
            truncated = true;
            break;
        }
        let text = String::from_utf8_lossy(part);
        if text.chars().count() > bounded::MAX_ARG_CHARS {
            truncated = true;
        }
        parts.push(bounded::truncate_chars(&text, bounded::MAX_ARG_CHARS));
    }
    if parts.is_empty() {
        return format!(
            "[{}]",
            bounded::truncate_chars(name, bounded::MAX_NAME_CHARS)
        );
    }
    let joined = bounded::redact_cmdline(&parts.join(" "));
    let bounded_join = bounded::truncate_chars(&joined, bounded::MAX_CMDLINE_CHARS);
    if truncated && !bounded_join.ends_with('…') {
        format!("{bounded_join} …")
    } else {
        bounded_join
    }
}

/// uid -> username from `/etc/passwd` contents.
pub fn parse_passwd(text: &str) -> HashMap<u32, String> {
    // Exactly the 7-field passwd grammar with canonical
    // uid/gid. A duplicate uid or name poisons both entries:
    // either could be the spoof, so neither is attributable.
    let mut map: HashMap<u32, String> = HashMap::new();
    let mut poison_uids = std::collections::HashSet::new();
    let mut poison_names = std::collections::HashSet::new();
    let clean = |v: &str| {
        !v.is_empty()
            && !v
                .chars()
                .any(|c| c.is_whitespace() || is_hostile_name_char(c))
    };
    for line in text.lines().take(65_536) {
        if map.len() >= 8_192 {
            break;
        }
        let f: Vec<&str> = line.split(':').collect();
        if f.len() != 7 {
            continue;
        }
        let (name, passwd, gecos, home, shell) = (f[0], f[1], f[4], f[5], f[6]);
        let (Some(uid), Some(_gid)) = (canon_u32(f[2]), canon_u32(f[3])) else {
            continue;
        };
        if !clean(name)
            || name.starts_with(['#', '+', '-'])
            || name.chars().count() > bounded::MAX_USER_CHARS
            || !clean(passwd)
            || gecos.chars().any(is_hostile_name_char)
            || !clean(home)
            || !clean(shell)
        {
            continue;
        }
        if poison_uids.contains(&uid) || poison_names.contains(name) {
            continue;
        }
        if map.contains_key(&uid) || map.values().any(|n| n == name) {
            map.retain(|u, n| *u != uid && n != name);
            poison_uids.insert(uid);
            poison_names.insert(name.to_string());
            continue;
        }
        map.insert(uid, name.to_string());
    }
    map
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuTimes {
    pub total: u64,
    pub idle: u64, // idle + iowait
}

impl CpuTimes {
    /// Busy percentage between two samples; 0 when no time elapsed.
    pub fn busy_pct(prev: CpuTimes, cur: CpuTimes) -> f32 {
        let dt = cur.total.saturating_sub(prev.total);
        if dt == 0 {
            return 0.0;
        }
        let di = cur.idle.saturating_sub(prev.idle).min(dt);
        ((dt - di) as f64 / dt as f64 * 100.0) as f32
    }
}

/// Parse `/proc/stat`: aggregate `cpu` line plus per-core `cpuN` lines.
/// Fields: user nice system idle iowait irq softirq steal guest guest_nice.
/// guest is already inside user, so total sums the first 8 only.
pub fn parse_proc_stat(text: &str) -> (CpuTimes, Vec<CpuTimes>) {
    // A row whose counters do not all parse canonically is
    // dropped whole — never filter-mapped, which would shift
    // later counters into idle's slot and invent a busy%.
    // Duplicate aggregate/core rows poison that entity.
    let mut total = CpuTimes::default();
    let mut saw_total = false;
    let mut cores: Vec<(u32, CpuTimes)> = Vec::new();
    let mut poison_cores = std::collections::HashSet::new();
    for line in text.lines().take(4_096) {
        let mut it = line.split_whitespace();
        let Some(label) = it.next() else { continue };
        let core_id = if label == "cpu" {
            None
        } else if let Some(rest) = label.strip_prefix("cpu") {
            match canon_u32(rest) {
                Some(id) => Some(id),
                None => continue,
            }
        } else {
            continue;
        };
        let duplicate = match core_id {
            None => {
                let d = saw_total;
                saw_total = true;
                if d {
                    total = CpuTimes::default();
                }
                d
            }
            Some(id) => {
                if poison_cores.contains(&id) {
                    continue;
                }
                if cores.iter().any(|(c, _)| *c == id) {
                    cores.retain(|(c, _)| *c != id);
                    poison_cores.insert(id);
                    true
                } else {
                    false
                }
            }
        };
        if duplicate {
            continue;
        }
        let raw: Vec<&str> = it.take(16).collect();
        if !(5..=10).contains(&raw.len()) {
            continue;
        }
        let mut vals = [0u64; 10];
        let mut ok = true;
        for (slot, v) in vals.iter_mut().zip(&raw) {
            match canon_u64(v) {
                Some(n) => *slot = n,
                None => {
                    ok = false;
                    break;
                }
            }
        }
        if !ok {
            continue;
        }
        let t = CpuTimes {
            // Saturating: hostile counters near u64::MAX must
            // not overflow-panic the sampler.
            total: vals[..raw.len().min(8)]
                .iter()
                .fold(0u64, |a, v| a.saturating_add(*v)),
            idle: vals[3].saturating_add(vals[4]),
        };
        match core_id {
            None => total = t,
            Some(id) => {
                if cores.len() < 1_024 {
                    cores.push((id, t));
                }
            }
        }
    }
    (total, cores.into_iter().map(|(_, t)| t).collect())
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemInfo {
    pub total_kb: u64,
    pub avail_kb: u64,
    pub free_kb: u64,
    pub cached_kb: u64,
    pub swap_total_kb: u64,
    pub swap_free_kb: u64,
}

impl MemInfo {
    pub fn used_kb(&self) -> u64 {
        self.total_kb.saturating_sub(self.avail_kb)
    }
    pub fn used_pct(&self) -> f32 {
        pct(self.used_kb(), self.total_kb)
    }
    pub fn swap_used_kb(&self) -> u64 {
        self.swap_total_kb.saturating_sub(self.swap_free_kb)
    }
    pub fn swap_used_pct(&self) -> f32 {
        pct(self.swap_used_kb(), self.swap_total_kb)
    }
}

fn pct(part: u64, whole: u64) -> f32 {
    if whole == 0 {
        0.0
    } else {
        (part as f64 / whole as f64 * 100.0) as f32
    }
}

pub fn parse_meminfo(text: &str) -> MemInfo {
    // Exact `<Key>: <canonical> kB` grammar; a duplicate key
    // poisons that field to unknown (0), and a component
    // larger than its total (or present without one) is
    // inconsistent kernel data, not a usable value.
    let mut m = MemInfo::default();
    let mut seen = [false; 6];
    for line in text.lines().take(256) {
        let Some((key, v)) = line.split_once(':') else {
            continue;
        };
        let slot = match key {
            "MemTotal" => 0,
            "MemAvailable" => 1,
            "MemFree" => 2,
            "Cached" => 3,
            "SwapTotal" => 4,
            "SwapFree" => 5,
            _ => continue,
        };
        if seen[slot] {
            match slot {
                0 => m.total_kb = 0,
                1 => m.avail_kb = 0,
                2 => m.free_kb = 0,
                3 => m.cached_kb = 0,
                4 => m.swap_total_kb = 0,
                _ => m.swap_free_kb = 0,
            }
            continue;
        }
        seen[slot] = true;
        let fields: Vec<&str> = v.split_whitespace().take(4).collect();
        if fields.len() != 2 || fields[1] != "kB" {
            continue;
        }
        let Some(n) = canon_u64(fields[0]) else {
            continue;
        };
        match slot {
            0 => m.total_kb = n,
            1 => m.avail_kb = n,
            2 => m.free_kb = n,
            3 => m.cached_kb = n,
            4 => m.swap_total_kb = n,
            _ => m.swap_free_kb = n,
        }
    }
    if m.avail_kb > m.total_kb {
        m.avail_kb = 0;
    }
    if m.free_kb > m.total_kb {
        m.free_kb = 0;
    }
    if m.cached_kb > m.total_kb {
        m.cached_kb = 0;
    }
    if m.swap_free_kb > m.swap_total_kb {
        m.swap_free_kb = 0;
    }
    m
}

/// Which process sampler produced (or would produce) a snapshot.
/// Selection is compile-time and explicit: there is no silent
/// fallback from a failing sampler to invented rows, and
/// `Unsupported` platforms say so in the UI instead of showing an
/// unexplained empty table.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SamplerKind {
    /// Linux `/proc`.
    LinuxProc,
    /// Windows `NtQuerySystemInformation(SystemProcessInformation)`
    /// via `platform::process_sampler`.
    WindowsNtQuery,
    /// macOS libproc (`proc_listpids` + `proc_pidinfo`
    /// `PROC_PIDTASKALLINFO`) via `platform::process_sampler`.
    MacosLibproc,
    /// No sampler for this platform yet.
    #[default]
    Unsupported,
}

impl SamplerKind {
    /// The sampler this build uses.
    pub fn current() -> Self {
        #[cfg(target_os = "linux")]
        {
            Self::LinuxProc
        }
        #[cfg(windows)]
        {
            Self::WindowsNtQuery
        }
        #[cfg(target_os = "macos")]
        {
            Self::MacosLibproc
        }
        #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
        {
            Self::Unsupported
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::LinuxProc => "Linux /proc sampler",
            Self::WindowsNtQuery => "Windows NtQuerySystemInformation sampler",
            Self::MacosLibproc => "macOS libproc sampler",
            Self::Unsupported => "no process sampler on this platform",
        }
    }

    pub fn is_supported(self) -> bool {
        self != Self::Unsupported
    }

    /// Why the process table is empty, for the UI. A supported
    /// sampler that failed reports its error; an unsupported
    /// platform is labelled as such, never as "no processes".
    pub fn empty_message(self, error: Option<&str>) -> String {
        match (self, error) {
            (_, Some(e)) => format!("Process sampler failed ({e})."),
            (Self::Unsupported, None) => {
                "No process sampler on this platform yet (Linux /proc, Windows NtQuerySystemInformation and macOS libproc are supported)."
                    .into()
            }
            (supported, None) => format!("No processes reported by the {}.", supported.label()),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct SystemSnapshot {
    pub cpu: CpuTimes,
    pub cores: Vec<CpuTimes>,
    pub mem: MemInfo,
    pub load: (f32, f32, f32),
    pub pressure: Pressure,
    pub uptime_secs: u64,
    pub procs: Vec<ProcInfo>,
    /// Sampler that produced this snapshot (provenance for the UI
    /// and agent summaries).
    pub sampler: SamplerKind,
    /// Why sampling failed, when it did. `procs` is empty then;
    /// the error is shown instead of a fake empty system.
    pub sampler_error: Option<String>,
}

impl SystemSnapshot {
    pub fn thread_count(&self) -> u64 {
        self.procs
            .iter()
            .fold(0u64, |acc, p| acc.saturating_add(p.threads as u64))
    }
    pub fn running_count(&self) -> usize {
        self.procs.iter().filter(|p| p.state == 'R').count()
    }
}

/// Read the live system with this platform's sampler
/// ([`SamplerKind::current`]). Unsupported platforms and sampler
/// failures return an empty snapshot that says why
/// (`sampler`/`sampler_error`), never invented numbers.
pub fn sample_system() -> SystemSnapshot {
    #[cfg(target_os = "linux")]
    {
        sample_linux()
    }
    #[cfg(windows)]
    {
        match platform::process_sampler::sample_windows_system() {
            Ok(sample) => windows_snapshot(sample),
            Err(e) => SystemSnapshot {
                sampler: SamplerKind::WindowsNtQuery,
                sampler_error: Some(e),
                ..Default::default()
            },
        }
    }
    #[cfg(target_os = "macos")]
    {
        match platform::process_sampler::sample_macos_system() {
            Ok(sample) => macos_snapshot(sample),
            Err(e) => SystemSnapshot {
                sampler: SamplerKind::MacosLibproc,
                sampler_error: Some(e),
                ..Default::default()
            },
        }
    }
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        SystemSnapshot {
            sampler: SamplerKind::Unsupported,
            ..Default::default()
        }
    }
}

/// Convert a Windows NT snapshot into the cross-platform model.
/// Pure and compiled everywhere, so the mapping is unit-tested on
/// Linux with synthetic samples; only filling the sample needs
/// Windows. Honest gaps: the NT snapshot has no command line or
/// owning user (both would need per-process token/PEB reads), no
/// load average and no PSI, and pagefile commit limits are not
/// Unix swap — those stay empty/zero and labelled by `sampler`,
/// not fabricated. I/O transfer counters cover all I/O, not
/// disk alone.
pub fn windows_snapshot(sample: platform::process_sampler::WindowsSystemSample) -> SystemSnapshot {
    use platform::process_sampler::WindowsCpuSample;
    // 100 ns units -> 100 Hz ticks, matching CLK_TCK accounting.
    let ticks = |c: &WindowsCpuSample| CpuTimes {
        total: c.total_100ns() / 100_000,
        idle: c.idle_time_100ns / 100_000,
    };
    let cores: Vec<CpuTimes> = sample.cores.iter().take(1_024).map(ticks).collect();
    let cpu = cores.iter().fold(CpuTimes::default(), |acc, c| CpuTimes {
        total: acc.total.saturating_add(c.total),
        idle: acc.idle.saturating_add(c.idle),
    });
    let mem = sample.memory.map_or_else(MemInfo::default, |m| MemInfo {
        total_kb: m.total_phys_bytes / 1024,
        avail_kb: m.avail_phys_bytes / 1024,
        // Windows reports available physical memory, not a
        // separate free/cache split; free mirrors avail and
        // cached stays 0 rather than inventing a cache figure.
        free_kb: m.avail_phys_bytes / 1024,
        cached_kb: 0,
        // Pagefile figures are commit limits, not swap usage;
        // left zero (see the doc comment above).
        swap_total_kb: 0,
        swap_free_kb: 0,
    });
    let procs = sample
        .processes
        .into_iter()
        .take(bounded::MAX_PROCESSES)
        .map(|p| {
            let name = if p.name.is_empty() && p.pid == 0 {
                "System Idle Process".to_string()
            } else if p.name.is_empty() {
                format!("[pid {}]", p.pid)
            } else {
                bounded::truncate_chars(&p.name, bounded::MAX_NAME_CHARS)
            };
            // Windows has no single process state; derive the
            // closest honest letter from thread states: all
            // threads suspended -> stopped (so the Suspend/Resume
            // toggle offers Resume), any running -> running,
            // otherwise waiting. Unknown thread records -> '?'.
            let state = if p.is_suspended() {
                'T'
            } else if p.running_threads.is_some_and(|n| n > 0) {
                'R'
            } else if p.suspended_threads.is_some() {
                'S'
            } else {
                '?'
            };
            ProcInfo {
                pid: p.pid,
                ppid: p.ppid,
                cmdline: name.clone(),
                name,
                user: "unknown".into(),
                uid: 0,
                state,
                ticks: p.cpu_ticks_100hz(),
                rss_kb: p.working_set_bytes / 1024,
                vsize_kb: p.virtual_bytes / 1024,
                // Private bytes are not swap; not mapped here.
                swap_kb: 0,
                threads: p.threads,
                start_ticks: 0, // NT snapshot start time not mapped yet
                io_read_bytes: Some(p.io.read_transfer_bytes),
                io_write_bytes: Some(p.io.write_transfer_bytes),
                fd_count: None,
                handle_count: Some(p.handles),
            }
        })
        .collect();
    SystemSnapshot {
        cpu,
        cores,
        mem,
        load: (0.0, 0.0, 0.0),
        pressure: Pressure::default(),
        uptime_secs: sample.uptime_secs.unwrap_or(0),
        procs,
        sampler: SamplerKind::WindowsNtQuery,
        sampler_error: None,
    }
}

/// Convert a macOS libproc snapshot into the cross-platform
/// model. Pure and compiled everywhere, so the mapping is
/// unit-tested on Linux with synthetic samples; only filling
/// the sample needs a Mac. Honest gaps: libproc reports the
/// executable name/path, not argv, so `cmdline` is the path
/// when readable and the name otherwise (never invented
/// arguments); per-process disk I/O is not in
/// `proc_taskallinfo`, so it stays `None`; there is no PSI on
/// macOS; available memory is the platform layer's documented
/// free+inactive+speculative approximation.
pub fn macos_snapshot(sample: platform::process_sampler::MacosSystemSample) -> SystemSnapshot {
    let cores: Vec<CpuTimes> = sample
        .cores
        .iter()
        .take(1_024)
        .map(|c| CpuTimes {
            // host_processor_info ticks are already 100 Hz.
            total: c.total_ticks(),
            idle: c.idle_ticks,
        })
        .collect();
    let cpu = cores.iter().fold(CpuTimes::default(), |acc, c| CpuTimes {
        total: acc.total.saturating_add(c.total),
        idle: acc.idle.saturating_add(c.idle),
    });
    let mem = sample.memory.map_or_else(MemInfo::default, |m| MemInfo {
        total_kb: m.total_bytes / 1024,
        avail_kb: m.avail_bytes / 1024,
        free_kb: m.free_bytes / 1024,
        cached_kb: m.cached_bytes / 1024,
        swap_total_kb: m.swap_total_bytes / 1024,
        swap_free_kb: m.swap_free_bytes / 1024,
    });
    let procs = sample
        .processes
        .into_iter()
        .take(bounded::MAX_PROCESSES)
        .map(|p| {
            let name = if p.name.is_empty() && p.pid == 0 {
                "kernel_task".to_string()
            } else if p.name.is_empty() {
                format!("[pid {}]", p.pid)
            } else {
                bounded::truncate_chars(&p.name, bounded::MAX_NAME_CHARS)
            };
            ProcInfo {
                pid: p.pid,
                ppid: p.ppid,
                cmdline: bounded::truncate_chars(
                    &bounded::redact_cmdline(&p.path.clone().unwrap_or_else(|| name.clone())),
                    bounded::MAX_CMDLINE_CHARS,
                ),
                name,
                user: bounded::truncate_chars(
                    &p.user.clone().unwrap_or_else(|| p.uid.to_string()),
                    bounded::MAX_USER_CHARS,
                ),
                uid: p.uid,
                state: p.state_char(),
                ticks: p.cpu_ticks_100hz(),
                rss_kb: p.resident_bytes / 1024,
                vsize_kb: p.virtual_bytes / 1024,
                // macOS swap is system-wide, not per-process.
                swap_kb: 0,
                threads: p.threads,
                start_ticks: 0, // libproc start time not mapped yet
                io_read_bytes: None,
                io_write_bytes: None,
                fd_count: Some(p.open_files),
                handle_count: None,
            }
        })
        .collect();
    SystemSnapshot {
        cpu,
        cores,
        mem,
        load: {
            let (a, b, c) = sample.load.unwrap_or((0.0, 0.0, 0.0));
            let sane = |v: f32| {
                if v.is_finite() {
                    v.clamp(0.0, 100_000.0)
                } else {
                    0.0
                }
            };
            (sane(a), sane(b), sane(c))
        },
        pressure: Pressure::default(),
        uptime_secs: sample.uptime_secs.unwrap_or(0),
        procs,
        sampler: SamplerKind::MacosLibproc,
        sampler_error: None,
    }
}

#[cfg(target_os = "linux")]
fn sample_linux() -> SystemSnapshot {
    // Every read is capped and race-safe (bounded::read_capped):
    // /proc is kernel-generated on a normal system, but a
    // hostile process controls its argv/comm and a container
    // can mount a fake /proc, so sizes and file types are
    // never trusted. A file that fails the cap degrades that
    // one field to unavailable/default, never the whole scan.
    let read_text =
        |path: &str, cap: u64| bounded::read_capped_text(std::path::Path::new(path), cap).ok();
    let (cpu, cores) = read_text("/proc/stat", bounded::MAX_PROC_SYSTEM_BYTES)
        .map(|s| parse_proc_stat(&s))
        .unwrap_or_default();
    let mem = read_text("/proc/meminfo", bounded::MAX_PROC_ENTRY_BYTES)
        .map(|s| parse_meminfo(&s))
        .unwrap_or_default();
    let load = read_text("/proc/loadavg", bounded::MAX_PROC_ENTRY_BYTES)
        .map(|s| parse_loadavg(&s))
        .unwrap_or_default();
    let uptime_secs = read_text("/proc/uptime", bounded::MAX_PROC_ENTRY_BYTES)
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0)
        .unwrap_or(0.0) as u64;
    let pressure = Pressure {
        cpu_some_avg10: read_text("/proc/pressure/cpu", bounded::MAX_PROC_ENTRY_BYTES)
            .and_then(|t| parse_pressure_some_avg10(&t)),
        memory_some_avg10: read_text("/proc/pressure/memory", bounded::MAX_PROC_ENTRY_BYTES)
            .and_then(|t| parse_pressure_some_avg10(&t)),
        io_some_avg10: read_text("/proc/pressure/io", bounded::MAX_PROC_ENTRY_BYTES)
            .and_then(|t| parse_pressure_some_avg10(&t)),
    };
    let users = read_text("/etc/passwd", bounded::MAX_PASSWD_BYTES)
        .map(|s| parse_passwd(&s))
        .unwrap_or_default();

    let mut procs = Vec::new();
    // Aggregate budget across the scan (see MAX_SCAN_BYTES):
    // per-file caps alone do not bound the total churn.
    let mut scan_bytes: u64 = 0;
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for (examined, e) in rd.flatten().enumerate() {
            if examined >= bounded::MAX_PROC_DIR_ITEMS || procs.len() >= bounded::MAX_PROCESSES {
                break;
            }
            let name = e.file_name();
            let Some(pid) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            let base = format!("/proc/{pid}");
            let Ok(stat) = bounded::read_capped_text(
                std::path::Path::new(&format!("{base}/stat")),
                bounded::MAX_PROC_ENTRY_BYTES,
            ) else {
                continue; // exited mid-scan, or hostile entry
            };
            scan_bytes = scan_bytes.saturating_add(stat.len() as u64);
            let Some(mut p) = parse_stat(&stat) else {
                continue;
            };
            if p.pid != pid {
                continue; // stat disagrees with its directory: fake /proc
            }
            // Past the aggregate budget the row is still listed
            // from stat alone; the optional enrichments degrade
            // to unavailable instead of being read.
            if scan_bytes <= bounded::MAX_SCAN_BYTES {
                if let Ok(status) = bounded::read_capped_text(
                    std::path::Path::new(&format!("{base}/status")),
                    bounded::MAX_PROC_ENTRY_BYTES,
                ) {
                    scan_bytes = scan_bytes.saturating_add(status.len() as u64);
                    apply_status(&mut p, &status);
                }
                if let Ok(io) = bounded::read_capped_text(
                    std::path::Path::new(&format!("{base}/io")),
                    bounded::MAX_PROC_ENTRY_BYTES,
                ) {
                    scan_bytes = scan_bytes.saturating_add(io.len() as u64);
                    let (r, w) = parse_proc_io(&io);
                    p.io_read_bytes = r;
                    p.io_write_bytes = w;
                }
                p.fd_count = std::fs::read_dir(format!("{base}/fd")).ok().map(|rd| {
                    // Saturating count: never iterate an
                    // unbounded fd directory every second.
                    rd.take(bounded::MAX_FD_COUNT as usize).count() as u32
                });
                let raw = bounded::read_capped(
                    std::path::Path::new(&format!("{base}/cmdline")),
                    bounded::MAX_CMDLINE_BYTES,
                )
                .unwrap_or_default();
                scan_bytes = scan_bytes.saturating_add(raw.len() as u64);
                p.cmdline = parse_cmdline(&raw, &p.name);
            } else {
                p.cmdline = parse_cmdline(&[], &p.name);
            }
            p.user = users
                .get(&p.uid)
                .cloned()
                .unwrap_or_else(|| p.uid.to_string());
            procs.push(p);
        }
    }
    SystemSnapshot {
        cpu,
        cores,
        mem,
        load,
        pressure,
        uptime_secs,
        procs,
        sampler: SamplerKind::LinuxProc,
        sampler_error: None,
    }
}

pub fn parse_loadavg(text: &str) -> (f32, f32, f32) {
    // Canonical two-decimal kernel loads only: NaN/inf/
    // negative/scientific/over-cap values become the unknown
    // 0 slot, never clamped into a plausible-looking load.
    let mut it = text
        .split_whitespace()
        .map(|v| canon_decimal2(v, 100_000.0).unwrap_or(0.0));
    (
        it.next().unwrap_or(0.0),
        it.next().unwrap_or(0.0),
        it.next().unwrap_or(0.0),
    )
}

pub fn hostname() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .map(|s| bounded::truncate_chars(s.trim(), bounded::MAX_NAME_CHARS))
        .filter(|s| !s.is_empty())
        .or_else(|| {
            bounded::read_capped_text(std::path::Path::new("/etc/hostname"), 4_096)
                .ok()
                .map(|s| bounded::truncate_chars(s.trim(), bounded::MAX_NAME_CHARS))
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "this computer".into())
}

// ---------- tracking: deltas + history ----------

pub const HISTORY_LEN: usize = 60;

/// Samples averaged into one long-history point. At the
/// window's 1s refresh, [`HISTORY_LEN`] long points cover
/// about ten minutes; the label in the UI says "10s avg"
/// rather than claiming a wall-clock span the sample rate
/// does not guarantee (manual refreshes sample faster).
pub const LONG_HISTORY_BUCKET: usize = 10;

/// Keeps the previous sample so CPU% is a real delta, plus rolling
/// histories for the graphs: total CPU% / memory% (short and
/// downsampled long), and per-core CPU%.
#[derive(Default)]
pub struct Tracker {
    prev_ticks: HashMap<(u32, u64), u64>,
    prev_cpu: Option<CpuTimes>,
    prev_cores: Vec<CpuTimes>,
    pub cpu_pct: f32,
    pub core_pct: Vec<f32>,
    pub cpu_history: Vec<f32>,
    pub mem_history: Vec<f32>,
    /// Per-core CPU% history, aligned with `core_pct`.
    /// Resized when the reported core count changes (hotplug,
    /// sampler switch): new cores start empty, vanished
    /// cores are dropped rather than shown stale.
    pub core_history: Vec<Vec<f32>>,
    /// Downsampled history: one point per
    /// [`LONG_HISTORY_BUCKET`] samples, the bucket average.
    pub cpu_long_history: Vec<f32>,
    pub mem_long_history: Vec<f32>,
    long_bucket: (f32, f32, usize),
}

impl Tracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Fold a fresh snapshot in; returns rows with per-process CPU%.
    /// `dt_secs` is wall time since the previous snapshot.
    pub fn update(&mut self, snap: &SystemSnapshot, dt_secs: f32) -> Vec<ProcRow> {
        if let Some(prev) = self.prev_cpu {
            self.cpu_pct = CpuTimes::busy_pct(prev, snap.cpu);
        }
        self.prev_cpu = Some(snap.cpu);
        self.core_pct = snap
            .cores
            .iter()
            .take(1_024)
            .enumerate()
            .map(|(i, c)| {
                self.prev_cores
                    .get(i)
                    .map(|p| CpuTimes::busy_pct(*p, *c))
                    .unwrap_or(0.0)
            })
            .collect();
        self.prev_cores = snap.cores.iter().take(1_024).copied().collect();

        push_history(&mut self.cpu_history, self.cpu_pct);
        push_history(&mut self.mem_history, snap.mem.used_pct());
        self.core_history.resize_with(self.core_pct.len(), Vec::new);
        for (history, pct) in self.core_history.iter_mut().zip(&self.core_pct) {
            push_history(history, *pct);
        }
        let (cpu_sum, mem_sum, n) = &mut self.long_bucket;
        let sane_pct = |v: f32| {
            if v.is_finite() {
                v.clamp(0.0, 100.0)
            } else {
                0.0
            }
        };
        *cpu_sum += sane_pct(self.cpu_pct);
        *mem_sum += sane_pct(snap.mem.used_pct());
        *n += 1;
        if *n >= LONG_HISTORY_BUCKET {
            push_history(&mut self.cpu_long_history, *cpu_sum / *n as f32);
            push_history(&mut self.mem_long_history, *mem_sum / *n as f32);
            self.long_bucket = (0.0, 0.0, 0);
        }

        let dt = dt_secs.max(0.05) as f64;
        let rows: Vec<ProcRow> = snap
            .procs
            .iter()
            .map(|p| {
                let cpu_pct = self
                    .prev_ticks
                    .get(&(p.pid, p.start_ticks))
                    .map(|prev| {
                        let pct = p.ticks.saturating_sub(*prev) as f64 / CLK_TCK / dt * 100.0;
                        if pct.is_finite() {
                            pct.min(1_000_000.0) as f32
                        } else {
                            0.0
                        }
                    })
                    .unwrap_or(0.0);
                ProcRow {
                    proc: p.clone(),
                    cpu_pct,
                }
            })
            .collect();
        // Keyed by (pid, start_ticks): a reused pid is a new
        // process and must not inherit the dead one's CPU delta.
        self.prev_ticks = snap
            .procs
            .iter()
            .map(|p| ((p.pid, p.start_ticks), p.ticks))
            .collect();
        rows
    }
}

fn push_history(h: &mut Vec<f32>, v: f32) {
    h.push(if v.is_finite() {
        v.clamp(0.0, 100.0)
    } else {
        0.0
    });
    if h.len() > HISTORY_LEN {
        h.remove(0);
    }
}

/// Summary of a history window for the Performance headers.
/// `None` for an empty window: no samples means no average
/// to report, never a fabricated 0%.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HistoryStats {
    pub min: f32,
    pub avg: f32,
    pub peak: f32,
    pub count: usize,
}

pub fn history_stats(history: &[f32]) -> Option<HistoryStats> {
    // Non-finite samples (a sampler glitch) are skipped, not
    // averaged in: one NaN must not poison min/avg/peak, and a
    // window with no finite sample has no stats to report.
    let mut min = f32::INFINITY;
    let mut peak = f32::NEG_INFINITY;
    let mut sum = 0.0f32;
    let mut count = 0usize;
    for v in history {
        if !v.is_finite() {
            continue;
        }
        let v = v.clamp(0.0, 100.0);
        min = min.min(v);
        peak = peak.max(v);
        sum += v;
        count += 1;
    }
    if count == 0 {
        return None;
    }
    Some(HistoryStats {
        min,
        avg: sum / count as f32,
        peak,
        count,
    })
}

// ---------- sort / filter ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortKey {
    Cpu,
    Memory,
    Name,
    Pid,
    Threads,
    CpuTime,
}

impl SortKey {
    pub fn label(self) -> &'static str {
        match self {
            SortKey::Cpu => "CPU %",
            SortKey::Memory => "Memory",
            SortKey::Name => "Name",
            SortKey::Pid => "PID",
            SortKey::Threads => "Threads",
            SortKey::CpuTime => "CPU time",
        }
    }
    /// Stable machine-readable name, as persisted in the
    /// preferences file (`sort=<name>`); see [`SortKey::parse`].
    pub fn name(self) -> &'static str {
        match self {
            SortKey::Cpu => "cpu",
            SortKey::Memory => "memory",
            SortKey::Name => "name",
            SortKey::Pid => "pid",
            SortKey::Threads => "threads",
            SortKey::CpuTime => "cpu_time",
        }
    }
    /// Lenient inverse of [`SortKey::name`]: case-insensitive,
    /// surrounding whitespace and `-`/space separators are
    /// tolerated, and a few obvious aliases (`mem`, `rss`,
    /// `cpu_pct`, ...) are accepted so a hand-edited
    /// preferences file still loads. Unknown names are `None`,
    /// never a guessed key.
    pub fn parse(s: &str) -> Option<Self> {
        let norm = s.trim().to_ascii_lowercase().replace(['-', ' '], "_");
        match norm.as_str() {
            "cpu" | "cpu_pct" | "cpu_percent" | "cpu%" => Some(Self::Cpu),
            "memory" | "mem" | "rss" | "rss_kb" => Some(Self::Memory),
            "name" => Some(Self::Name),
            "pid" => Some(Self::Pid),
            "threads" | "thread" => Some(Self::Threads),
            "cpu_time" | "cputime" | "time" => Some(Self::CpuTime),
            _ => None,
        }
    }
}

fn sane_cpu(v: f32) -> f32 {
    if v.is_nan() {
        0.0
    } else {
        v.clamp(-1_000_000.0, 1_000_000.0)
    }
}

/// Sort in place; `descending` is the natural direction for numeric
/// keys (biggest first) and reversed-alphabetical for Name.
pub fn sort_rows(rows: &mut [ProcRow], key: SortKey, descending: bool) {
    rows.sort_by(|a, b| {
        let ord = match key {
            // Sanitised before comparing: NaN treated as
            // equal to everything is a non-transitive
            // comparator (sort order undefined, may panic).
            // Non-finite counts as 0, infinities clamp to the
            // tracker's own cap; real values order as-is.
            SortKey::Cpu => sane_cpu(a.cpu_pct).total_cmp(&sane_cpu(b.cpu_pct)),
            SortKey::Memory => a.proc.rss_kb.cmp(&b.proc.rss_kb),
            SortKey::Name => a
                .proc
                .name
                .chars()
                .take(256)
                .flat_map(char::to_lowercase)
                .cmp(b.proc.name.chars().take(256).flat_map(char::to_lowercase)),
            SortKey::Pid => a.proc.pid.cmp(&b.proc.pid),
            SortKey::Threads => a.proc.threads.cmp(&b.proc.threads),
            SortKey::CpuTime => a.proc.ticks.cmp(&b.proc.ticks),
        };
        // Stable, deterministic tie-break so rows don't jitter on refresh.
        let ord = ord.then_with(|| a.proc.pid.cmp(&b.proc.pid));
        if descending {
            ord.reverse()
        } else {
            ord
        }
    });
}

/// Longest search query honoured; longer input is truncated
/// (a query is a name/pid fragment, and an unbounded query
/// makes every row comparison unbounded work).
pub const MAX_QUERY_CHARS: usize = 256;

pub fn filter_rows<'a>(rows: &'a [ProcRow], query: &str) -> Vec<&'a ProcRow> {
    let query = bounded::truncate_chars(query.trim(), MAX_QUERY_CHARS);
    let q = query.to_lowercase();
    if q.is_empty() {
        return rows.iter().collect();
    }
    // Search a bounded prefix of each field: sampler fields
    // are already capped below this, an injected huge string
    // must not make every keystroke allocate it whole.
    let contains = |field: &str| {
        bounded::truncate_chars(field, 8_192)
            .to_lowercase()
            .contains(&q)
    };
    rows.iter()
        .filter(|r| {
            contains(&r.proc.name)
                || contains(&r.proc.cmdline)
                || contains(&r.proc.user)
                || r.proc.pid.to_string() == q
        })
        .collect()
}

// ---------- process tree / priority ----------

/// Direct children of `pid` in this snapshot, under the
/// canonical process-tree model ([`proctree`]): duplicate
/// pids count once, and a child whose recorded parent pid
/// has been reused by a younger process is not a child.
pub fn children_of<'a>(rows: &'a [ProcRow], pid: u32) -> Vec<&'a ProcRow> {
    let canonical = proctree::canonical_rows(rows);
    proctree::children_map(&canonical)
        .remove(&pid)
        .unwrap_or_default()
}

/// All descendants of `pid` (children, grandchildren, ...).
/// Cycle-safe: a corrupt ppid loop cannot spin forever.
pub fn descendant_count(rows: &[ProcRow], pid: u32) -> usize {
    // Children map first: rescanning all rows per descendant
    // is O(n^2) on a fork-bomb snapshot. Canonical model:
    // duplicates once, reused-parent links severed.
    let canonical = proctree::canonical_rows(rows);
    let children: HashMap<u32, Vec<u32>> = proctree::children_map(&canonical)
        .into_iter()
        .map(|(parent, kids)| (parent, kids.iter().map(|k| k.proc.pid).collect()))
        .collect();
    let mut seen: std::collections::HashSet<u32> = std::collections::HashSet::new();
    let mut stack = vec![pid];
    seen.insert(pid);
    let mut count = 0;
    while let Some(parent) = stack.pop() {
        if let Some(kids) = children.get(&parent) {
            for kid in kids {
                if seen.insert(*kid) {
                    count += 1;
                    stack.push(*kid);
                }
            }
        }
    }
    count
}

/// One row of the flattened process tree: the process plus its
/// depth (0 = root), whether it has children in this snapshot,
/// and whether those children are currently shown.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TreeRow<'a> {
    pub row: &'a ProcRow,
    pub depth: usize,
    pub child_count: usize,
    pub expanded: bool,
}

/// Flatten `rows` into parent/child (ppid) tree order.
///
/// Sibling order is the input order, so the caller's sort key
/// orders siblings (and roots) while children always follow
/// their parent. A process is a root when it has no effective
/// parent under the canonical model ([`proctree`]): ppid 0,
/// self-parented, parent absent from `rows` (orphan, or a
/// search-filtered set whose parent did not match), or parent
/// pid reused by a process younger than the child. Duplicate
/// pids appear once (first row), pid 0 never. Pids in
/// `collapsed` keep their row but hide their descendants.
/// Cycle-safe: members of a ppid loop unreachable from any root
/// are appended as extra roots in input order, and every pid is
/// emitted at most once, so corrupt data cannot hang or
/// duplicate rows.
pub fn tree_rows<'a>(
    rows: &'a [ProcRow],
    collapsed: &std::collections::HashSet<u32>,
) -> Vec<TreeRow<'a>> {
    tree_rows_refs(&rows.iter().collect::<Vec<_>>(), collapsed)
}

/// `tree_rows` over borrowed rows (e.g. a search-filtered set).
pub fn tree_rows_refs<'a>(
    rows: &[&'a ProcRow],
    collapsed: &std::collections::HashSet<u32>,
) -> Vec<TreeRow<'a>> {
    use std::collections::HashSet;
    // Canonical model (see `proctree`): first row per pid,
    // pid 0 dropped, and a parent link to a reused pid
    // (parent younger than child) makes the child a root.
    let canonical = proctree::canonical_refs(rows);
    let by_pid = proctree::index_by_pid(&canonical);
    let children = proctree::children_map(&canonical);
    let mut roots: Vec<&ProcRow> = Vec::new();
    for &r in &canonical {
        if proctree::effective_parent(r, &by_pid).is_none() {
            roots.push(r);
        }
    }
    let mut out = Vec::with_capacity(rows.len());
    let mut seen: HashSet<u32> = HashSet::new();
    // Iterative DFS; stack entries are (row, depth). Children
    // are pushed in reverse so they pop in input order.
    let visit = |start: &'a ProcRow, out: &mut Vec<TreeRow<'a>>, seen: &mut HashSet<u32>| {
        // (row, depth, emit): descendants of a collapsed node
        // are walked with emit=false so they count as seen and
        // are not mistaken for cycle leftovers below.
        let mut stack = vec![(start, 0usize, true)];
        while let Some((r, depth, emit)) = stack.pop() {
            if !seen.insert(r.proc.pid) {
                continue;
            }
            let kids: &[&ProcRow] = children.get(&r.proc.pid).map(Vec::as_slice).unwrap_or(&[]);
            let expanded = !collapsed.contains(&r.proc.pid);
            if emit {
                out.push(TreeRow {
                    row: r,
                    depth,
                    child_count: kids.len(),
                    expanded,
                });
            }
            for kid in kids.iter().rev() {
                stack.push((kid, depth.saturating_add(1), emit && expanded));
            }
        }
    };
    for root in roots {
        visit(root, &mut out, &mut seen);
    }
    // Anything left is in (or hangs below) a ppid cycle.
    for &r in &canonical {
        if !seen.contains(&r.proc.pid) {
            visit(r, &mut out, &mut seen);
        }
    }
    out
}

/// Windows-style priority class for a nice value, for display
/// next to the raw number (nice -20..=19, lower is higher).
pub fn priority_label(nice: i32) -> &'static str {
    match nice {
        i32::MIN..=-15 => "Realtime-ish",
        -14..=-5 => "High",
        -4..=4 => "Normal",
        5..=14 => "Low",
        _ => "Idle",
    }
}

// ---------- kill ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KillSignal {
    Term,
    Kill,
    /// Suspend: SIGSTOP on Unix, `NtSuspendProcess` on Windows.
    Stop,
    /// Resume a suspended process: SIGCONT on Unix,
    /// `NtResumeProcess` on Windows.
    Cont,
}

impl KillSignal {
    pub fn label(self) -> &'static str {
        match self {
            KillSignal::Term => "SIGTERM",
            KillSignal::Kill => "SIGKILL",
            KillSignal::Stop => "SIGSTOP",
            KillSignal::Cont => "SIGCONT",
        }
    }

    /// What this signal is called on the running platform, for
    /// status/audit text that must not claim SIGSTOP on Windows
    /// (where suspend is `NtSuspendProcess`) or vice versa.
    pub fn platform_label(self) -> &'static str {
        match self {
            KillSignal::Stop if cfg!(windows) => "NtSuspendProcess",
            KillSignal::Cont if cfg!(windows) => "NtResumeProcess",
            _ => self.label(),
        }
    }
}

/// Refuse pid 0/1 and ourselves; everything else is the user's call
/// (the OS still enforces ownership/permissions).
pub fn kill_guard(pid: u32, self_pid: u32) -> Result<(), String> {
    if pid <= 1 {
        return Err(format!("Refusing to end pid {pid} (system process)"));
    }
    if pid == self_pid {
        return Err("Refusing to end Crabby Task Manager itself".into());
    }
    Ok(())
}

/// [`kill_guard`] for a snapshot row: also refuses protected
/// rows ([`proctree::protected_reason`]: kernel/system and
/// Windows critical processes) that a bare pid cannot see.
pub fn kill_guard_row(row: &ProcRow, self_pid: u32) -> Result<(), String> {
    kill_guard(row.proc.pid, self_pid)?;
    if let Some(reason) = proctree::protected_reason(row, self_pid) {
        return Err(format!(
            "Refusing to end {} (pid {}): {reason}",
            bounded::truncate_chars(&row.proc.name, bounded::MAX_NAME_CHARS),
            row.proc.pid
        ));
    }
    Ok(())
}

pub fn kill_process(pid: u32, signal: KillSignal) -> Result<String, String> {
    kill_guard(pid, std::process::id())?;
    // Suspend/resume on Windows goes through the platform layer
    // (NtSuspendProcess/NtResumeProcess); taskkill has no such verb.
    #[cfg(windows)]
    if matches!(signal, KillSignal::Stop | KillSignal::Cont) {
        let result = if signal == KillSignal::Stop {
            platform::process_control::suspend_process(pid)
        } else {
            platform::process_control::resume_process(pid)
        };
        return result.map(|()| {
            format!(
                "{} pid {pid} ({})",
                if signal == KillSignal::Stop {
                    "Suspended"
                } else {
                    "Resumed"
                },
                signal.platform_label()
            )
        });
    }
    #[cfg(windows)]
    let out = {
        let mut cmd = std::process::Command::new("taskkill");
        cmd.args(["/PID", &pid.to_string()]);
        if signal == KillSignal::Kill {
            cmd.arg("/F");
        }
        cmd.output()
    };
    #[cfg(unix)]
    let out = std::process::Command::new("kill")
        .arg(match signal {
            KillSignal::Term => "-TERM",
            KillSignal::Kill => "-KILL",
            KillSignal::Stop => "-STOP",
            KillSignal::Cont => "-CONT",
        })
        .arg(pid.to_string())
        .output();
    #[cfg(not(any(windows, unix)))]
    {
        let _ = signal;
        return Err("signalling processes is not available on this platform in this app".into());
    }
    #[cfg(any(windows, unix))]
    match out {
        Ok(o) if o.status.success() => Ok(format!("Sent {} to pid {pid}", signal.platform_label())),
        Ok(o) => {
            let err = bounded::truncate_chars(String::from_utf8_lossy(&o.stderr).trim(), 512);
            Err(if err.is_empty() {
                format!("Signalling pid {pid} failed (permission?)")
            } else {
                format!("Signalling pid {pid} failed: {err}")
            })
        }
        Err(e) => Err(format!("Could not run kill for pid {pid}: {e}")),
    }
}

/// One process instance's identity: pid + name + start time.
/// A reused pid fails this check even when the new process
/// happens to share the name, which is exactly the window
/// between a confirmation prompt (or an agent's snapshot)
/// and the signal landing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub name: String,
    /// `/proc` starttime ticks; `0` = unknown (non-Linux
    /// samplers), then only pid+name can be checked.
    pub start_ticks: u64,
}

impl ProcessIdentity {
    pub fn of(proc: &ProcInfo) -> Self {
        Self {
            pid: proc.pid,
            name: proc.name.clone(),
            start_ticks: proc.start_ticks,
        }
    }
}

/// Re-read the live process and refuse unless it is still
/// the instance `identity` names. Linux checks pid, name and
/// start time against a fresh capped `/proc/<pid>/stat`
/// read. Elsewhere there is no start time to check and this
/// is a no-op beyond the caller's snapshot name check — the
/// documented limit. A process that already exited is an
/// error here, not a silent success.
pub fn verify_process_identity(identity: &ProcessIdentity) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        let stat = bounded::read_capped_text(
            std::path::Path::new(&format!("/proc/{}/stat", identity.pid)),
            bounded::MAX_PROC_ENTRY_BYTES,
        )
        .map_err(|_| {
            format!(
                "pid {} ({}) is no longer running; not signalling a possibly reused pid",
                identity.pid, identity.name
            )
        })?;
        let current = parse_stat(&stat)
            .ok_or_else(|| format!("could not verify pid {} identity; refusing", identity.pid))?;
        if current.pid != identity.pid
            || current.name != identity.name
            || (identity.start_ticks != 0 && current.start_ticks != identity.start_ticks)
        {
            return Err(format!(
                "pid {} is now {} (started {}), not the confirmed {} (started {});                  refusing to signal a reused pid",
                identity.pid,
                current.name,
                current.start_ticks,
                identity.name,
                identity.start_ticks
            ));
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = identity;
        Ok(())
    }
}

/// [`kill_process`] with a last-moment identity re-check
/// (see [`verify_process_identity`]). The check-then-signal
/// window is narrowed to milliseconds, not eliminated —
/// without pidfd there is no atomic form, and this crate
/// does not pretend otherwise.
pub fn kill_process_verified(
    identity: &ProcessIdentity,
    signal: KillSignal,
) -> Result<String, String> {
    kill_guard(identity.pid, std::process::id())?;
    verify_process_identity(identity)?;
    kill_process(identity.pid, signal)
}

/// Ancestors of `pid` in this snapshot (parent, grandparent,
/// ...), nearest first. Cycle-safe; stops at a missing parent.
pub fn ancestors_of(rows: &[ProcRow], pid: u32) -> Vec<u32> {
    // Canonical model: a reused parent pid (younger than the
    // child) ends the chain instead of adopting the child
    // into an unrelated process's ancestry — this also keeps
    // the ancestor-of-self kill refusal honest.
    let canonical = proctree::canonical_rows(rows);
    let by_pid = proctree::index_by_pid(&canonical);
    let mut out = Vec::new();
    let mut seen: std::collections::HashSet<u32> = [pid].into_iter().collect();
    let mut cur = match by_pid.get(&pid) {
        Some(row) => *row,
        None => return out,
    };
    while let Some(parent) = proctree::effective_parent(cur, &by_pid) {
        if !seen.insert(parent.proc.pid) {
            break;
        }
        out.push(parent.proc.pid);
        cur = parent;
    }
    out
}

/// A validated end-process-tree plan: every target in
/// children-first (post-order) sequence, root last, so a
/// parent is never signalled before its descendants (which
/// would orphan them to init and lose track of them).
#[derive(Clone, Debug, PartialEq)]
pub struct EndTreePlan {
    pub root_pid: u32,
    pub root_name: String,
    /// (pid, name) in signalling order; root is last.
    pub targets: Vec<(u32, String)>,
    /// Full identities in the same order, for the verified
    /// signalling path (pid-reuse refusal per target).
    pub identities: Vec<ProcessIdentity>,
}

impl EndTreePlan {
    pub fn descendant_count(&self) -> usize {
        self.targets.len().saturating_sub(1)
    }

    /// Descendant names for the confirmation prompt, capped
    /// with a "+N more" tail so the status line stays readable.
    pub fn descendant_names(&self, cap: usize) -> String {
        let names: Vec<&str> = self.targets[..self.targets.len().saturating_sub(1)]
            .iter()
            .map(|(_, n)| n.as_str())
            .collect();
        if names.len() <= cap {
            names.join(", ")
        } else {
            format!("{}, +{} more", names[..cap].join(", "), names.len() - cap)
        }
    }
}

/// Build (and safety-check) an end-tree plan for `root_pid`.
///
/// Refuses: pid 0/1, ourselves, protected rows (kernel/system
/// and Windows critical processes, root or descendant), any
/// ancestor of ourselves (ending it would end us
/// mid-operation), a root absent from the snapshot, and —
/// defensively, for corrupt/cyclic snapshots — any plan whose
/// targets would include pid 0/1 or ourselves. Descendants
/// are the canonical model's ([`proctree`]): a child orphaned
/// by pid reuse is not swept into the reused pid's tree.
/// Cycle-safe; each pid appears at most once.
pub fn end_tree_plan(
    rows: &[ProcRow],
    root_pid: u32,
    self_pid: u32,
) -> Result<EndTreePlan, String> {
    kill_guard(root_pid, self_pid)?;
    let canonical = proctree::canonical_rows(rows);
    let root = canonical
        .iter()
        .copied()
        .find(|r| r.proc.pid == root_pid)
        .ok_or_else(|| format!("pid {root_pid} is no longer in the process list"))?;
    kill_guard_row(root, self_pid)?;
    if ancestors_of(rows, self_pid).contains(&root_pid) {
        return Err(format!(
            "Refusing to end the tree of {} (pid {root_pid}): it is an ancestor of Crabby Task Manager",
            root.proc.name
        ));
    }
    // Iterative post-order DFS; children in snapshot order.
    let mut targets: Vec<(u32, String)> = Vec::new();
    let mut identities: Vec<ProcessIdentity> = Vec::new();
    // Canonical children: duplicates once, and no descent
    // into a child whose parent link is a reused pid.
    let children = proctree::children_map(&canonical);
    let mut seen: std::collections::HashSet<u32> = std::collections::HashSet::new();
    let mut stack: Vec<(&ProcRow, bool)> = vec![(root, false)];
    while let Some((row, expanded)) = stack.pop() {
        if expanded {
            targets.push((
                row.proc.pid,
                bounded::truncate_chars(&row.proc.name, bounded::MAX_NAME_CHARS),
            ));
            identities.push(ProcessIdentity::of(&row.proc));
            continue;
        }
        if !seen.insert(row.proc.pid) {
            continue;
        }
        // A plan larger than one sampler snapshot is refused
        // whole, never truncated into a partial kill list.
        if seen.len() > bounded::MAX_PROCESSES {
            return Err(format!(
                "Refusing to end tree of pid {root_pid}: over {} processes",
                bounded::MAX_PROCESSES
            ));
        }
        stack.push((row, true));
        if let Some(kids) = children.get(&row.proc.pid) {
            for kid in kids.iter().rev() {
                stack.push((kid, false));
            }
        }
    }
    let by_pid = proctree::index_by_pid(&canonical);
    if let Some((pid, _)) = targets.iter().find(|(pid, _)| {
        *pid <= 1
            || *pid == self_pid
            || by_pid
                .get(pid)
                .is_some_and(|row| proctree::protected_reason(row, self_pid).is_some())
    }) {
        return Err(format!(
            "Refusing to end tree of pid {root_pid}: it contains protected pid {pid}"
        ));
    }
    Ok(EndTreePlan {
        root_pid,
        root_name: root.proc.name.clone(),
        targets,
        identities,
    })
}

/// Outcome of an end-tree execution. Failures do not stop the
/// walk: every target is attempted (children first) and the
/// report names exactly which pids failed and why, so a
/// partial end is never reported as a clean one.
#[derive(Clone, Debug, PartialEq)]
pub struct EndTreeReport {
    pub root_pid: u32,
    pub root_name: String,
    pub signal: KillSignal,
    /// Pids signalled successfully, in signalling order.
    pub ended: Vec<u32>,
    /// (pid, name, error) for each failure, in signalling order.
    pub failed: Vec<(u32, String, String)>,
}

impl EndTreeReport {
    pub fn summary(&self) -> String {
        let total = self.ended.len() + self.failed.len();
        if self.failed.is_empty() {
            format!(
                "Ended tree of {} (pid {}): {} process{} with {}.",
                self.root_name,
                self.root_pid,
                total,
                if total == 1 { "" } else { "es" },
                self.signal.platform_label()
            )
        } else {
            let fails: Vec<String> = self
                .failed
                .iter()
                .map(|(pid, name, err)| format!("{name} (pid {pid}): {err}"))
                .collect();
            format!(
                "End tree of {} (pid {}) partial: {}/{} ended with {}; failed: {}.",
                self.root_name,
                self.root_pid,
                self.ended.len(),
                total,
                self.signal.platform_label(),
                fails.join("; ")
            )
        }
    }
}

/// Execute an end-tree plan through `kill`, which receives
/// each target's full [`ProcessIdentity`] (the real
/// [`kill_process_verified`] in the app, a mock in tests —
/// tests must never signal real processes). Passing identity,
/// not a bare pid, is the point: a descendant that exits and
/// whose pid is reused between the snapshot and its turn in
/// the walk must be refused by the verified path, never
/// signalled as if it were the confirmed process. The plan
/// is rebuilt from `rows` so the safety checks always run on
/// the same snapshot the targets come from.
pub fn end_process_tree_with(
    rows: &[ProcRow],
    root_pid: u32,
    self_pid: u32,
    signal: KillSignal,
    kill: &mut dyn FnMut(&ProcessIdentity, KillSignal) -> Result<String, String>,
) -> Result<EndTreeReport, String> {
    let plan = end_tree_plan(rows, root_pid, self_pid)?;
    let mut report = EndTreeReport {
        root_pid: plan.root_pid,
        root_name: plan.root_name.clone(),
        signal,
        ended: Vec::new(),
        failed: Vec::new(),
    };
    for ((pid, name), identity) in plan.targets.iter().zip(plan.identities.iter()) {
        debug_assert_eq!(*pid, identity.pid);
        match kill(identity, signal) {
            Ok(_) => report.ended.push(*pid),
            Err(e) => report.failed.push((*pid, name.clone(), e)),
        }
    }
    Ok(report)
}

/// End `root_pid` and all its descendants, children first,
/// through the existing guarded kill path.
pub fn end_process_tree(
    rows: &[ProcRow],
    root_pid: u32,
    signal: KillSignal,
) -> Result<EndTreeReport, String> {
    // Verified per target: each descendant's identity is
    // re-checked immediately before its signal, so a pid
    // reused mid-walk is refused and reported, not killed.
    end_process_tree_with(
        rows,
        root_pid,
        std::process::id(),
        signal,
        &mut |identity, sig| kill_process_verified(identity, sig),
    )
}

/// Current nice value of `pid`. Linux: `/proc/<pid>/stat` field
/// 19. Windows: the representative nice of the process's
/// priority class (see [`PriorityClass::representative_nice`]) —
/// an approximation so the nice-based agent API and its undo can
/// round-trip the class, not a value Windows itself tracks.
/// `None` elsewhere or when unreadable — reported as unknown,
/// never guessed.
pub fn process_nice(pid: u32) -> Option<i32> {
    #[cfg(target_os = "linux")]
    {
        let stat = bounded::read_capped_text(
            std::path::Path::new(&format!("/proc/{pid}/stat")),
            bounded::MAX_PROC_ENTRY_BYTES,
        )
        .ok()?;
        // comm (field 2) may contain spaces/parens; fields after
        // the last ')' start at field 3 (state), so nice (field
        // 19) is index 16 of the remainder.
        let rest = stat.rsplit_once(')')?.1;
        rest.split_whitespace()
            .nth(16)?
            .parse::<i32>()
            .ok()
            .filter(|n| (-20..=19).contains(n))
    }
    #[cfg(windows)]
    {
        platform::process_control::priority_class(pid).map(|class| class.representative_nice())
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = pid;
        None
    }
}

/// Current Windows priority class of `pid`. `None` off Windows
/// (Unix has nice values, not classes) or when unreadable.
pub fn process_priority_class(pid: u32) -> Option<PriorityClass> {
    #[cfg(windows)]
    {
        platform::process_control::priority_class(pid)
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        None
    }
}

/// Human priority description for the footer/detail line:
/// `"Normal class"` on Windows, `"Normal (nice 0)"` where a real
/// nice value is readable, `None` when neither is available.
pub fn process_priority_label(pid: u32) -> Option<String> {
    if let Some(class) = process_priority_class(pid) {
        return Some(format!("{} class", class.label()));
    }
    process_nice(pid).map(|nice| format!("{} (nice {nice})", priority_label(nice)))
}

/// Set one process's priority from a nice value (-20..=19).
/// Unix: `renice` (same external-tool pattern as
/// [`kill_process`]'s `kill`). Windows: the nice value maps to
/// a priority class ([`PriorityClass::for_nice`]) set via
/// `SetPriorityClass` in the platform layer, and the message
/// names the class actually read back — several nice values
/// share a class, and Realtime may be refused or downgraded
/// without privilege, so the requested nice is never reported
/// as if Windows stored it. The OS enforces ownership and
/// privilege on both paths; failures are reported honestly.
pub fn set_priority(pid: u32, nice: i32) -> Result<String, String> {
    kill_guard(pid, std::process::id())?;
    if !(-20..=19).contains(&nice) {
        return Err(format!("nice value {nice} out of range -20..=19"));
    }
    #[cfg(windows)]
    {
        let class = PriorityClass::for_nice(nice);
        let actual = platform::process_control::set_priority_class(pid, class)?;
        if actual == class {
            Ok(format!(
                "Set pid {pid} priority class to {} (nice {nice})",
                actual.label()
            ))
        } else {
            // SetPriorityClass reported success but the class in
            // effect differs (e.g. Realtime without privilege).
            // Say so instead of claiming the request landed.
            Err(format!(
                "pid {pid} priority class is {} after requesting {}                  (nice {nice}); Windows did not grant the requested class (privilege?)",
                actual.label(),
                class.label()
            ))
        }
    }
    #[cfg(unix)]
    {
        let out = std::process::Command::new("renice")
            .arg("-n")
            .arg(nice.to_string())
            .arg("-p")
            .arg(pid.to_string())
            .output();
        match out {
            Ok(o) if o.status.success() => Ok(format!("Set pid {pid} nice to {nice}")),
            Ok(o) => {
                let err = bounded::truncate_chars(String::from_utf8_lossy(&o.stderr).trim(), 512);
                Err(if err.is_empty() {
                    format!("Setting priority of pid {pid} failed (permission?)")
                } else {
                    format!("Setting priority of pid {pid} failed: {err}")
                })
            }
            Err(e) => Err(format!("Could not run renice for pid {pid}: {e}")),
        }
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = nice;
        Err("set_priority is not available on this platform in this app".into())
    }
}

/// What one Priority +/- step would move `pid` to, as
/// `(current, target)` descriptions for the confirmation prompt.
/// `Err` carries the user-facing reason no step is possible
/// (priority unreadable, already at the limit, unsupported
/// platform) so the UI never arms a confirmation it cannot
/// honour. Unix steps the nice value by 5; Windows steps one
/// priority class and never enters Realtime (see
/// [`PriorityClass::stepped`]).
pub fn priority_step_preview(pid: u32, raise: bool) -> Result<(String, String), String> {
    #[cfg(windows)]
    {
        let Some(class) = process_priority_class(pid) else {
            return Err(format!(
                "Priority of pid {pid} is unavailable (permission?)."
            ));
        };
        let target = class.stepped(raise);
        if target == class {
            return Err(if raise {
                format!(
                    "pid {pid} is already at {} class, the highest this stepper offers                      (Realtime is not offered here).",
                    class.label()
                )
            } else {
                format!("pid {pid} is already at {} class.", class.label())
            });
        }
        Ok((
            format!("{} class", class.label()),
            format!("{} class", target.label()),
        ))
    }
    #[cfg(not(windows))]
    {
        let Some(current) = process_nice(pid) else {
            return Err(format!(
                "Priority of pid {pid} is unavailable on this platform."
            ));
        };
        let delta = if raise { -5 } else { 5 };
        let target = current.saturating_add(delta).clamp(-20, 19);
        if target == current {
            return Err(format!("pid {pid} is already at nice {current}."));
        }
        Ok((
            format!("{} (nice {current})", priority_label(current)),
            format!("{} (nice {target})", priority_label(target)),
        ))
    }
}

/// Execute one Priority +/- step (the confirmed half of
/// [`priority_step_preview`]). Re-reads the current priority, so
/// a stale preview cannot apply a stale target.
pub fn step_process_priority(pid: u32, raise: bool) -> Result<String, String> {
    kill_guard(pid, std::process::id())?;
    #[cfg(windows)]
    {
        let Some(class) = process_priority_class(pid) else {
            return Err(format!(
                "Priority of pid {pid} is unavailable (permission?)."
            ));
        };
        let target = class.stepped(raise);
        if target == class {
            // Reuse the preview's wording for the at-limit case.
            return match priority_step_preview(pid, raise) {
                Err(e) => Err(e),
                Ok(_) => Err(format!("pid {pid} is already at {} class.", class.label())),
            };
        }
        let actual = platform::process_control::set_priority_class(pid, target)?;
        if actual == target {
            Ok(format!(
                "pid {pid} priority {} class -> {} class.",
                class.label(),
                actual.label()
            ))
        } else {
            Err(format!(
                "pid {pid} priority class is {} after requesting {};                  Windows did not grant the requested class (privilege?)",
                actual.label(),
                target.label()
            ))
        }
    }
    #[cfg(not(windows))]
    {
        let Some(current) = process_nice(pid) else {
            return Err(format!(
                "Priority of pid {pid} is unavailable on this platform."
            ));
        };
        let delta = if raise { -5 } else { 5 };
        let target = current.saturating_add(delta).clamp(-20, 19);
        if target == current {
            return Err(format!("pid {pid} is already at nice {current}."));
        }
        set_priority(pid, target)?;
        Ok(format!(
            "pid {pid} priority {} (nice {current} -> {target}).",
            priority_label(target)
        ))
    }
}

// ---------- efficiency mode + CPU affinity ----------

/// Efficiency mode state for one process, as far as it can be
/// read back. Windows Task Manager's Efficiency mode is
/// EcoQoS + Idle priority class; the portable, honest core of
/// it is "run only when nothing else wants the CPU":
///
/// - Unix: nice 19 (the lowest priority) via `renice`, the
///   same mechanism as [`set_priority`]. There is no EcoQoS
///   equivalent to claim.
/// - Windows: Idle priority class via `SetPriorityClass`
///   (platform layer). True EcoQoS power throttling
///   (`SetProcessInformation`) is not wired yet and is not
///   claimed in the UI text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EfficiencyState {
    /// At the efficiency floor (nice 19 / Idle class).
    On,
    /// Above the floor.
    Off,
    /// Priority unreadable on this platform/process.
    Unknown,
}

impl EfficiencyState {
    pub fn label(self) -> &'static str {
        match self {
            EfficiencyState::On => "Efficiency mode on",
            EfficiencyState::Off => "Efficiency mode off",
            EfficiencyState::Unknown => "Efficiency mode unknown",
        }
    }
}

/// Nice value efficiency mode applies on Unix.
pub const EFFICIENCY_NICE: i32 = 19;

/// Read the current efficiency state of `pid`.
pub fn efficiency_state(pid: u32) -> EfficiencyState {
    #[cfg(windows)]
    {
        match process_priority_class(pid) {
            Some(PriorityClass::Idle) => EfficiencyState::On,
            Some(_) => EfficiencyState::Off,
            None => EfficiencyState::Unknown,
        }
    }
    #[cfg(not(windows))]
    {
        match process_nice(pid) {
            Some(nice) if nice >= EFFICIENCY_NICE => EfficiencyState::On,
            Some(_) => EfficiencyState::Off,
            None => EfficiencyState::Unknown,
        }
    }
}

/// What toggling efficiency mode would do, for the confirmation
/// prompt: `(current, target)` descriptions.
pub fn efficiency_preview(pid: u32, enable: bool) -> Result<(String, String), String> {
    let state = efficiency_state(pid);
    if state == EfficiencyState::Unknown {
        return Err(format!(
            "Priority of pid {pid} is unavailable on this platform."
        ));
    }
    if enable && state == EfficiencyState::On {
        return Err(format!("pid {pid} is already in efficiency mode."));
    }
    if !enable && state == EfficiencyState::Off {
        return Err(format!("pid {pid} is not in efficiency mode."));
    }
    #[cfg(windows)]
    {
        let current = process_priority_class(pid)
            .map(|c| format!("{} class", c.label()))
            .unwrap_or_else(|| "unknown class".into());
        let target = if enable { "Idle class" } else { "Normal class" };
        Ok((current, target.into()))
    }
    #[cfg(not(windows))]
    {
        let current = process_nice(pid)
            .map(|n| format!("{} (nice {n})", priority_label(n)))
            .unwrap_or_else(|| "unknown priority".into());
        let target = if enable {
            format!("Idle (nice {EFFICIENCY_NICE})")
        } else {
            "Normal (nice 0)".into()
        };
        Ok((current, target))
    }
}

/// Enable/disable efficiency mode. Returns
/// `(previous_nice, message)`; `previous_nice` is the undo
/// value where readable (Windows: the class's representative
/// nice). Disabling restores Normal (nice 0 / Normal class),
/// not the pre-efficiency value, unless the caller restores
/// `previous_nice` itself via [`set_priority`] — the agent
/// facade reports it for exactly that.
pub fn set_efficiency_mode(pid: u32, enable: bool) -> Result<(Option<i32>, String), String> {
    kill_guard(pid, std::process::id())?;
    let previous = process_nice(pid);
    let target = if enable { EFFICIENCY_NICE } else { 0 };
    set_priority(pid, target)?;
    Ok((
        previous,
        if enable {
            format!(
                "Efficiency mode on for pid {pid} ({}); it will run only when the CPU is idle",
                if cfg!(windows) {
                    "Idle priority class".to_string()
                } else {
                    format!("nice {EFFICIENCY_NICE}")
                }
            )
        } else {
            format!("Efficiency mode off for pid {pid} (Normal priority)")
        },
    ))
}

/// Validate an affinity CPU set: non-empty, bounded, and every
/// CPU below a sane ceiling. Returns the sorted/deduped set.
pub fn validate_affinity(cpus: &[u32]) -> Result<Vec<u32>, String> {
    const MAX_CPU_ID: u32 = 8192;
    if cpus.is_empty() {
        return Err("affinity must name at least one CPU".into());
    }
    if cpus.len() > 4096 {
        return Err("affinity names too many CPUs".into());
    }
    if let Some(&bad) = cpus.iter().find(|&&c| c >= MAX_CPU_ID) {
        return Err(format!("CPU {bad} is out of range"));
    }
    let mut out = cpus.to_vec();
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

/// Current affinity of `pid` where readable (Linux
/// `Cpus_allowed_list` via the inspector).
pub fn process_affinity(pid: u32) -> Option<Vec<u32>> {
    #[cfg(target_os = "linux")]
    {
        let text = bounded::read_capped_text(
            std::path::Path::new(&format!("/proc/{pid}/status")),
            bounded::MAX_PROC_ENTRY_BYTES,
        )
        .ok()?;
        inspector::parse_status_fields(&text).affinity
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        None
    }
}

/// Set CPU affinity. Linux uses `taskset` (same external-tool
/// pattern as `kill`/`renice`; argv only, never a shell) and
/// reads the mask back to verify. Other platforms refuse
/// honestly until their platform-layer setters land
/// (`SetProcessAffinityMask` / `thread_policy_set`).
pub fn set_affinity(pid: u32, cpus: &[u32]) -> Result<String, String> {
    kill_guard(pid, std::process::id())?;
    let cpus = validate_affinity(cpus)?;
    #[cfg(target_os = "linux")]
    {
        let list = inspector::format_cpu_list(&cpus);
        let out = std::process::Command::new("taskset")
            .arg("-pc")
            .arg(&list)
            .arg(pid.to_string())
            .output();
        match out {
            Ok(o) if o.status.success() => match process_affinity(pid) {
                Some(actual) if actual == cpus => {
                    Ok(format!("Set pid {pid} affinity to CPUs {list}"))
                }
                Some(actual) => Err(format!(
                    "pid {pid} affinity is {} after requesting {list}; \
                         the kernel did not grant the full mask (cgroup/cpuset?)",
                    inspector::format_cpu_list(&actual)
                )),
                None => Ok(format!(
                    "Set pid {pid} affinity to CPUs {list} (read-back unavailable)"
                )),
            },
            Ok(o) => {
                let err = bounded::truncate_chars(String::from_utf8_lossy(&o.stderr).trim(), 512);
                Err(if err.is_empty() {
                    format!("Setting affinity of pid {pid} failed (permission?)")
                } else {
                    format!("Setting affinity of pid {pid} failed: {err}")
                })
            }
            Err(e) => Err(format!("Could not run taskset for pid {pid}: {e}")),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = cpus;
        Err(
            "set_affinity is not available on this platform in this app yet \
             (Linux taskset path only)"
                .into(),
        )
    }
}

/// Affinity presets for the GUI: all online CPUs, first half,
/// or a single CPU. `online` is the machine's CPU count.
pub fn affinity_presets(online: u32) -> Vec<(&'static str, Vec<u32>)> {
    let online = online.max(1);
    let all: Vec<u32> = (0..online).collect();
    let half: Vec<u32> = (0..(online / 2).max(1)).collect();
    vec![
        ("All CPUs", all),
        ("First half", half),
        ("CPU 0 only", vec![0]),
    ]
}

// ---------- formatting ----------

/// Human byte count for I/O totals (binary units, like
/// `human_kb`). Formatted from the byte count itself, not
/// truncated to KiB first: 1535 B is "1.5 KiB", not "1 KiB",
/// and 1_048_575 B promotes to "1.0 MiB", not "1023 KiB".
pub fn human_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else {
        human_kib(bytes as f64 / 1024.0)
    }
}

pub fn human_kb(kb: u64) -> String {
    if kb == 0 {
        "0".into()
    } else {
        human_kib(kb as f64)
    }
}

/// Binary-unit formatting with rounding promotion: a value
/// that rounds up to 1024 of one unit is shown as 1.0 of the
/// next (`1024 MiB` and `2048.0 GiB` are never printed).
fn human_kib(kib: f64) -> String {
    const UNITS: [&str; 5] = ["KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut value = kib;
    let mut unit = 0;
    while unit + 1 < UNITS.len() && value >= 1024.0 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 && value >= 1023.95 {
        "1.0 MiB".into()
    } else if unit == 0 {
        // Whole KiB stay exact; fractional (from bytes) get
        // one decimal.
        if value == value.trunc() {
            format!("{} KiB", value as u64)
        } else {
            format!("{value:.1} KiB")
        }
    } else if unit == 1 && value < 1023.5 {
        format!("{value:.0} MiB")
    } else {
        // Promote when one-decimal rounding would reach 1024.
        if value >= 1023.95 && unit + 1 < UNITS.len() {
            format!("1.0 {}", UNITS[unit + 1])
        } else {
            format!("{value:.1} {}", UNITS[unit])
        }
    }
}

pub fn human_duration(secs: u64) -> String {
    let (d, h, m) = (secs / 86_400, (secs % 86_400) / 3600, (secs % 3600) / 60);
    if d > 0 {
        format!("{d}d {h}h")
    } else if h > 0 {
        format!("{h}h {m}m")
    } else {
        format!("{m}m")
    }
}

/// Total CPU time as m:ss (h:mm:ss past an hour).
pub fn human_cpu_time(secs: f64) -> String {
    let s = if secs.is_finite() {
        secs.clamp(0.0, 1e12) as u64
    } else {
        0
    };
    if s >= 3600 {
        format!("{}:{:02}:{:02}", s / 3600, (s % 3600) / 60, s % 60)
    } else {
        format!("{}:{:02}", s / 60, s % 60)
    }
}

// ---------- CLI ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemeChoice {
    Light,
    Dark,
    Glass,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TabChoice {
    #[default]
    Processes,
    Performance,
    Resource,
    Startup,
    Insights,
    History,
}
impl TabChoice {
    pub fn label(self) -> &'static str {
        match self {
            Self::Processes => "Processes",
            Self::Performance => "Performance",
            Self::Resource => "Resource Monitor",
            Self::Startup => "Startup",
            Self::Insights => "Insights",
            Self::History => "History",
        }
    }
    /// Stable machine-readable name, as persisted in the
    /// preferences file (`tab=<name>`); [`TabChoice::parse`]
    /// is its lenient inverse.
    pub fn name(self) -> &'static str {
        match self {
            Self::Processes => "processes",
            Self::Performance => "performance",
            Self::Resource => "resource",
            Self::Startup => "startup",
            Self::Insights => "insights",
            Self::History => "history",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "processes" | "process" => Some(Self::Processes),
            "performance" | "perf" => Some(Self::Performance),
            "resource" | "resources" | "monitor" => Some(Self::Resource),
            "startup" | "autostart" => Some(Self::Startup),
            "insights" | "health" => Some(Self::Insights),
            "history" | "usage" | "app-history" => Some(Self::History),
            _ => None,
        }
    }
    pub fn next(self) -> Self {
        match self {
            Self::Processes => Self::Performance,
            Self::Performance => Self::Resource,
            Self::Resource => Self::Startup,
            Self::Startup => Self::Insights,
            Self::Insights => Self::History,
            Self::History => Self::Processes,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Args {
    pub theme: Option<ThemeChoice>,
    pub render: Option<String>,
    pub once: bool,
    pub help: bool,
    pub export_csv: Option<String>,
    pub export_json: Option<String>,
    /// `--export-insights <path>`: findings CSV, never overwrites.
    pub export_insights: Option<String>,
    /// `--health`: print the health report and exit (0 = no
    /// warning/critical finding, 1 = findings, 2 = cannot assess).
    pub health: bool,
    /// `--history`: print recorded usage history and exit.
    pub history: bool,
    /// `--export-history <path>`: usage CSV, never overwrites.
    pub export_history: Option<String>,
    pub tab: TabChoice,
}

pub fn parse_args<I: Iterator<Item = String>>(mut it: I) -> Result<Args, String> {
    let mut a = Args::default();
    // Bounded, and a repeated option is an error rather than
    // silently discarding the first value: `--export-csv a
    // --export-csv b` writing only `b` would mislead scripts.
    // Two exports to the same path are refused up front too,
    // instead of succeeding on the first and failing mid-run.
    fn set_once(slot: &mut Option<String>, value: String, flag: &str) -> Result<(), String> {
        if slot.is_some() {
            return Err(format!("{flag} given more than once"));
        }
        *slot = Some(value);
        Ok(())
    }
    let mut seen = 0usize;
    while let Some(arg) = it.next() {
        seen += 1;
        if seen > 64 {
            return Err("too many arguments".into());
        }
        match arg.as_str() {
            "--help" | "-h" => a.help = true,
            "--once" => a.once = true,
            "--health" => a.health = true,
            "--history" => a.history = true,
            "--export-history" => {
                let v = it.next().ok_or("--export-history needs a path")?;
                set_once(&mut a.export_history, v, "--export-history")?;
            }
            "--export-insights" => {
                let v = it.next().ok_or("--export-insights needs a path")?;
                set_once(&mut a.export_insights, v, "--export-insights")?;
            }
            "--export-csv" => {
                let v = it.next().ok_or("--export-csv needs a path")?;
                set_once(&mut a.export_csv, v, "--export-csv")?;
            }
            "--export-json" => {
                let v = it.next().ok_or("--export-json needs a path")?;
                set_once(&mut a.export_json, v, "--export-json")?;
            }
            "--tab" => {
                let v = it
                    .next()
                    .ok_or("--tab needs processes|performance|resource|startup|insights|history")?;
                a.tab = TabChoice::parse(&v)
                    .ok_or_else(|| format!("unknown tab {:?}", bounded::truncate_chars(&v, 64)))?;
            }
            "--theme" => {
                let v = it.next().ok_or("--theme needs light|dark|glass")?;
                a.theme = Some(parse_theme(&v).ok_or_else(|| {
                    format!("unknown theme {:?}", bounded::truncate_chars(&v, 64))
                })?);
            }
            "--render" => {
                let v = it.next().ok_or("--render needs a .png path")?;
                set_once(&mut a.render, v, "--render")?;
            }
            other if other.starts_with("--theme=") => {
                let v = &other["--theme=".len()..];
                a.theme = Some(parse_theme(v).ok_or_else(|| {
                    format!("unknown theme {:?}", bounded::truncate_chars(v, 64))
                })?);
            }
            other if other.starts_with("--tab=") => {
                let v = &other["--tab=".len()..];
                a.tab = TabChoice::parse(v)
                    .ok_or_else(|| format!("unknown tab {:?}", bounded::truncate_chars(v, 64)))?;
            }
            other if other.starts_with("--render=") => {
                set_once(
                    &mut a.render,
                    other["--render=".len()..].to_string(),
                    "--render",
                )?;
            }
            other => {
                return Err(format!(
                    "unknown argument {:?} (try --help)",
                    bounded::truncate_chars(other, 64)
                ))
            }
        }
    }
    let mut paths: Vec<&str> = [
        a.export_csv.as_deref(),
        a.export_json.as_deref(),
        a.export_insights.as_deref(),
        a.export_history.as_deref(),
        a.render.as_deref(),
    ]
    .into_iter()
    .flatten()
    .collect();
    paths.sort_unstable();
    if paths.windows(2).any(|w| w[0] == w[1]) {
        return Err("two outputs given the same path".into());
    }
    Ok(a)
}

pub fn parse_theme(s: &str) -> Option<ThemeChoice> {
    match s.to_ascii_lowercase().as_str() {
        "light" => Some(ThemeChoice::Light),
        "dark" => Some(ThemeChoice::Dark),
        "glass" => Some(ThemeChoice::Glass),
        _ => None,
    }
}

// ---------- persisted tree-view preferences ----------

/// Tree-view state persisted between runs: whether tree mode
/// was on, and which subtrees were collapsed. Collapsed
/// subtrees are keyed by process *name*, not pid: pids are
/// reused across restarts, so a stored pid could collapse an
/// unrelated process, while a name at worst collapses every
/// same-named parent (documented, and consistent: expanding
/// one same-named parent expands them all). Names whose
/// process is not currently running are retained, so a
/// collapsed daemon stays collapsed when it next starts --
/// but not forever: `collapsed_unseen` counts consecutive
/// launches where the name was absent, and a name unseen for
/// more than [`MAX_COLLAPSED_UNSEEN_LAUNCHES`] launches is
/// pruned (see [`age_collapsed_names`]), so one-off process
/// names from long ago cannot accumulate or unexpectedly
/// collapse a future same-named process.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TreePrefs {
    pub tree_mode: bool,
    pub collapsed_names: std::collections::BTreeSet<String>,
    /// Consecutive launches each collapsed name was absent.
    /// Only names in `collapsed_names` with a count above
    /// zero are stored; a present name resets to zero.
    pub collapsed_unseen: std::collections::BTreeMap<String, u32>,
    /// Persisted process-table sort key, when the user has
    /// chosen one. `None` (including every preferences file
    /// written before this field existed) means "no stored
    /// choice": the caller keeps its own default, and the
    /// serializer writes no `sort=` line at all.
    pub sort: Option<SortKey>,
    /// Persisted sort direction; `None` likewise means no
    /// stored choice and no `descending=` line.
    pub descending: Option<bool>,
    /// Persisted tab to open on; `None` likewise means no
    /// stored choice and no `tab=` line.
    pub tab: Option<TabChoice>,
    /// Persisted alert thresholds; `None` = defaults, no lines.
    pub thresholds: Option<AlertThresholds>,
    /// Persisted auto-refresh interval in seconds (1, 2 or 5);
    /// `None` = the 1s default, no line.
    pub refresh_secs: Option<u64>,
    /// Persisted paused state; `None` = running, no line.
    pub paused: Option<bool>,
    /// Persisted usage-history recording toggle; `None` =
    /// recording on (the default), no line.
    pub history_enabled: Option<bool>,
    /// `key=value` lines this build does not recognise (a
    /// newer version's settings, a hand-added note), kept
    /// verbatim so saving never silently deletes them.
    /// Bounded on parse; see [`parse_tree_prefs`].
    pub unknown_lines: Vec<String>,
}

/// Launches a collapsed name may be absent before it is
/// pruned as stale. Generous: a weekly daemon survives
/// months of daily launches.
pub const MAX_COLLAPSED_UNSEEN_LAUNCHES: u32 = 30;

/// Cap so a corrupt or hand-edited file cannot grow state
/// without bound.
pub const MAX_COLLAPSED_NAMES: usize = 256;

/// Lenient `key=value` parse: never an error, so a
/// hand-edited or future-version file still loads what it
/// can. Lines this build cannot honour — unknown keys,
/// invalid values for known keys (`tree_mode=banana`),
/// comments and malformed lines — are preserved verbatim in
/// [`TreePrefs::unknown_lines`] (at most 256 lines of at most
/// 512 chars) so a save round-trips them instead of silently
/// resetting/deleting them; the canonical value written
/// first wins on re-read, the preserved line is the record
/// of what was there. Blank lines and this app's own header
/// comment are the only lines dropped.
pub fn parse_tree_prefs(text: &str) -> TreePrefs {
    let mut prefs = TreePrefs::default();
    // Bounded work: a prefs file is dozens of lines; a
    // hostile one cannot make parse iterate without limit.
    fn preserve(prefs: &mut TreePrefs, line: &str) {
        if prefs.unknown_lines.len() < 256 && line.chars().count() <= 512 {
            prefs.unknown_lines.push(line.to_string());
        }
    }
    fn bool_value(v: &str) -> Option<bool> {
        match v.to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => Some(true),
            "false" | "0" | "no" | "off" => Some(false),
            _ => None,
        }
    }
    for raw in text.lines().take(8_192) {
        let line = raw.trim();
        if line.is_empty() || line == "# Crabby Task Manager tree-view preferences" {
            continue;
        }
        if line.starts_with('#') {
            preserve(&mut prefs, line);
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            preserve(&mut prefs, line);
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        // A line this build cannot honour is preserved, not
        // silently reset: `tree_mode=banana` must not become
        // a saved `tree_mode=false` with the original gone.
        let unhonoured = format!("{key}={value}");
        match (key, value) {
            ("tree_mode", v) => match bool_value(v) {
                Some(b) => prefs.tree_mode = b,
                None => preserve(&mut prefs, &unhonoured),
            },
            // An unrecognised sort/tab value is preserved (the
            // field stays `None`, or keeps an earlier valid
            // line's value), never guessed.
            ("sort", v) => match SortKey::parse(v) {
                Some(k) => prefs.sort = Some(k),
                None => preserve(&mut prefs, &unhonoured),
            },
            ("descending", v) => match bool_value(v) {
                Some(b) => prefs.descending = Some(b),
                None => preserve(&mut prefs, &unhonoured),
            },
            ("tab", v) => match TabChoice::parse(v) {
                Some(t) => prefs.tab = Some(t),
                None => preserve(&mut prefs, &unhonoured),
            },
            ("alert_cpu_pct", v) => match v.parse::<f32>() {
                Ok(n) if n.is_finite() => {
                    prefs
                        .thresholds
                        .get_or_insert_with(Default::default)
                        .cpu_pct = n;
                }
                _ => preserve(&mut prefs, &unhonoured),
            },
            ("alert_mem_pct", v) => match v.parse::<f32>() {
                Ok(n) if n.is_finite() => {
                    prefs
                        .thresholds
                        .get_or_insert_with(Default::default)
                        .mem_pct = n;
                }
                _ => preserve(&mut prefs, &unhonoured),
            },
            ("alert_swap_pct", v) => match v.parse::<f32>() {
                Ok(n) if n.is_finite() => {
                    prefs
                        .thresholds
                        .get_or_insert_with(Default::default)
                        .swap_pct = n;
                }
                _ => preserve(&mut prefs, &unhonoured),
            },
            ("alert_load_per_core", v) => match v.parse::<f32>() {
                Ok(n) if n.is_finite() => {
                    prefs
                        .thresholds
                        .get_or_insert_with(Default::default)
                        .load_per_core = n;
                }
                _ => preserve(&mut prefs, &unhonoured),
            },
            ("alert_proc_cpu_pct", v) => match v.parse::<f32>() {
                Ok(n) if n.is_finite() => {
                    prefs
                        .thresholds
                        .get_or_insert_with(Default::default)
                        .proc_cpu_pct = n;
                }
                _ => preserve(&mut prefs, &unhonoured),
            },
            ("alert_proc_mem_pct", v) => match v.parse::<f32>() {
                Ok(n) if n.is_finite() => {
                    prefs
                        .thresholds
                        .get_or_insert_with(Default::default)
                        .proc_mem_pct = n;
                }
                _ => preserve(&mut prefs, &unhonoured),
            },
            // Only the intervals the GUI offers; anything else
            // is preserved rather than guessed into a refresh
            // storm or silently reset.
            ("refresh_secs", v) => match v.parse::<u64>() {
                Ok(n @ (1 | 2 | 5)) => prefs.refresh_secs = Some(n),
                _ => preserve(&mut prefs, &unhonoured),
            },
            ("paused", v) => match bool_value(v) {
                Some(b) => prefs.paused = Some(b),
                None => preserve(&mut prefs, &unhonoured),
            },
            ("history_enabled", v) => match bool_value(v) {
                Some(b) => prefs.history_enabled = Some(b),
                None => preserve(&mut prefs, &unhonoured),
            },
            ("collapsed", name)
                if !name.is_empty()
                    && name.chars().count() <= 128
                    && prefs.collapsed_names.len() < MAX_COLLAPSED_NAMES =>
            {
                prefs.collapsed_names.insert(name.to_string());
            }
            // `collapsed_unseen=<count>\t<name>`: count first
            // so a name containing '=' or a tab still parses
            // (split at the first tab only).
            ("collapsed_unseen", rest) => {
                let parsed = rest.split_once('\t').and_then(|(count, name)| {
                    let count = count.trim().parse::<u32>().ok()?;
                    (count > 0
                        && !name.is_empty()
                        && name.chars().count() <= 128
                        && prefs.collapsed_unseen.len() < MAX_COLLAPSED_NAMES)
                        .then(|| {
                            (
                                name.to_string(),
                                count.min(MAX_COLLAPSED_UNSEEN_LAUNCHES + 1),
                            )
                        })
                });
                match parsed {
                    Some((name, count)) => {
                        prefs.collapsed_unseen.insert(name, count);
                    }
                    None => preserve(&mut prefs, &unhonoured),
                }
            }
            _ => preserve(&mut prefs, &unhonoured),
        }
    }
    // An unseen count for a name that is not collapsed is
    // meaningless (hand-edited or partially written file).
    prefs
        .collapsed_unseen
        .retain(|name, _| prefs.collapsed_names.contains(name));
    if let Some(t) = prefs.thresholds {
        prefs.thresholds = Some(t.sanitized());
    }
    prefs
}

/// Age collapsed names by one launch: names present in
/// `present` reset their unseen count, absent names gain
/// one, and names absent for more than
/// [`MAX_COLLAPSED_UNSEEN_LAUNCHES`] consecutive launches
/// are pruned. Returns the pruned names (sorted). Call once
/// per launch, after the first process sample.
pub fn age_collapsed_names(
    prefs: &mut TreePrefs,
    present: &std::collections::BTreeSet<String>,
) -> Vec<String> {
    let mut pruned = Vec::new();
    prefs.collapsed_names.retain(|name| {
        if present.contains(name) {
            prefs.collapsed_unseen.remove(name);
            true
        } else {
            let count = prefs.collapsed_unseen.entry(name.clone()).or_insert(0);
            *count = count.saturating_add(1);
            if *count > MAX_COLLAPSED_UNSEEN_LAUNCHES {
                pruned.push(name.clone());
                false
            } else {
                true
            }
        }
    });
    prefs
        .collapsed_unseen
        .retain(|name, _| prefs.collapsed_names.contains(name));
    pruned
}

pub fn serialize_tree_prefs(prefs: &TreePrefs) -> String {
    let mut out = String::from("# Crabby Task Manager tree-view preferences\n");
    out.push_str(if prefs.tree_mode {
        "tree_mode=true\n"
    } else {
        "tree_mode=false\n"
    });
    // Written only when set, so preferences that never chose
    // a sort/direction/tab serialize byte-identically to
    // files from before these fields existed.
    if let Some(sort) = prefs.sort {
        out.push_str(&format!("sort={}\n", sort.name()));
    }
    if let Some(descending) = prefs.descending {
        out.push_str(if descending {
            "descending=true\n"
        } else {
            "descending=false\n"
        });
    }
    if let Some(tab) = prefs.tab {
        out.push_str(&format!("tab={}\n", tab.name()));
    }
    if let Some(t) = prefs.thresholds {
        let t = t.sanitized();
        out.push_str(&format!(
            "alert_cpu_pct={:.1}\nalert_mem_pct={:.1}\nalert_swap_pct={:.1}\nalert_load_per_core={:.2}\nalert_proc_cpu_pct={:.1}\nalert_proc_mem_pct={:.1}\n",
            t.cpu_pct, t.mem_pct, t.swap_pct, t.load_per_core, t.proc_cpu_pct, t.proc_mem_pct
        ));
    }
    if let Some(secs) = prefs.refresh_secs {
        out.push_str(&format!("refresh_secs={secs}\n"));
    }
    if let Some(paused) = prefs.paused {
        out.push_str(if paused {
            "paused=true\n"
        } else {
            "paused=false\n"
        });
    }
    if let Some(enabled) = prefs.history_enabled {
        out.push_str(if enabled {
            "history_enabled=true\n"
        } else {
            "history_enabled=false\n"
        });
    }
    for name in &prefs.collapsed_names {
        // Names come from the process table; a newline in one
        // would corrupt the line format, so skip such names
        // rather than writing an unparseable file.
        if !name.contains(['\n', '\r']) {
            out.push_str(&format!("collapsed={name}\n"));
        }
    }
    for (name, count) in &prefs.collapsed_unseen {
        if *count > 0 && prefs.collapsed_names.contains(name) && !name.contains(['\n', '\r']) {
            out.push_str(&format!("collapsed_unseen={count}\t{name}\n"));
        }
    }
    for line in &prefs.unknown_lines {
        if !line.contains(['\n', '\r']) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// Where tree preferences live: `$CRABBY_TM_PREFS` override
/// (empty disables persistence), else
/// `$XDG_CONFIG_HOME/crabby/task-manager.conf`, else (Windows)
/// `%APPDATA%\crabby\task-manager.conf`, else
/// `~/.config/crabby/task-manager.conf`. `None` when no usable
/// home/config directory is known; persistence is then off
/// rather than writing into the working directory.
pub fn tree_prefs_path_from_env(
    get: impl Fn(&str) -> Option<String>,
) -> Option<std::path::PathBuf> {
    if let Some(v) = get("CRABBY_TM_PREFS") {
        return if v.trim().is_empty() {
            None
        } else {
            Some(std::path::PathBuf::from(v))
        };
    }
    let config = get("XDG_CONFIG_HOME")
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            // Windows has no HOME/XDG by default; APPDATA is
            // its per-user config root.
            if cfg!(windows) {
                get("APPDATA")
                    .map(std::path::PathBuf::from)
                    .filter(|p| p.is_absolute())
            } else {
                None
            }
        })
        .or_else(|| {
            get("HOME")
                .filter(|h| !h.is_empty())
                .map(|h| std::path::PathBuf::from(h).join(".config"))
        })?;
    Some(config.join("crabby").join("task-manager.conf"))
}

/// Largest preferences file read or overwritten. Real files
/// are a few KiB; anything larger is corrupt or hostile.
pub const MAX_TREE_PREFS_BYTES: u64 = 256 * 1024;

/// Load preferences; a missing or unreadable file is simply
/// the defaults (first run), never an error dialog. An
/// oversized or non-UTF-8 file also loads as defaults, but
/// [`save_tree_prefs`] then refuses to overwrite it, so the
/// original is never silently destroyed.
pub fn load_tree_prefs(path: &std::path::Path) -> TreePrefs {
    // Race-safe bounded read of a regular file only
    // (bounded::read_capped: O_NONBLOCK + fstat on the opened
    // handle, so a FIFO swapped in after any check cannot
    // block the load, and growth past the cap is refused
    // rather than truncated-and-parsed).
    match bounded::read_capped(path, MAX_TREE_PREFS_BYTES) {
        Ok(bytes) => match String::from_utf8(bytes) {
            Ok(text) => parse_tree_prefs(&text),
            Err(_) => TreePrefs::default(),
        },
        Err(_) => TreePrefs::default(),
    }
}

/// Save preferences, creating the config directory. Errors
/// are returned for the status line; saving is best-effort
/// and must never block the toggle that triggered it.
///
/// The write is atomic (unique `create_new` temp, fsync,
/// rename — see `startup::write_atomic`), so a planted temp
/// symlink is never followed and a crash cannot tear the
/// file. An existing oversized, non-UTF-8 or unreadable
/// preferences file is *not* overwritten: load fell back to
/// defaults for it, and saving those defaults would destroy
/// the original. The error tells the user to move it aside.
pub fn save_tree_prefs(path: &std::path::Path, prefs: &TreePrefs) -> Result<(), String> {
    if let Ok(meta) = path.symlink_metadata() {
        if meta.file_type().is_file() {
            // Regular file: only overwrite what load could
            // actually have read back (race-safe capped read).
            let readable = bounded::read_capped(path, MAX_TREE_PREFS_BYTES)
                .map(|bytes| std::str::from_utf8(&bytes).is_ok())
                .unwrap_or(false);
            if !readable {
                return Err(format!(
                    "not overwriting {}: it is oversized, unreadable or not UTF-8, \
                     so preferences loaded as defaults; move it aside to save new ones",
                    path.display()
                ));
            }
        } else if !meta.file_type().is_symlink() {
            return Err(format!(
                "not overwriting {}: it is not a regular file",
                path.display()
            ));
        }
        // A symlink at the prefs path is replaced by the
        // atomic rename itself; its target is never written.
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("could not create {}: {e}", parent.display()))?;
        }
    }
    crate::startup::write_atomic(path, &serialize_tree_prefs(prefs))
}

// ---------- snapshot export (CSV / JSON) ----------

/// One exported process row's fields, in order. Shared by the
/// CSV header and the JSON process objects so the two formats
/// cannot drift apart. Every field is read straight from
/// [`ProcRow`]/[`ProcInfo`]; nothing is synthesised.
const EXPORT_FIELDS: [&str; 12] = [
    "pid",
    "ppid",
    "name",
    "user",
    "state",
    "cpu_pct",
    "rss_kb",
    "threads",
    "cpu_time_secs",
    "cmdline",
    "io_read_bytes",
    "io_write_bytes",
];

/// State as exported: the single-letter code, with a control
/// character (e.g. the `'\0'` of a default-constructed
/// `ProcInfo`) reported as `?` — unknown, as the Windows
/// sampler already reports it — instead of a raw NUL byte.
fn export_state(state: char) -> String {
    if state.is_control() {
        "?".to_string()
    } else {
        state.to_string()
    }
}

/// RFC 4180 quoting: a field containing a comma, quote or
/// line break is wrapped in double quotes with inner quotes
/// doubled. Leading/trailing whitespace is quoted too, so a
/// name like `" lead"` survives parsers that trim unquoted
/// fields.
fn csv_field(field: &str) -> String {
    // Spreadsheet formula injection: a process named or
    // invoked as `=...`/`+...`/`-...`/`@...` must not become
    // a live formula when the export is opened in a
    // spreadsheet. A leading apostrophe forces text.
    let trimmed = field.trim_start();
    let field = if trimmed.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{field}")
    } else {
        field.to_string()
    };
    if field.contains([',', '"', '\n', '\r'])
        || field.starts_with(char::is_whitespace)
        || field.ends_with(char::is_whitespace)
    {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field
    }
}

/// JSON string escaping: quote, backslash and control
/// characters (short escapes where JSON defines them,
/// `\u00XX` otherwise). Non-ASCII text passes through as
/// UTF-8, which is valid JSON.
fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A JSON number with two decimals, or `null` for a
/// non-finite value (NaN/infinity have no JSON spelling and
/// must not be written out as if they did).
fn json_number(v: f64) -> String {
    if v.is_finite() {
        format!("{v:.2}")
    } else {
        "null".to_string()
    }
}

fn json_opt_u64(v: Option<u64>) -> String {
    v.map(|n| n.to_string()).unwrap_or_else(|| "null".into())
}

fn json_opt_number(v: Option<f32>) -> String {
    v.map(|n| json_number(n as f64))
        .unwrap_or_else(|| "null".into())
}

/// Export process rows as CSV: a header line naming
/// [`EXPORT_FIELDS`], then one line per row, `\n`-terminated.
/// `cpu_pct` and `cpu_time_secs` carry two decimals (100%
/// is one busy core; see [`ProcRow`]). Unavailable I/O
/// counters (`None`, e.g. another user's process) are empty
/// fields, never zeroes, and a non-finite `cpu_pct` is empty
/// likewise.
pub fn export_csv(rows: &[ProcRow]) -> String {
    let mut out = EXPORT_FIELDS.join(",");
    out.push('\n');
    for row in rows {
        let p = &row.proc;
        let cpu_pct = if row.cpu_pct.is_finite() {
            format!("{:.2}", row.cpu_pct)
        } else {
            String::new()
        };
        let fields = [
            p.pid.to_string(),
            p.ppid.to_string(),
            bounded::truncate_chars(&p.name, bounded::MAX_NAME_CHARS),
            bounded::truncate_chars(&p.user, bounded::MAX_USER_CHARS),
            export_state(p.state),
            cpu_pct,
            p.rss_kb.to_string(),
            p.threads.to_string(),
            format!("{:.2}", p.cpu_time_secs()),
            bounded::truncate_chars(
                &bounded::redact_cmdline(&p.cmdline),
                bounded::MAX_CMDLINE_CHARS,
            ),
            p.io_read_bytes.map(|n| n.to_string()).unwrap_or_default(),
            p.io_write_bytes.map(|n| n.to_string()).unwrap_or_default(),
        ];
        out.push_str(
            &fields
                .iter()
                .map(|f| csv_field(f))
                .collect::<Vec<_>>()
                .join(","),
        );
        out.push('\n');
    }
    out
}

/// Export process rows plus the system snapshot they came
/// from as pretty-printed JSON: a `system` object (sampler
/// provenance and any sampler error, uptime, load average,
/// memory, aggregate CPU ticks and core count, pressure
/// stall averages, and the exported process count) and a
/// `processes` array whose objects carry the same fields as
/// [`export_csv`]. Unavailable values are `null`, never
/// zeroes or invented numbers. There is deliberately no
/// timestamp: this function has no clock, so it does not
/// pretend to know when the snapshot was taken.
pub fn export_json(rows: &[ProcRow], snap: &SystemSnapshot) -> String {
    let mem = &snap.mem;
    let sampler_error = snap
        .sampler_error
        .as_deref()
        .map(|e| json_escape(&bounded::truncate_chars(e, 512)))
        .unwrap_or_else(|| "null".into());
    let mut out = String::new();
    out.push_str("{\n  \"system\": {\n");
    out.push_str(&format!(
        "    \"sampler\": {},\n",
        json_escape(snap.sampler.label())
    ));
    out.push_str(&format!("    \"sampler_error\": {sampler_error},\n"));
    out.push_str(&format!("    \"uptime_secs\": {},\n", snap.uptime_secs));
    out.push_str(&format!(
        "    \"load_average\": [{}, {}, {}],\n",
        json_number(snap.load.0 as f64),
        json_number(snap.load.1 as f64),
        json_number(snap.load.2 as f64)
    ));
    out.push_str(&format!(
        "    \"memory\": {{\"total_kb\": {}, \"avail_kb\": {}, \"free_kb\": {}, \
         \"cached_kb\": {}, \"used_kb\": {}, \"swap_total_kb\": {}, \
         \"swap_free_kb\": {}, \"swap_used_kb\": {}}},\n",
        mem.total_kb,
        mem.avail_kb,
        mem.free_kb,
        mem.cached_kb,
        mem.used_kb(),
        mem.swap_total_kb,
        mem.swap_free_kb,
        mem.swap_used_kb()
    ));
    out.push_str(&format!(
        "    \"cpu\": {{\"total_ticks\": {}, \"idle_ticks\": {}, \"core_count\": {}}},\n",
        snap.cpu.total,
        snap.cpu.idle,
        snap.cores.len()
    ));
    out.push_str(&format!(
        "    \"pressure_some_avg10\": {{\"cpu\": {}, \"memory\": {}, \"io\": {}}},\n",
        json_opt_number(snap.pressure.cpu_some_avg10),
        json_opt_number(snap.pressure.memory_some_avg10),
        json_opt_number(snap.pressure.io_some_avg10)
    ));
    out.push_str(&format!("    \"process_count\": {}\n", rows.len()));
    out.push_str("  },\n");
    if rows.is_empty() {
        out.push_str("  \"processes\": []\n}\n");
        return out;
    }
    out.push_str("  \"processes\": [\n");
    for (i, row) in rows.iter().enumerate() {
        let p = &row.proc;
        out.push_str(&format!(
            "    {{\"pid\": {}, \"ppid\": {}, \"name\": {}, \"user\": {}, \
             \"state\": {}, \"cpu_pct\": {}, \"rss_kb\": {}, \"threads\": {}, \
             \"cpu_time_secs\": {}, \"cmdline\": {}, \"io_read_bytes\": {}, \
             \"io_write_bytes\": {}}}{}\n",
            p.pid,
            p.ppid,
            json_escape(&bounded::truncate_chars(&p.name, bounded::MAX_NAME_CHARS)),
            json_escape(&bounded::truncate_chars(&p.user, bounded::MAX_USER_CHARS)),
            json_escape(&export_state(p.state)),
            json_number(row.cpu_pct as f64),
            p.rss_kb,
            p.threads,
            json_number(p.cpu_time_secs()),
            json_escape(&bounded::truncate_chars(
                &bounded::redact_cmdline(&p.cmdline),
                bounded::MAX_CMDLINE_CHARS,
            )),
            json_opt_u64(p.io_read_bytes),
            json_opt_u64(p.io_write_bytes),
            if i + 1 == rows.len() { "" } else { "," }
        ));
    }
    out.push_str("  ]\n}\n");
    out
}

// ---------- localisation ----------

/// UI languages with translations in [`tr`]. Anything else
/// falls back to English rather than showing untranslated
/// keys.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Locale {
    #[default]
    En,
    Fr,
    De,
    Es,
}

impl Locale {
    /// ISO 639-1 code (`"en"`, `"fr"`, `"de"`, `"es"`).
    pub fn code(self) -> &'static str {
        match self {
            Locale::En => "en",
            Locale::Fr => "fr",
            Locale::De => "de",
            Locale::Es => "es",
        }
    }
}

/// Map one POSIX locale name to a supported [`Locale`]:
/// `fr_CA.UTF-8`, `de_DE@euro`, `es-ES` and bare `fr` all
/// work (encoding and modifier are stripped, `-` is accepted
/// for `_`), and `C`/`POSIX` are English. `None` for a
/// language with no translations here.
fn parse_locale_name(name: &str) -> Option<Locale> {
    let name = name.trim();
    let name = name.split(['.', '@']).next().unwrap_or("");
    let lang = name
        .split(['_', '-'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    match lang.as_str() {
        "en" | "c" | "posix" => Some(Locale::En),
        "fr" => Some(Locale::Fr),
        "de" => Some(Locale::De),
        "es" => Some(Locale::Es),
        _ => None,
    }
}

/// Pick a [`Locale`] from the environment, following POSIX /
/// gettext precedence. `get` reads one variable by name
/// (pass `|k| std::env::var(k).ok()` in the binary; tests
/// pass a map).
///
/// 1. `LC_ALL`, when set and non-empty, decides outright —
///    an unsupported language there means English, and the
///    variables below are not consulted, as POSIX requires.
/// 2. Otherwise `LANGUAGE`, a colon-separated preference
///    list (`fr_CA:fr:de`): the first entry with
///    translations wins, unsupported entries are skipped,
///    and if none match the variables below still apply.
/// 3. Otherwise `LC_MESSAGES`, then `LANG`, each deciding
///    outright like `LC_ALL`.
///
/// Empty or whitespace-only values count as unset. With
/// nothing set (or only `C`/`POSIX`), the result is English.
pub fn locale_from_env(get: impl Fn(&str) -> Option<String>) -> Locale {
    let set = |key: &str| get(key).filter(|v| !v.trim().is_empty());
    if let Some(v) = set("LC_ALL") {
        return parse_locale_name(&v).unwrap_or(Locale::En);
    }
    if let Some(v) = set("LANGUAGE") {
        for entry in v.split(':').take(32) {
            if let Some(locale) = parse_locale_name(entry) {
                return locale;
            }
        }
    }
    if let Some(v) = set("LC_MESSAGES") {
        return parse_locale_name(&v).unwrap_or(Locale::En);
    }
    if let Some(v) = set("LANG") {
        return parse_locale_name(&v).unwrap_or(Locale::En);
    }
    Locale::En
}

/// Translate a UI string key. Known keys: `processes`,
/// `performance`, `resource`, `startup`, `search`,
/// `end_task`, `force_kill`, `suspend`, `resume`,
/// `priority`, `tree`, `details`, `export`, `name`, `pid`,
/// `cpu`, `memory`, `threads`, `cpu_time`, `user`, `state`,
/// plus action/confirm/search/startup keys added in the
/// Leap-1 finalization (see TABLE).
/// Every known key has a real translation in every
/// [`Locale`]. An unknown key returns `"?"`: the return type
/// is `&'static str`, so the caller's key cannot be echoed
/// back, and a visible `?` is more honest than a guessed
/// string. (Callers should only pass the keys above.)
pub fn tr(locale: Locale, key: &str) -> &'static str {
    // (key, en, fr, de, es)
    const TABLE: &[(&str, &str, &str, &str, &str)] = &[
        (
            "processes",
            "Processes",
            "Processus",
            "Prozesse",
            "Procesos",
        ),
        (
            "performance",
            "Performance",
            "Performances",
            "Leistung",
            "Rendimiento",
        ),
        (
            "resource",
            "Resource Monitor",
            "Moniteur de ressources",
            "Ressourcenmonitor",
            "Monitor de recursos",
        ),
        ("startup", "Startup", "Démarrage", "Autostart", "Inicio"),
        ("search", "Search", "Rechercher", "Suchen", "Buscar"),
        (
            "end_task",
            "End task",
            "Terminer la tâche",
            "Task beenden",
            "Finalizar tarea",
        ),
        (
            "force_kill",
            "Force kill",
            "Forcer fin",
            "Beenden erzwingen",
            "Forzar cierre",
        ),
        ("suspend", "Suspend", "Suspendre", "Anhalten", "Suspender"),
        ("resume", "Resume", "Reprendre", "Fortsetzen", "Reanudar"),
        ("priority", "Priority", "Priorité", "Priorität", "Prioridad"),
        ("tree", "Tree", "Arborescence", "Baumansicht", "Árbol"),
        ("details", "Details", "Détails", "Details", "Detalles"),
        ("export", "Export", "Exporter", "Exportieren", "Exportar"),
        ("name", "Name", "Nom", "Name", "Nombre"),
        ("pid", "PID", "PID", "PID", "PID"),
        ("cpu", "CPU", "Processeur", "CPU", "CPU"),
        ("memory", "Memory", "Mémoire", "Speicher", "Memoria"),
        ("threads", "Threads", "Threads", "Threads", "Subprocesos"),
        (
            "cpu_time",
            "CPU time",
            "Temps processeur",
            "CPU-Zeit",
            "Tiempo de CPU",
        ),
        ("user", "User", "Utilisateur", "Benutzer", "Usuario"),
        ("state", "State", "État", "Status", "Estado"),
        (
            "refresh",
            "Refresh",
            "Actualiser",
            "Aktualisieren",
            "Actualizar",
        ),
        (
            "refreshed",
            "Refreshed",
            "Actualisé",
            "Aktualisiert",
            "Actualizado",
        ),
        (
            "end_tree",
            "End tree",
            "Terminer arbre",
            "Baum Ende",
            "Fin árbol",
        ),
        (
            "force_tree",
            "Force tree",
            "Forcer arbre",
            "Baum Zwang",
            "Forzar árbol",
        ),
        (
            "confirm_end_task",
            "Confirm end task?",
            "Confirmer la fin ?",
            "Beenden bestätigen?",
            "¿Confirmar finalización?",
        ),
        (
            "confirm_force_kill",
            "Confirm force kill?",
            "Confirmer la fermeture forcée ?",
            "Erzwingen bestätigen?",
            "¿Confirmar forzado?",
        ),
        (
            "confirm_tree",
            "Confirm tree?",
            "Confirmer l'arborescence ?",
            "Baum bestätigen?",
            "¿Confirmar árbol?",
        ),
        (
            "confirm_force_tree",
            "Confirm force tree?",
            "Confirmer le forçage ?",
            "Baum erzwingen bestätigen?",
            "¿Confirmar forzar árbol?",
        ),
        (
            "confirm_suspend",
            "Confirm suspend?",
            "Confirmer la suspension ?",
            "Anhalten bestätigen?",
            "¿Confirmar suspensión?",
        ),
        (
            "confirm_resume",
            "Confirm resume?",
            "Confirmer la reprise ?",
            "Fortsetzen bestätigen?",
            "¿Confirmar reanudación?",
        ),
        (
            "efficiency",
            "Efficiency mode",
            "Mode efficacité",
            "Effizienzmodus",
            "Modo de eficiencia",
        ),
        (
            "confirm_efficiency",
            "Confirm efficiency?",
            "Confirmer efficacité ?",
            "Effizienz bestätigen?",
            "¿Confirmar eficiencia?",
        ),
        ("affinity", "Affinity", "Affinité", "Affinität", "Afinidad"),
        (
            "confirm_affinity",
            "Confirm affinity?",
            "Confirmer affinité ?",
            "Affinität bestätigen?",
            "¿Confirmar afinidad?",
        ),
        (
            "priority_up",
            "Priority +",
            "Priorité +",
            "Priorität +",
            "Prioridad +",
        ),
        (
            "priority_down",
            "Priority -",
            "Priorité -",
            "Priorität -",
            "Prioridad -",
        ),
        (
            "confirm_priority_up",
            "Confirm priority +?",
            "Confirmer priorité + ?",
            "Priorität + bestätigen?",
            "¿Confirmar prioridad +?",
        ),
        (
            "confirm_priority_down",
            "Confirm priority -?",
            "Confirmer priorité - ?",
            "Priorität - bestätigen?",
            "¿Confirmar prioridad -?",
        ),
        (
            "search_processes",
            "Search processes",
            "Rechercher des processus",
            "Prozesse suchen",
            "Buscar procesos",
        ),
        (
            "search_startup",
            "Search startup apps",
            "Rechercher au démarrage",
            "Autostart-Apps suchen",
            "Buscar apps de inicio",
        ),
        (
            "filter_resources",
            "Filter interfaces and disks",
            "Filtrer interfaces et disques",
            "Schnittstellen und Datenträger filtern",
            "Filtrar interfaces y discos",
        ),
        (
            "tree_on",
            "Tree on",
            "Arborescence activée",
            "Baum an",
            "Árbol activado",
        ),
        (
            "flat_view",
            "Flat view",
            "Vue plate",
            "Flache Ansicht",
            "Vista plana",
        ),
        (
            "select_process_first",
            "Select a process first",
            "Sélectionnez d'abord un processus",
            "Zuerst einen Prozess auswählen",
            "Seleccione primero un proceso",
        ),
        (
            "select_startup_first",
            "Select a startup app first",
            "Sélectionnez d'abord une application",
            "Zuerst eine Autostart-App auswählen",
            "Seleccione primero una app de inicio",
        ),
        (
            "select_process",
            "Select a process",
            "Sélectionnez un processus",
            "Prozess auswählen",
            "Seleccione un proceso",
        ),
        ("status", "Status", "Statut", "Status", "Estado"),
        ("source", "Source", "Source", "Quelle", "Origen"),
        ("command", "Command", "Commande", "Befehl", "Comando"),
        ("enable", "Enable", "Activer", "Aktivieren", "Activar"),
        (
            "disable",
            "Disable",
            "Désactiver",
            "Deaktivieren",
            "Desactivar",
        ),
        (
            "enable_disable",
            "Enable / Disable",
            "Activer / Désactiver",
            "Aktivieren / Deaktivieren",
            "Activar / Desactivar",
        ),
        (
            "no_startup_match",
            "No startup apps match your search.",
            "Aucune application ne correspond.",
            "Keine Autostart-Apps gefunden.",
            "Ninguna app de inicio coincide.",
        ),
        (
            "search_hint",
            "Search name, command, user or pid…",
            "Nom, commande, utilisateur ou pid…",
            "Name, Befehl, Benutzer oder PID…",
            "Nombre, comando, usuario o pid…",
        ),
        (
            "filter_hint",
            "Filter interface or disk…",
            "Filtrer interface ou disque…",
            "Schnittstelle oder Datenträger…",
            "Filtrar interfaz o disco…",
        ),
        ("insights", "Insights", "Aperçu", "Einblicke", "Análisis"),
        ("health", "Health", "Santé", "Zustand", "Salud"),
        ("findings", "Findings", "Constats", "Befunde", "Hallazgos"),
        (
            "no_findings",
            "No findings at current thresholds",
            "Aucun constat aux seuils actuels",
            "Keine Befunde bei aktuellen Schwellen",
            "Sin hallazgos con los umbrales actuales",
        ),
        ("pause", "Pause", "Pause", "Pause", "Pausar"),
        ("paused", "Paused", "En pause", "Pausiert", "En pausa"),
        (
            "alert_sooner",
            "Alert sooner",
            "Alerter plus tôt",
            "Früher warnen",
            "Alertar antes",
        ),
        (
            "alert_later",
            "Alert later",
            "Alerter plus tard",
            "Später warnen",
            "Alertar después",
        ),
        (
            "top_by_user",
            "Top by user",
            "Par utilisateur",
            "Nach Benutzer",
            "Por usuario",
        ),
        (
            "state_census",
            "Process states",
            "États des processus",
            "Prozesszustände",
            "Estados de procesos",
        ),
        ("history", "History", "Historique", "Verlauf", "Historial"),
        (
            "usage_history",
            "App usage history",
            "Historique d'utilisation",
            "App-Nutzungsverlauf",
            "Historial de uso",
        ),
        (
            "search_history",
            "Search recorded apps",
            "Rechercher des apps",
            "Apps suchen",
            "Buscar aplicaciones",
        ),
        (
            "recording",
            "Recording",
            "Enregistrement",
            "Aufzeichnung",
            "Grabando",
        ),
        (
            "record_off",
            "Recording off",
            "Enregistrement arrêté",
            "Aufzeichnung aus",
            "Grabación desactivada",
        ),
        (
            "clear_history",
            "Clear history",
            "Effacer l'historique",
            "Verlauf löschen",
            "Borrar historial",
        ),
        (
            "confirm_clear_history",
            "Confirm clear?",
            "Confirmer l'effacement ?",
            "Löschen bestätigen?",
            "¿Confirmar borrado?",
        ),
        (
            "top_consumers",
            "Top consumers",
            "Plus gros consommateurs",
            "Größte Verbraucher",
            "Mayores consumidores",
        ),
        (
            "no_history",
            "No usage recorded yet",
            "Aucune utilisation enregistrée",
            "Noch keine Nutzung aufgezeichnet",
            "Aún no hay uso registrado",
        ),
    ];
    for (k, en, fr, de, es) in TABLE {
        if *k == key {
            return match locale {
                Locale::En => en,
                Locale::Fr => fr,
                Locale::De => de,
                Locale::Es => es,
            };
        }
    }
    "?"
}

pub const HELP: &str = "\
Crabby Task Manager — CPU, memory and processes on the Crabby UI engine

Usage: crabby-task-manager [--theme light|dark|glass] [--render out.png] [--once]\n                           [--tab processes|performance|resource|startup|insights|history]

  --theme <name>   Start in Light, Dark or Glass (default: glass;
                   env CRABBY_TM_THEME works too)
  --render <path>  Render one frame headlessly to a PNG and exit
                   (env CRABBY_TM_RENDER works too;
                   CRABBY_TM_RENDER_STATE=suspend-confirm|priority-confirm|
                   end-confirm|force-kill-confirm|end-tree-confirm|force-tree-confirm
                   renders the armed
                   confirmation state, arming only; =search renders the
                   filtered process table; =search-no-matches renders
                   its empty result; =sort-memory|sort-name|no-selection
                   render those process-table states;
                   =io-unsupported|io-unreadable|io-sampling renders
                   the Resource Monitor counter states;
                   a11y-focus renders keyboard focus on End task;
                   =startup renders the Startup tab with sample
                   entries and =startup-empty a supported scan with
                   no entries, labelled as sample data in the status line)
  --once           Print a one-shot process + resource table and exit\n  --health         Print the health report (findings at default thresholds)\n                   and exit: 0 = no warning/critical finding,\n                   1 = findings present, 2 = sampler cannot assess\n  --export-insights <path>  Write findings CSV (never overwrites)\n  --history        Print recorded app usage history and exit\n  --export-history <path>  Write usage-history CSV (never overwrites)\n  --tab <name>     Start on Processes, Performance, Resource Monitor,\n                   Startup, Insights or History\n                   (F6 cycles tabs in the window)
  --help           This text

Tree view (on/off and collapsed subtrees, by process name) is
remembered in ~/.config/crabby/task-manager.conf
($XDG_CONFIG_HOME honoured; CRABBY_TM_PREFS=<path> overrides,
empty disables).

In the window: Tab/Shift+Tab move through controls, arrows move
within tab/sort/process groups, Enter/Space activates; type to
search while search is focused, click a column to sort, Up/Down
selects from search, Delete ends the selected task, Shift+Delete
ends its whole process tree with SIGTERM and Ctrl+Shift+Delete
force-kills it with SIGKILL (children first; PID 1, this app and
its ancestors are refused for both), F5 refreshes. Suspend/Resume,
Priority +/-, End/Force kill and End/Force tree all ask first: click once to arm,
again on the same button to confirm (Escape disarms).
CPU % is per-core: 100% is one fully busy core.
";

// ---------- PNG writer (stored zlib blocks, no dependencies) ----------

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(5552) {
        for &x in chunk {
            a += x as u32;
            b += a;
        }
        a %= 65_521;
        b %= 65_521;
    }
    (b << 16) | a
}

fn png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc_data = Vec::with_capacity(4 + data.len());
    crc_data.extend_from_slice(kind);
    crc_data.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_data).to_be_bytes());
}

/// Encode an ARGB framebuffer (`0xAARRGGBB` pixels) as an RGB PNG.
/// Per-row filter choice (None/Sub/Up by signed-byte cost) + a small
/// fixed-Huffman DEFLATE compressor: screenshot-sized output with
/// zero dependencies, readable by every PNG decoder.
pub fn encode_png_argb(pixels: &[u32], width: u32, height: u32) -> Vec<u8> {
    // Absurd dimensions return empty rather than attempting
    // a multi-gigabyte allocation: screenshots are ~1k px,
    // 8192x8192 is generous headroom.
    if width == 0 || height == 0 || width > 8_192 || height > 8_192 {
        return Vec::new();
    }
    let (w, h) = (width as usize, height as usize);
    let stride = w * 3;
    let mut raw = Vec::with_capacity(h * (1 + stride));
    let mut prev = vec![0u8; stride];
    for y in 0..h {
        let mut row = vec![0u8; stride];
        for x in 0..w {
            let px = pixels.get(y * w + x).copied().unwrap_or(0xff00_0000);
            row[x * 3] = ((px >> 16) & 0xff) as u8;
            row[x * 3 + 1] = ((px >> 8) & 0xff) as u8;
            row[x * 3 + 2] = (px & 0xff) as u8;
        }
        // Candidate filters; cost = sum of |signed byte| (standard heuristic).
        let cost = |f: &[u8]| {
            f.iter()
                .map(|b| (*b as i8).unsigned_abs() as u32)
                .sum::<u32>()
        };
        let sub: Vec<u8> = (0..stride)
            .map(|i| row[i].wrapping_sub(if i >= 3 { row[i - 3] } else { 0 }))
            .collect();
        let up: Vec<u8> = (0..stride).map(|i| row[i].wrapping_sub(prev[i])).collect();
        let (kind, data) = [(0u8, &row), (1, &sub), (2, &up)]
            .into_iter()
            .min_by_key(|(_, f)| cost(f))
            .unwrap();
        raw.push(kind);
        raw.extend_from_slice(data);
        prev = row;
    }
    let mut zlib = vec![0x78, 0x9c];
    zlib.extend_from_slice(&deflate_fixed(&raw));
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]); // 8-bit RGB
    png_chunk(&mut png, b"IHDR", &ihdr);
    png_chunk(&mut png, b"IDAT", &zlib);
    png_chunk(&mut png, b"IEND", &[]);
    png
}

// Fixed-Huffman DEFLATE (RFC 1951 §3.2.6) with greedy LZ77 over a
// hash-chain of 3-byte sequences. One block; window 32 KiB.
struct BitWriter {
    out: Vec<u8>,
    acc: u32,
    nbits: u32,
}
impl BitWriter {
    fn bits(&mut self, value: u32, n: u32) {
        self.acc |= value << self.nbits;
        self.nbits += n;
        while self.nbits >= 8 {
            self.out.push((self.acc & 0xff) as u8);
            self.acc >>= 8;
            self.nbits -= 8;
        }
    }
    /// Huffman codes are written most-significant-bit first.
    fn code(&mut self, code: u32, n: u32) {
        self.bits(code.reverse_bits() >> (32 - n), n);
    }
    fn finish(mut self) -> Vec<u8> {
        if self.nbits > 0 {
            self.out.push((self.acc & 0xff) as u8);
        }
        self.out
    }
}

fn lit_code(sym: u16) -> (u32, u32) {
    match sym {
        0..=143 => (0x30 + sym as u32, 8),
        144..=255 => (0x190 + (sym as u32 - 144), 9),
        256..=279 => (sym as u32 - 256, 7),
        _ => (0xc0 + (sym as u32 - 280), 8),
    }
}

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

fn deflate_fixed(data: &[u8]) -> Vec<u8> {
    let mut bw = BitWriter {
        out: Vec::with_capacity(data.len() / 4 + 16),
        acc: 0,
        nbits: 0,
    };
    bw.bits(1, 1); // BFINAL
    bw.bits(0b01, 2); // BTYPE = fixed Huffman

    const HASH_BITS: u32 = 15;
    let hash = |i: usize| -> usize {
        let v = (data[i] as u32) << 16 | (data[i + 1] as u32) << 8 | data[i + 2] as u32;
        ((v.wrapping_mul(0x9e37_79b1)) >> (32 - HASH_BITS)) as usize
    };
    let mut head = vec![usize::MAX; 1 << HASH_BITS];
    let mut prev = vec![usize::MAX; data.len()];

    let mut i = 0;
    while i < data.len() {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        if i + 3 <= data.len() {
            let mut cand = head[hash(i)];
            let mut tries = 0;
            while cand != usize::MAX && i - cand <= 32_768 && tries < 8 {
                let max = (data.len() - i).min(258);
                let mut len = 0;
                while len < max && data[cand + len] == data[i + len] {
                    len += 1;
                }
                if len >= 3 && len > best_len {
                    best_len = len;
                    best_dist = i - cand;
                    if len >= max {
                        break;
                    }
                }
                cand = prev[cand];
                tries += 1;
            }
        }
        if best_len >= 3 {
            // Length symbol.
            let li = (0..29)
                .rev()
                .find(|&k| best_len >= LEN_BASE[k] as usize)
                .unwrap();
            let (code, n) = lit_code(257 + li as u16);
            bw.code(code, n);
            if LEN_EXTRA[li] > 0 {
                bw.bits((best_len - LEN_BASE[li] as usize) as u32, LEN_EXTRA[li]);
            }
            let di = (0..30)
                .rev()
                .find(|&k| best_dist >= DIST_BASE[k] as usize)
                .unwrap();
            bw.code(di as u32, 5);
            if DIST_EXTRA[di] > 0 {
                bw.bits((best_dist - DIST_BASE[di] as usize) as u32, DIST_EXTRA[di]);
            }
            // Index every position we skip so later matches stay good.
            for j in i..(i + best_len).min(data.len().saturating_sub(2)) {
                let hh = hash(j);
                prev[j] = head[hh];
                head[hh] = j;
            }
            i += best_len;
        } else {
            let (code, n) = lit_code(data[i] as u16);
            bw.code(code, n);
            if i + 3 <= data.len() {
                let hh = hash(i);
                prev[i] = head[hh];
                head[hh] = i;
            }
            i += 1;
        }
    }
    let (code, n) = lit_code(256);
    bw.code(code, n);
    bw.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(pid: u32, name: &str, cpu: f32, rss: u64) -> ProcRow {
        ProcRow {
            proc: ProcInfo {
                pid,
                name: name.into(),
                rss_kb: rss,
                ..Default::default()
            },
            cpu_pct: cpu,
        }
    }

    #[test]
    fn export_csv_quoting_and_unavailable_io() {
        let mut r = row(42, "a,\"b\"\nc", 12.5, 2048);
        r.proc.ppid = 1;
        r.proc.user = " lead".into();
        r.proc.state = 'R';
        r.proc.threads = 3;
        r.proc.ticks = 250; // 2.50 s at CLK_TCK
        r.proc.cmdline = "run --flag=x,y \"quoted\"".into();
        r.proc.io_read_bytes = Some(4096);
        // io_write_bytes stays None: empty field, never 0.
        let csv = export_csv(&[r]);
        assert_eq!(
            csv,
            "pid,ppid,name,user,state,cpu_pct,rss_kb,threads,cpu_time_secs,\
             cmdline,io_read_bytes,io_write_bytes\n\
             42,1,\"a,\"\"b\"\"\nc\",\" lead\",R,12.50,2048,3,2.50,\
             \"run --flag=x,y \"\"quoted\"\"\",4096,\n"
        );
        // Empty input is just the header; a default state
        // (NUL) exports as unknown, and a non-finite CPU% as
        // an empty field rather than "NaN".
        assert_eq!(
            export_csv(&[]),
            "pid,ppid,name,user,state,cpu_pct,rss_kb,threads,cpu_time_secs,\
             cmdline,io_read_bytes,io_write_bytes\n"
        );
        let nan = export_csv(&[row(7, "x", f32::NAN, 0)]);
        assert!(nan.lines().nth(1).unwrap().contains(",?,,0,"), "{nan}");
    }

    #[test]
    fn export_json_escaping_nulls_and_system_block() {
        let mut r = row(42, "a\"b\\c\nd\te\u{1}é", 12.5, 2048);
        r.proc.ppid = 1;
        r.proc.user = "roshan".into();
        r.proc.state = 'S';
        r.proc.threads = 3;
        r.proc.ticks = 250;
        r.proc.cmdline = "run \"x\"".into();
        r.proc.io_write_bytes = Some(8192);
        // io_read_bytes stays None: null, never 0.
        let snap = SystemSnapshot {
            cpu: CpuTimes {
                total: 1000,
                idle: 800,
            },
            cores: vec![CpuTimes::default(), CpuTimes::default()],
            mem: MemInfo {
                total_kb: 8000,
                avail_kb: 6000,
                swap_total_kb: 2000,
                swap_free_kb: 1500,
                ..Default::default()
            },
            load: (1.5, 0.25, 0.0),
            pressure: Pressure {
                cpu_some_avg10: Some(3.25),
                ..Default::default()
            },
            uptime_secs: 3600,
            sampler: SamplerKind::LinuxProc,
            sampler_error: Some("boom \"x\"".into()),
            ..Default::default()
        };
        let json = export_json(&[r], &snap);
        assert!(json.starts_with("{\n  \"system\": {\n"), "{json}");
        assert!(json.ends_with("  ]\n}\n"), "{json}");
        assert!(
            json.contains("\"sampler\": \"Linux /proc sampler\""),
            "{json}"
        );
        assert!(
            json.contains("\"sampler_error\": \"boom \\\"x\\\"\""),
            "{json}"
        );
        assert!(json.contains("\"uptime_secs\": 3600"), "{json}");
        assert!(
            json.contains("\"load_average\": [1.50, 0.25, 0.00]"),
            "{json}"
        );
        assert!(json.contains("\"used_kb\": 2000"), "{json}");
        assert!(json.contains("\"swap_used_kb\": 500"), "{json}");
        assert!(json.contains("\"core_count\": 2"), "{json}");
        assert!(
            json.contains(
                "\"pressure_some_avg10\": {\"cpu\": 3.25, \"memory\": null, \"io\": null}"
            ),
            "{json}"
        );
        assert!(json.contains("\"process_count\": 1"), "{json}");
        assert!(
            json.contains("\"name\": \"a\\\"b\\\\c\\nd\\te\\u0001é\""),
            "{json}"
        );
        assert!(json.contains("\"cpu_pct\": 12.50"), "{json}");
        assert!(json.contains("\"cpu_time_secs\": 2.50"), "{json}");
        assert!(json.contains("\"io_read_bytes\": null"), "{json}");
        assert!(json.contains("\"io_write_bytes\": 8192"), "{json}");
        // No invented timestamp, and non-finite numbers are
        // null (bare NaN would be invalid JSON).
        assert!(!json.contains("timestamp"), "{json}");
        let nan = export_json(&[row(7, "x", f32::INFINITY, 0)], &SystemSnapshot::default());
        assert!(nan.contains("\"cpu_pct\": null"), "{nan}");
        assert!(!nan.contains("inf"), "{nan}");
        // Empty rows: an empty array, a zero count, and a
        // null (absent) sampler error.
        let empty = export_json(&[], &SystemSnapshot::default());
        assert!(empty.contains("\"processes\": []"), "{empty}");
        assert!(empty.contains("\"process_count\": 0"), "{empty}");
        assert!(empty.contains("\"sampler_error\": null"), "{empty}");
    }

    #[test]
    fn history_stats_skips_non_finite_samples() {
        assert!(history_stats(&[f32::NAN, f32::INFINITY]).is_none());
        let st = history_stats(&[10.0, f32::NAN, 30.0]).unwrap();
        assert_eq!(st.count, 2);
        assert_eq!(st.avg, 20.0);
        assert_eq!((st.min, st.peak), (10.0, 30.0));
    }

    #[test]
    fn tree_prefs_unknown_keys_survive_round_trip() {
        let parsed = parse_tree_prefs("tree_mode=true\nfuture_setting=on\nother=x=y\n");
        assert_eq!(parsed.unknown_lines, vec!["future_setting=on", "other=x=y"]);
        let text = serialize_tree_prefs(&parsed);
        assert!(text.contains("future_setting=on\n"), "{text}");
        assert_eq!(parse_tree_prefs(&text), parsed);
    }

    #[test]
    fn export_csv_neutralises_spreadsheet_formulas() {
        let row = ProcRow {
            proc: ProcInfo {
                pid: 7,
                name: "=cmd|' /C calc'!A0".into(),
                cmdline: "@SUM(1+1)".into(),
                ..Default::default()
            },
            cpu_pct: 1.0,
        };
        let csv = export_csv(&[row]);
        assert!(csv.contains("'=cmd"), "{csv}");
        assert!(csv.contains("'@SUM(1+1)"), "{csv}");
    }

    #[test]
    fn tree_prefs_sort_descending_tab_extension() {
        // Round-trip with every new field set.
        let prefs = TreePrefs {
            tree_mode: true,
            sort: Some(SortKey::CpuTime),
            descending: Some(false),
            tab: Some(TabChoice::Startup),
            ..Default::default()
        };
        let text = serialize_tree_prefs(&prefs);
        assert!(text.contains("sort=cpu_time\n"), "{text}");
        assert!(text.contains("descending=false\n"), "{text}");
        assert!(text.contains("tab=startup\n"), "{text}");
        assert_eq!(parse_tree_prefs(&text), prefs);
        // Old files (no new keys) parse exactly as before,
        // and prefs without the new fields serialize
        // byte-identically to the old format.
        let old = parse_tree_prefs("# hi\ntree_mode=true\ncollapsed=bash\n");
        assert_eq!((old.sort, old.descending, old.tab), (None, None, None));
        assert_eq!(
            serialize_tree_prefs(&TreePrefs::default()),
            "# Crabby Task Manager tree-view preferences\ntree_mode=false\n"
        );
        // Lenient: case/aliases/whitespace accepted, junk
        // ignored rather than guessed, later valid lines win.
        let parsed = parse_tree_prefs("sort=MEM\nsort=banana\ndescending=YES\ntab= perf \n");
        assert_eq!(parsed.sort, Some(SortKey::Memory));
        assert_eq!(parsed.descending, Some(true));
        assert_eq!(parsed.tab, Some(TabChoice::Performance));
        let junk = parse_tree_prefs("sort=\ndescending=maybe\ntab=nope\n");
        assert_eq!((junk.sort, junk.descending, junk.tab), (None, None, None));
        // name()/parse() round-trip for every variant.
        for key in [
            SortKey::Cpu,
            SortKey::Memory,
            SortKey::Name,
            SortKey::Pid,
            SortKey::Threads,
            SortKey::CpuTime,
        ] {
            assert_eq!(SortKey::parse(key.name()), Some(key));
        }
        assert_eq!(SortKey::parse("cpu-time"), Some(SortKey::CpuTime));
        assert_eq!(SortKey::parse("rss"), Some(SortKey::Memory));
        assert_eq!(SortKey::parse("banana"), None);
        for tab in [
            TabChoice::Processes,
            TabChoice::Performance,
            TabChoice::Resource,
            TabChoice::Startup,
        ] {
            assert_eq!(TabChoice::parse(tab.name()), Some(tab));
        }
    }

    #[test]
    fn locale_from_env_precedence() {
        let env = |pairs: &[(&str, &str)]| {
            let pairs: Vec<(String, String)> = pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(name, _)| name == k)
                    .map(|(_, v)| v.clone())
            }
        };
        // Nothing set, and C/POSIX, are English.
        assert_eq!(locale_from_env(env(&[])), Locale::En);
        assert_eq!(locale_from_env(env(&[("LANG", "C")])), Locale::En);
        assert_eq!(locale_from_env(env(&[("LANG", "POSIX")])), Locale::En);
        assert_eq!(locale_from_env(env(&[("LANG", "C.UTF-8")])), Locale::En);
        // Territory/encoding/modifier are stripped.
        assert_eq!(locale_from_env(env(&[("LANG", "fr_CA.UTF-8")])), Locale::Fr);
        assert_eq!(locale_from_env(env(&[("LANG", "de_DE@euro")])), Locale::De);
        assert_eq!(locale_from_env(env(&[("LANG", "es-ES")])), Locale::Es);
        assert_eq!(locale_from_env(env(&[("LANG", "en_GB")])), Locale::En);
        // Unsupported language falls back to English.
        assert_eq!(locale_from_env(env(&[("LANG", "ja_JP.UTF-8")])), Locale::En);
        // Precedence: LC_ALL > LANGUAGE > LC_MESSAGES > LANG.
        assert_eq!(
            locale_from_env(env(&[
                ("LC_ALL", "de_DE"),
                ("LANGUAGE", "fr"),
                ("LC_MESSAGES", "es"),
                ("LANG", "fr"),
            ])),
            Locale::De
        );
        // LC_ALL decides outright: unsupported there does
        // not fall through to LANGUAGE.
        assert_eq!(
            locale_from_env(env(&[("LC_ALL", "ja_JP"), ("LANGUAGE", "fr")])),
            Locale::En
        );
        assert_eq!(
            locale_from_env(env(&[
                ("LANGUAGE", "ja:es_MX:fr"),
                ("LC_MESSAGES", "de"),
                ("LANG", "de"),
            ])),
            Locale::Es
        );
        // A LANGUAGE list with no supported entry falls
        // through to LC_MESSAGES/LANG.
        assert_eq!(
            locale_from_env(env(&[("LANGUAGE", "ja:pt"), ("LANG", "fr_FR")])),
            Locale::Fr
        );
        assert_eq!(
            locale_from_env(env(&[("LC_MESSAGES", "de"), ("LANG", "fr")])),
            Locale::De
        );
        // Empty values count as unset.
        assert_eq!(
            locale_from_env(env(&[("LC_ALL", ""), ("LANGUAGE", " "), ("LANG", "fr")])),
            Locale::Fr
        );
    }

    #[test]
    fn tr_translations_and_unknown_key() {
        let keys = [
            "processes",
            "performance",
            "resource",
            "startup",
            "search",
            "end_task",
            "force_kill",
            "suspend",
            "resume",
            "priority",
            "tree",
            "details",
            "export",
            "name",
            "pid",
            "cpu",
            "memory",
            "threads",
            "cpu_time",
            "user",
            "state",
            "refresh",
            "refreshed",
            "end_tree",
            "force_tree",
            "confirm_end_task",
            "confirm_force_kill",
            "confirm_tree",
            "confirm_force_tree",
            "confirm_suspend",
            "confirm_resume",
            "priority_up",
            "priority_down",
            "confirm_priority_up",
            "confirm_priority_down",
            "search_processes",
            "search_startup",
            "filter_resources",
            "tree_on",
            "flat_view",
            "select_process_first",
            "select_startup_first",
            "select_process",
            "status",
            "source",
            "command",
            "enable",
            "disable",
            "enable_disable",
            "no_startup_match",
            "search_hint",
            "filter_hint",
        ];
        // Every key is translated (never the unknown-key
        // marker, never empty) in every locale.
        for locale in [Locale::En, Locale::Fr, Locale::De, Locale::Es] {
            for key in keys {
                let text = tr(locale, key);
                assert!(!text.is_empty() && text != "?", "{locale:?} {key}");
            }
        }
        // Spot-check real translations, incl. ones that
        // legitimately match English (PID everywhere).
        assert_eq!(tr(Locale::En, "end_task"), "End task");
        assert_eq!(tr(Locale::Fr, "end_task"), "Terminer la tâche");
        assert_eq!(tr(Locale::De, "memory"), "Speicher");
        assert_eq!(tr(Locale::Es, "startup"), "Inicio");
        assert_eq!(tr(Locale::Fr, "processes"), "Processus");
        assert_eq!(tr(Locale::De, "pid"), "PID");
        assert_eq!(tr(Locale::Fr, "refresh"), "Actualiser");
        assert_eq!(tr(Locale::Es, "enable"), "Activar");
        // Unknown keys are a visible "?", documented on tr.
        assert_eq!(tr(Locale::Fr, "no_such_key"), "?");
        assert_eq!(Locale::default(), Locale::En);
        assert_eq!(Locale::Fr.code(), "fr");
    }

    #[test]
    fn prefs_thresholds_refresh_paused_round_trip() {
        let prefs = TreePrefs {
            thresholds: Some(AlertThresholds {
                cpu_pct: 80.0,
                mem_pct: 85.0,
                swap_pct: 40.0,
                load_per_core: 1.5,
                proc_cpu_pct: 120.0,
                proc_mem_pct: 20.0,
            }),
            refresh_secs: Some(5),
            paused: Some(true),
            tab: Some(TabChoice::Insights),
            ..Default::default()
        };
        let text = serialize_tree_prefs(&prefs);
        assert!(text.contains("tab=insights\n"), "{text}");
        assert!(text.contains("refresh_secs=5\n"), "{text}");
        assert_eq!(parse_tree_prefs(&text), prefs);
        // Junk intervals/thresholds are ignored or sanitized,
        // never guessed; defaults serialize without new lines.
        let parsed = parse_tree_prefs(
            "refresh_secs=0\nrefresh_secs=99\nalert_cpu_pct=banana\npaused=maybe\n",
        );
        assert_eq!(parsed.refresh_secs, None);
        assert_eq!(parsed.thresholds, None);
        assert_eq!(parsed.paused, None);
        let clamped = parse_tree_prefs("alert_cpu_pct=500\n");
        assert_eq!(clamped.thresholds.unwrap().cpu_pct, 100.0);
        assert_eq!(TabChoice::parse("health"), Some(TabChoice::Insights));
        assert_eq!(tr(Locale::Fr, "insights"), "Aperçu");
        assert_eq!(tr(Locale::De, "paused"), "Pausiert");
    }

    #[test]
    fn tree_prefs_parse_serialize_and_path() {
        // Round-trip, including a name containing '='.
        let prefs = TreePrefs {
            tree_mode: true,
            collapsed_names: ["bash".to_string(), "weird=name".to_string()]
                .into_iter()
                .collect(),
            collapsed_unseen: [("weird=name".to_string(), 7)].into_iter().collect(),
            ..Default::default()
        };
        assert_eq!(parse_tree_prefs(&serialize_tree_prefs(&prefs)), prefs);
        // Lenient: comments, junk, unknown keys, bad values
        // are ignored; what parses still loads.
        let parsed = parse_tree_prefs(
            "# hi\ntree_mode=yes\ncollapsed=bash\ncollapsed=\nunknown=x\nno-equals\ncollapsed=bash\n",
        );
        assert!(parsed.tree_mode);
        assert_eq!(parsed.collapsed_names.len(), 1);
        // Invalid known values load as defaults but are
        // preserved verbatim, never silently reset on save.
        let banana = parse_tree_prefs("tree_mode=banana\n# hand note\ngarbage line\n");
        assert!(!banana.tree_mode);
        assert_eq!(
            banana.unknown_lines,
            vec![
                "tree_mode=banana".to_string(),
                "# hand note".to_string(),
                "garbage line".to_string()
            ]
        );
        let round = parse_tree_prefs(&serialize_tree_prefs(&banana));
        assert_eq!(round.unknown_lines, banana.unknown_lines);
        assert_eq!(parse_tree_prefs(""), TreePrefs::default());
        // Cap: a corrupt file cannot grow state without bound.
        let big: String = (0..1000).map(|i| format!("collapsed=p{i}\n")).collect();
        assert_eq!(
            parse_tree_prefs(&big).collapsed_names.len(),
            MAX_COLLAPSED_NAMES
        );
        // Path resolution: override wins, empty disables,
        // XDG must be absolute, HOME fallback, else None.
        let env = |pairs: &[(&str, &str)]| {
            let pairs: Vec<(String, String)> = pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(name, _)| name == k)
                    .map(|(_, v)| v.clone())
            }
        };
        assert_eq!(
            tree_prefs_path_from_env(env(&[("CRABBY_TM_PREFS", "/tmp/x.conf")])),
            Some(std::path::PathBuf::from("/tmp/x.conf"))
        );
        assert_eq!(
            tree_prefs_path_from_env(env(&[("CRABBY_TM_PREFS", "")])),
            None
        );
        // Host-absolute roots: `/home/u` is not absolute on
        // Windows (no drive), so it is rightly refused there.
        #[cfg(windows)]
        let (cfg_home, home) = (r"C:\Users\u\.cfg", r"C:\Users\u");
        #[cfg(not(windows))]
        let (cfg_home, home) = ("/home/u/.cfg", "/home/u");
        assert_eq!(
            tree_prefs_path_from_env(env(&[("XDG_CONFIG_HOME", cfg_home)])),
            Some(
                std::path::PathBuf::from(cfg_home)
                    .join("crabby")
                    .join("task-manager.conf")
            )
        );
        assert_eq!(
            tree_prefs_path_from_env(env(&[("XDG_CONFIG_HOME", "relative"), ("HOME", home)])),
            Some(
                std::path::PathBuf::from(home)
                    .join(".config")
                    .join("crabby")
                    .join("task-manager.conf")
            )
        );
        // Windows: APPDATA is the config root when XDG/HOME
        // are absent (the default there).
        #[cfg(windows)]
        assert_eq!(
            tree_prefs_path_from_env(env(&[("APPDATA", r"C:\Users\u\AppData\Roaming")])),
            Some(
                std::path::PathBuf::from(r"C:\Users\u\AppData\Roaming")
                    .join("crabby")
                    .join("task-manager.conf")
            )
        );
        assert_eq!(tree_prefs_path_from_env(env(&[])), None);
        // Missing file is defaults, not an error.
        assert_eq!(
            load_tree_prefs(std::path::Path::new("/nonexistent-dir-xyz/tm.conf")),
            TreePrefs::default()
        );
    }

    #[test]
    fn tree_prefs_save_atomic_and_corrupt_no_clobber() {
        let dir =
            std::env::temp_dir().join(format!("crabby-tm-prefs-hardening-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("task-manager.conf");
        let prefs = TreePrefs {
            tree_mode: true,
            ..Default::default()
        };
        // New file: written atomically, owner-only on Unix.
        save_tree_prefs(&path, &prefs).unwrap();
        assert_eq!(load_tree_prefs(&path), prefs);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            // Existing regular file's mode is preserved.
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            save_tree_prefs(&path, &TreePrefs::default()).unwrap();
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o644);
        }
        // Corrupt (non-UTF-8): load is defaults, save refuses
        // and the original bytes survive.
        std::fs::write(&path, [0xff, 0xfe, 0x00, 0x01]).unwrap();
        assert_eq!(load_tree_prefs(&path), TreePrefs::default());
        let err = save_tree_prefs(&path, &prefs).unwrap_err();
        assert!(err.contains("not overwriting"), "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), [0xff, 0xfe, 0x00, 0x01]);
        // Oversized: same refusal, byte-identical.
        let big = vec![b'x'; (MAX_TREE_PREFS_BYTES + 1) as usize];
        std::fs::write(&path, &big).unwrap();
        assert_eq!(load_tree_prefs(&path), TreePrefs::default());
        assert!(save_tree_prefs(&path, &prefs).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), big);
        #[cfg(unix)]
        {
            // Planted predictable-temp symlink is never followed.
            std::fs::remove_file(&path).unwrap();
            let victim = dir.join("victim.txt");
            std::fs::write(&victim, "keep me\n").unwrap();
            let planted = dir.join(format!(
                ".task-manager.conf.crabby-tmp-{}",
                std::process::id()
            ));
            std::os::unix::fs::symlink(&victim, &planted).unwrap();
            save_tree_prefs(&path, &prefs).unwrap();
            assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep me\n");
            assert_eq!(load_tree_prefs(&path), prefs);
            // Symlink at the prefs path itself: replaced, target
            // untouched.
            std::fs::remove_file(&path).unwrap();
            std::os::unix::fs::symlink(&victim, &path).unwrap();
            save_tree_prefs(&path, &TreePrefs::default()).unwrap();
            assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep me\n");
            assert!(!path.symlink_metadata().unwrap().file_type().is_symlink());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stat_parse_spaces_parens_and_fields() {
        // pid (comm) state ppid pgrp session tty tpgid flags minflt
        // cminflt majflt cmajflt utime stime cutime cstime priority
        // nice num_threads itrealvalue starttime vsize rss
        let stat = "4242 (my (odd) proc) R 100 4242 4242 0 -1 4194304 \
                    10 0 0 0 150 50 0 0 20 0 7 0 9999 104857600 2500";
        let mut p = parse_stat(stat).unwrap();
        assert_eq!(p.pid, 4242);
        assert_eq!(p.ppid, 100);
        assert_eq!(p.name, "my (odd) proc");
        assert_eq!(p.state, 'R');
        assert_eq!(p.ticks, 200);
        assert_eq!(p.threads, 7);
        assert_eq!(p.vsize_kb, 102_400);
        apply_status(
            &mut p,
            "Name:\tx\nUid:\t1000\t1000\t1000\t1000\nVmRSS:\t 20480 kB\nVmSwap:\t 512 kB\nThreads:\t9\n",
        );
        assert_eq!(
            (p.uid, p.rss_kb, p.swap_kb, p.threads),
            (1000, 20_480, 512, 9)
        );
        assert_eq!(p.state_label(), "Running");
        assert_eq!(human_cpu_time(p.cpu_time_secs()), "0:02");
        assert!(parse_stat("garbage").is_none());
    }

    #[test]
    fn cmdline_and_passwd() {
        assert_eq!(
            parse_cmdline(b"firefox\0--new-window\0", "firefox"),
            "firefox --new-window"
        );
        assert_eq!(parse_cmdline(b"", "kthreadd"), "[kthreadd]");
        let users = parse_passwd(
            "root:x:0:0:root:/root:/bin/bash\nroshan:x:1000:1000::/home/roshan:/bin/sh\nbad line\n",
        );
        assert_eq!(users.get(&1000).map(String::as_str), Some("roshan"));
        assert_eq!(users.get(&0).map(String::as_str), Some("root"));
    }

    #[test]
    fn proc_stat_and_busy_pct() {
        let (total, cores) = parse_proc_stat(
            "cpu  100 0 100 800 0 0 0 0 50 0\ncpu0 60 0 40 400 0 0 0 0 0 0\ncpu1 40 0 60 400 0 0 0 0 0 0\nintr 123\n",
        );
        assert_eq!(
            total,
            CpuTimes {
                total: 1000,
                idle: 800
            }
        );
        assert_eq!(cores.len(), 2);
        // +200 total ticks, +100 idle => 50% busy.
        let cur = CpuTimes {
            total: 1200,
            idle: 900,
        };
        assert_eq!(CpuTimes::busy_pct(total, cur), 50.0);
        assert_eq!(CpuTimes::busy_pct(total, total), 0.0);
    }

    #[test]
    fn meminfo_math() {
        let m = parse_meminfo(
            "MemTotal: 8000000 kB\nMemFree: 100000 kB\nMemAvailable: 6000000 kB\nCached: 500000 kB\nSwapTotal: 2000000 kB\nSwapFree: 1500000 kB\n",
        );
        assert_eq!(m.used_kb(), 2_000_000);
        assert_eq!(m.used_pct(), 25.0);
        assert_eq!(m.swap_used_kb(), 500_000);
        assert_eq!(m.swap_used_pct(), 25.0);
        assert_eq!(MemInfo::default().used_pct(), 0.0);
    }

    #[test]
    fn collapsed_names_age_and_prune_when_stale() {
        let names = |v: &[&str]| v.iter().map(|s| s.to_string()).collect();
        let mut prefs = TreePrefs {
            tree_mode: true,
            collapsed_names: names(&["daemon", "gone", "shell"]),
            collapsed_unseen: [("gone".to_string(), MAX_COLLAPSED_UNSEEN_LAUNCHES)]
                .into_iter()
                .collect(),
            ..Default::default()
        };
        // Present names reset, absent names age by one, and a
        // name crossing the threshold is pruned and reported.
        let pruned = age_collapsed_names(&mut prefs, &names(&["daemon", "shell"]));
        assert_eq!(pruned, vec!["gone".to_string()]);
        assert_eq!(prefs.collapsed_names, names(&["daemon", "shell"]));
        assert!(prefs.collapsed_unseen.is_empty());
        // Absent but under the threshold: retained and aged.
        let pruned = age_collapsed_names(&mut prefs, &names(&["shell"]));
        assert!(pruned.is_empty());
        assert_eq!(prefs.collapsed_unseen.get("daemon"), Some(&1));
        // Seeing it again resets the count without pruning.
        age_collapsed_names(&mut prefs, &names(&["daemon", "shell"]));
        assert!(prefs.collapsed_unseen.is_empty());
        // Junk unseen lines are ignored; counts for names
        // that are not collapsed are dropped; over-large
        // counts clamp so the next absent launch prunes.
        let parsed = parse_tree_prefs(
            "collapsed=a\ncollapsed_unseen=999\ta\ncollapsed_unseen=x\tb\n\
             collapsed_unseen=3\tnot-collapsed\ncollapsed_unseen=0\ta\n",
        );
        assert_eq!(
            parsed.collapsed_unseen.get("a"),
            Some(&(MAX_COLLAPSED_UNSEEN_LAUNCHES + 1))
        );
        assert_eq!(parsed.collapsed_unseen.len(), 1);
    }

    #[test]
    fn tracker_cpu_deltas_and_history_cap() {
        let mut snap = SystemSnapshot {
            cpu: CpuTimes {
                total: 1000,
                idle: 800,
            },
            cores: vec![CpuTimes {
                total: 500,
                idle: 400,
            }],
            mem: MemInfo {
                total_kb: 1000,
                avail_kb: 500,
                ..Default::default()
            },
            procs: vec![ProcInfo {
                pid: 7,
                name: "busy".into(),
                ticks: 100,
                threads: 2,
                ..Default::default()
            }],
            ..Default::default()
        };
        let mut t = Tracker::new();
        let rows = t.update(&snap, 1.0);
        assert_eq!(rows[0].cpu_pct, 0.0, "first sample has no delta");
        // 1s later: process burned 50 ticks = 0.5s CPU => 50% of a core;
        // system +200 total / +100 idle => 50% busy.
        snap.cpu = CpuTimes {
            total: 1200,
            idle: 900,
        };
        snap.cores = vec![CpuTimes {
            total: 600,
            idle: 450,
        }];
        snap.procs[0].ticks = 150;
        let rows = t.update(&snap, 1.0);
        assert_eq!(rows[0].cpu_pct, 50.0);
        assert_eq!(t.cpu_pct, 50.0);
        assert_eq!(t.core_pct, vec![50.0]);
        for _ in 0..100 {
            t.update(&snap, 1.0);
        }
        assert_eq!(t.cpu_history.len(), HISTORY_LEN);
        assert_eq!(snap.thread_count(), 2);
        // Per-core history is capped and aligned; long
        // history holds one averaged point per bucket
        // (102 samples -> 10 full buckets).
        assert_eq!(t.core_history.len(), 1);
        assert_eq!(t.core_history[0].len(), HISTORY_LEN);
        assert_eq!(t.cpu_long_history.len(), 10);
        assert_eq!(t.mem_long_history.len(), 10);
        assert!(t.mem_long_history.iter().all(|v| *v == 50.0));
        // Core count change: new core starts its own
        // history, vanished cores are dropped.
        snap.cores.push(CpuTimes {
            total: 600,
            idle: 450,
        });
        t.update(&snap, 1.0);
        assert_eq!(t.core_history.len(), 2);
        assert_eq!(t.core_history[1].len(), 1);
        snap.cores.clear();
        t.update(&snap, 1.0);
        assert!(t.core_history.is_empty());
    }

    #[test]
    fn history_stats_empty_and_window() {
        assert_eq!(history_stats(&[]), None);
        let stats = history_stats(&[10.0, 30.0, 20.0]).unwrap();
        assert_eq!(
            (stats.min, stats.avg, stats.peak, stats.count),
            (10.0, 20.0, 30.0, 3)
        );
        // Out-of-range samples clamp like the graphs do.
        assert_eq!(history_stats(&[250.0]).unwrap().peak, 100.0);
    }

    #[test]
    fn sort_and_filter() {
        let mut rows = vec![
            row(3, "beta", 5.0, 100),
            row(1, "Alpha", 50.0, 10),
            row(2, "gamma", 50.0, 999),
        ];
        sort_rows(&mut rows, SortKey::Cpu, true);
        assert_eq!(
            rows.iter().map(|r| r.proc.pid).collect::<Vec<_>>(),
            vec![2, 1, 3]
        );
        sort_rows(&mut rows, SortKey::Name, false);
        assert_eq!(rows[0].proc.name, "Alpha");
        sort_rows(&mut rows, SortKey::Memory, true);
        assert_eq!(rows[0].proc.pid, 2);
        rows[0].proc.cmdline = "/usr/bin/gamma --serve".into();
        rows[0].proc.user = "roshan".into();
        assert_eq!(filter_rows(&rows, "SERVE").len(), 1);
        assert_eq!(filter_rows(&rows, "roshan").len(), 1);
        assert_eq!(filter_rows(&rows, "2").len(), 1);
        assert_eq!(filter_rows(&rows, "").len(), 3);
        assert_eq!(filter_rows(&rows, "zzz").len(), 0);
    }

    #[test]
    fn tree_and_priority_helpers() {
        let row = |pid: u32, ppid: u32| ProcRow {
            proc: ProcInfo {
                pid,
                ppid,
                ..Default::default()
            },
            cpu_pct: 0.0,
        };
        let rows = vec![
            row(1, 0),
            row(10, 1),
            row(11, 10),
            row(12, 10),
            row(13, 11),
            row(20, 1),
        ];
        assert_eq!(children_of(&rows, 10).len(), 2);
        assert_eq!(descendant_count(&rows, 10), 3);
        assert_eq!(descendant_count(&rows, 1), 5);
        assert_eq!(descendant_count(&rows, 99), 0);
        // ppid cycle cannot hang.
        let cyclic = vec![row(1, 2), row(2, 1)];
        assert_eq!(descendant_count(&cyclic, 1), 1);
        // Flattened tree: depth, sibling input order, collapse.
        let flat = tree_rows(&rows, &std::collections::HashSet::new());
        assert_eq!(
            flat.iter()
                .map(|t| (t.row.proc.pid, t.depth))
                .collect::<Vec<_>>(),
            vec![(1, 0), (10, 1), (11, 2), (13, 3), (12, 2), (20, 1)]
        );
        assert_eq!(flat[1].child_count, 2);
        assert!(flat[1].expanded);
        let collapsed: std::collections::HashSet<u32> = [10].into_iter().collect();
        let flat = tree_rows(&rows, &collapsed);
        assert_eq!(
            flat.iter().map(|t| t.row.proc.pid).collect::<Vec<_>>(),
            vec![1, 10, 20]
        );
        assert!(!flat[1].expanded);
        // Orphans (absent parent), self-parent and ppid=0 are roots;
        // cycle members are emitted once, as extra roots.
        let odd = vec![
            row(5, 99),
            row(6, 5),
            row(7, 7),
            row(8, 0),
            row(9, 10),
            row(10, 9),
            row(11, 9),
        ];
        let flat = tree_rows(&odd, &std::collections::HashSet::new());
        assert_eq!(
            flat.iter()
                .map(|t| (t.row.proc.pid, t.depth))
                .collect::<Vec<_>>(),
            vec![(5, 0), (6, 1), (7, 0), (8, 0), (9, 0), (10, 1), (11, 1)]
        );
        // Sibling order follows the input sort, children stay
        // under their parent even when the parent sorts last.
        let mut sorted = rows.clone();
        sort_rows(&mut sorted, SortKey::Pid, true);
        let flat = tree_rows(&sorted, &std::collections::HashSet::new());
        assert_eq!(
            flat.iter().map(|t| t.row.proc.pid).collect::<Vec<_>>(),
            vec![1, 20, 10, 12, 11, 13]
        );
        assert_eq!(priority_label(-20), "Realtime-ish");
        assert_eq!(priority_label(-5), "High");
        assert_eq!(priority_label(0), "Normal");
        assert_eq!(priority_label(10), "Low");
        assert_eq!(priority_label(19), "Idle");
    }

    #[test]
    fn kill_guard_refuses_system_and_self() {
        assert!(kill_guard(0, 99).is_err());
        assert!(kill_guard(1, 99).is_err());
        assert!(kill_guard(99, 99).is_err());
        assert!(kill_guard(4242, 99).is_ok());
        // End-to-end: SIGTERM a real `sleep` child and reap it.
        #[cfg(unix)]
        {
            let mut child = std::process::Command::new("sleep")
                .arg("30")
                .spawn()
                .expect("spawn sleep");
            let pid = child.id();
            let msg = kill_process(pid, KillSignal::Term).expect("kill sleep");
            assert!(msg.contains("SIGTERM"));
            let status = child.wait().expect("wait");
            assert!(!status.success());
        }
    }

    #[test]
    fn end_tree_plan_order_safety_and_partial_failure() {
        let row = |pid: u32, ppid: u32, name: &str| ProcRow {
            proc: ProcInfo {
                pid,
                ppid,
                name: name.into(),
                ..Default::default()
            },
            cpu_pct: 0.0,
        };
        // 1 -> 10 -> {11 -> 13, 12}; 20 sibling; self=99 under 20.
        let rows = vec![
            row(1, 0, "init"),
            row(10, 1, "shell"),
            row(11, 10, "editor"),
            row(13, 11, "lsp"),
            row(12, 10, "compiler"),
            row(20, 1, "daemon"),
            row(99, 20, "crabby-task-manager"),
        ];
        assert_eq!(ancestors_of(&rows, 99), vec![20, 1]);
        // Children-first post-order, root last.
        let plan = end_tree_plan(&rows, 10, 99).unwrap();
        assert_eq!(
            plan.targets.iter().map(|(p, _)| *p).collect::<Vec<_>>(),
            vec![13, 11, 12, 10]
        );
        assert_eq!(plan.descendant_count(), 3);
        assert_eq!(plan.descendant_names(6), "lsp, editor, compiler");
        assert_eq!(plan.descendant_names(2), "lsp, editor, +1 more");
        // Safety refusals: PID 1, self, ancestor of self, absent.
        assert!(end_tree_plan(&rows, 1, 99).is_err());
        assert!(end_tree_plan(&rows, 0, 99).is_err());
        assert!(end_tree_plan(&rows, 99, 99).is_err());
        let err = end_tree_plan(&rows, 20, 99).unwrap_err();
        assert!(err.contains("ancestor"), "{err}");
        assert!(end_tree_plan(&rows, 777, 99).is_err());
        // Corrupt cycle containing self is refused, never hangs.
        let cyclic = vec![row(30, 31, "a"), row(31, 30, "b"), row(99, 30, "self")];
        assert!(end_tree_plan(&cyclic, 30, 99).is_err());
        let cyclic = vec![row(30, 31, "a"), row(31, 30, "b")];
        let plan = end_tree_plan(&cyclic, 30, 99).unwrap();
        assert_eq!(plan.targets.len(), 2);
        // Mocked kill: order recorded, one failure does not stop
        // the walk, report is honestly partial. No real process
        // is signalled.
        let mut calls: Vec<(u32, KillSignal)> = Vec::new();
        let report =
            end_process_tree_with(&rows, 10, 99, KillSignal::Term, &mut |identity, sig| {
                let pid = identity.pid;
                calls.push((pid, sig));
                if pid == 11 {
                    Err("permission denied".into())
                } else {
                    Ok(format!("Sent SIGTERM to pid {pid}"))
                }
            })
            .unwrap();
        assert_eq!(
            calls,
            vec![
                (13, KillSignal::Term),
                (11, KillSignal::Term),
                (12, KillSignal::Term),
                (10, KillSignal::Term)
            ]
        );
        assert_eq!(report.ended, vec![13, 12, 10]);
        assert_eq!(report.failed.len(), 1);
        assert_eq!(report.failed[0].0, 11);
        let summary = report.summary();
        assert!(summary.contains("partial: 3/4"), "{summary}");
        assert!(summary.contains("editor (pid 11)"), "{summary}");
        // All-success summary; leaf root is a 1-process tree.
        let report = end_process_tree_with(&rows, 13, 99, KillSignal::Term, &mut |identity, _| {
            Ok(format!("ok {}", identity.pid))
        })
        .unwrap();
        assert_eq!(report.ended, vec![13]);
        assert!(report.summary().contains("1 process with SIGTERM"));
        // Refused plan never calls kill.
        let mut called = false;
        assert!(
            end_process_tree_with(&rows, 20, 99, KillSignal::Term, &mut |_, _| {
                called = true;
                Ok(String::new())
            })
            .is_err()
        );
        assert!(!called);
    }

    #[test]
    fn formatting_and_args() {
        assert_eq!(human_kb(0), "0");
        assert_eq!(human_kb(512), "512 KiB");
        assert_eq!(human_kb(2048), "2 MiB");
        assert_eq!(human_kb(1_572_864), "1.5 GiB");
        // Rounding promotion + TiB/PiB (chief1641 lane5):
        // never "1024 MiB" or "2048.0 GiB".
        assert_eq!(human_kb(1_048_575), "1.0 GiB");
        assert_eq!(human_kb(2_147_483_648), "2.0 TiB");
        assert_eq!(human_kb(1_099_511_627_776), "1.0 PiB");
        assert_eq!(human_bytes(0), "0 B");
        assert_eq!(human_bytes(1535), "1.5 KiB");
        assert_eq!(human_bytes(1_048_575), "1.0 MiB");
        assert_eq!(human_bytes(1_073_741_824), "1.0 GiB");
        assert_eq!(human_duration(90_061), "1d 1h");
        assert_eq!(human_duration(3661), "1h 1m");
        assert_eq!(human_cpu_time(3725.0), "1:02:05");
        assert_eq!(parse_loadavg("1.50 0.50 0.25 2/100 42"), (1.5, 0.5, 0.25));

        let a = parse_args(["--theme", "dark", "--once"].into_iter().map(String::from)).unwrap();
        assert_eq!(a.theme, Some(ThemeChoice::Dark));
        assert!(a.once);
        let a = parse_args(["--render=/tmp/x.png"].into_iter().map(String::from)).unwrap();
        assert_eq!(a.render.as_deref(), Some("/tmp/x.png"));
        assert!(parse_args(["--nope"].into_iter().map(String::from)).is_err());
        assert!(parse_args(["--theme", "neon"].into_iter().map(String::from)).is_err());
    }

    #[test]
    fn proc_io_and_pressure_parsers() {
        let io = "rchar: 999999\nwchar: 8888\nsyscr: 10\nsyscw: 5\nread_bytes: 409600\nwrite_bytes: 8192\ncancelled_write_bytes: 0\n";
        assert_eq!(parse_proc_io(io), (Some(409600), Some(8192)));
        assert_eq!(parse_proc_io(""), (None, None));
        assert_eq!(parse_proc_io("read_bytes: junk\n"), (None, None));

        let psi = "some avg10=12.34 avg60=5.00 avg300=1.00 total=123456\nfull avg10=3.00 avg60=1.00 avg300=0.50 total=999\n";
        assert_eq!(parse_pressure_some_avg10(psi), Some(12.34));
        assert_eq!(parse_pressure_some_avg10("full avg10=3.00\n"), None);
        assert_eq!(parse_pressure_some_avg10(""), None);
        let pr = Pressure {
            cpu_some_avg10: Some(12.34),
            memory_some_avg10: None,
            io_some_avg10: Some(40.0),
        };
        assert!(pr.any());
        assert_eq!(pr.worst(), Some(40.0));
        assert!(!Pressure::default().any());
        assert_eq!(Pressure::default().worst(), None);
    }

    #[test]
    fn png_encoder_structure() {
        let png = encode_png_argb(&[0xffff_0000, 0xff00_ff00, 0xff00_00ff, 0xff12_3456], 2, 2);
        assert_eq!(&png[..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
        assert_eq!(&png[12..16], b"IHDR");
        assert!(png.windows(4).any(|w| w == b"IDAT"));
        assert_eq!(&png[png.len() - 8..png.len() - 4], b"IEND");
        // Known CRC32/Adler32 vectors.
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(adler32(b"Wikipedia"), 0x11e6_0398);
        // Flat screenshot-like image compresses hard and round-trips
        // through the engine's own PNG decoder pixel-for-pixel.
        let mut px = vec![0xff16_2c47u32; 400 * 300];
        for (i, p) in px.iter_mut().enumerate() {
            if i % 400 < 8 || (i / 400) % 30 == 0 {
                *p = 0xfff0_6423;
            }
        }
        let big = encode_png_argb(&px, 400, 300);
        assert_eq!(&big[big.len() - 8..big.len() - 4], b"IEND");
        assert!(big.len() < 20_000, "flat png was {} bytes", big.len());
        let decoded = render::decode_image(&big).expect("decode own png");
        assert_eq!((decoded.width, decoded.height), (400, 300));
        assert_eq!(decoded.pixels, px);
        // Noisy image (poorly compressible) also round-trips.
        let mut seed = 0x1234_5678u32;
        let noise: Vec<u32> = (0..128 * 96)
            .map(|_| {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                0xff00_0000 | (seed >> 8)
            })
            .collect();
        let png = encode_png_argb(&noise, 128, 96);
        assert_eq!(render::decode_image(&png).unwrap().pixels, noise);
    }

    #[test]
    fn platform_labels_and_priority_guards() {
        // Status/audit text must name the machinery actually used.
        if cfg!(windows) {
            assert_eq!(KillSignal::Stop.platform_label(), "NtSuspendProcess");
            assert_eq!(KillSignal::Cont.platform_label(), "NtResumeProcess");
        } else {
            assert_eq!(KillSignal::Stop.platform_label(), "SIGSTOP");
            assert_eq!(KillSignal::Cont.platform_label(), "SIGCONT");
        }
        assert_eq!(KillSignal::Term.platform_label(), "SIGTERM");
        // Guards run before any OS call: self, pid 1, bad nice.
        let me = std::process::id();
        assert!(set_priority(me, 0).is_err());
        assert!(set_priority(1, 0).is_err());
        assert!(set_priority(4242, 20).is_err());
        assert!(set_priority(4242, -21).is_err());
        assert!(step_process_priority(me, true).is_err());
        assert!(kill_process(me, KillSignal::Stop).is_err());
        assert!(kill_process(1, KillSignal::Cont).is_err());
        // Nice <-> class mapping is the platform layer's, re-exported.
        assert_eq!(PriorityClass::for_nice(0), PriorityClass::Normal);
        assert_eq!(
            PriorityClass::for_nice(PriorityClass::High.representative_nice()),
            PriorityClass::High
        );
    }

    #[test]
    #[cfg(unix)]
    fn suspend_resume_and_priority_step_on_real_child() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        let pid = child.id();
        // Suspend: state becomes T (stopped) in /proc on Linux.
        let msg = kill_process(pid, KillSignal::Stop).expect("suspend sleep");
        assert!(msg.contains("SIGSTOP"), "{msg}");
        #[cfg(target_os = "linux")]
        {
            // SIGSTOP delivery is asynchronous; poll briefly for
            // the stopped state instead of racing the scheduler.
            let mut state = None;
            for _ in 0..200 {
                let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
                state = stat
                    .rsplit_once(')')
                    .unwrap()
                    .1
                    .split_whitespace()
                    .next()
                    .map(str::to_owned);
                if state.as_deref() == Some("T") {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            assert_eq!(state.as_deref(), Some("T"));
        }
        let msg = kill_process(pid, KillSignal::Cont).expect("resume sleep");
        assert!(msg.contains("SIGCONT"), "{msg}");
        // Priority: preview names current -> target, stepping
        // down (nice +5) is unprivileged for our own child.
        #[cfg(target_os = "linux")]
        {
            let (current, target) = priority_step_preview(pid, false).expect("preview");
            assert!(current.contains("nice"), "{current}");
            assert!(target.contains("nice"), "{target}");
            assert!(process_priority_label(pid).is_some());
            let before = process_nice(pid).expect("child nice");
            let msg = step_process_priority(pid, false).expect("step down");
            assert!(msg.contains("nice"), "{msg}");
            assert_eq!(process_nice(pid), Some((before + 5).clamp(-20, 19)));
        }
        let _ = kill_process(pid, KillSignal::Kill);
        let _ = child.wait();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn live_sample_smoke() {
        let snap = sample_system();
        assert!(snap.mem.total_kb > 0);
        assert!(!snap.cores.is_empty());
        assert!(snap.procs.iter().any(|p| p.pid == std::process::id()));
        let me = snap
            .procs
            .iter()
            .find(|p| p.pid == std::process::id())
            .unwrap();
        assert!(me.rss_kb > 0 && me.threads >= 1 && !me.cmdline.is_empty());
    }

    #[test]
    fn macos_snapshot_conversion() {
        use platform::process_sampler::{
            MacosCpuSample, MacosMemoryStatus, MacosProcessSample, MacosSystemSample,
        };
        let proc =
            |pid, name: &str, status, path: Option<&str>, user: Option<&str>| MacosProcessSample {
                pid,
                ppid: 1,
                uid: 501,
                gid: 20,
                name: name.into(),
                path: path.map(str::to_string),
                user: user.map(str::to_string),
                status,
                nice: 0,
                start_tvsec: 1_700_000_000,
                virtual_bytes: 2 << 30,
                resident_bytes: 128 << 20,
                user_time_ns: 300_000_000,
                system_time_ns: 200_000_000,
                threads: 9,
                running_threads: 2,
                priority: 31,
                open_files: 17,
            };
        let snap = macos_snapshot(MacosSystemSample {
            processes: vec![
                proc(0, "", 3, None, Some("root")),
                proc(
                    4242,
                    "crabby-task-manager",
                    2,
                    Some("/Applications/Crabby.app/Contents/MacOS/crabby-task-manager"),
                    Some("roshan"),
                ),
                proc(777, "frozen", 4, None, None),
                proc(888, "gone", 5, None, None),
            ],
            cores: vec![
                MacosCpuSample {
                    user_ticks: 100,
                    system_ticks: 50,
                    idle_ticks: 800,
                    nice_ticks: 10,
                },
                MacosCpuSample {
                    user_ticks: 90,
                    system_ticks: 10,
                    idle_ticks: 900,
                    nice_ticks: 0,
                },
            ],
            memory: Some(MacosMemoryStatus {
                total_bytes: 16 << 30,
                avail_bytes: 8 << 30,
                free_bytes: 1 << 30,
                cached_bytes: 3 << 30,
                swap_total_bytes: 2 << 30,
                swap_free_bytes: 1 << 30,
            }),
            load: Some((1.5, 1.0, 0.5)),
            uptime_secs: Some(3600),
        });
        assert_eq!(snap.sampler, SamplerKind::MacosLibproc);
        assert_eq!(snap.sampler_error, None);
        assert_eq!(snap.cores.len(), 2);
        assert_eq!(snap.cpu.total, 960 + 1000);
        assert_eq!(snap.cpu.idle, 1700);
        assert_eq!(snap.mem.total_kb, (16 << 30) / 1024);
        assert_eq!(snap.mem.swap_total_kb, (2 << 30) / 1024);
        assert_eq!(snap.load, (1.5, 1.0, 0.5));
        assert_eq!(snap.uptime_secs, 3600);

        assert_eq!(snap.procs[0].name, "kernel_task");
        let app = &snap.procs[1];
        assert_eq!(app.state, 'R');
        // 0.5 s of CPU time at 100 Hz.
        assert_eq!(app.ticks, 50);
        assert_eq!(app.rss_kb, 128 * 1024);
        assert_eq!(app.threads, 9);
        assert_eq!(app.fd_count, Some(17));
        assert_eq!(app.handle_count, None);
        // Per-process disk I/O is unknown on macOS, not zero.
        assert_eq!(app.io_read_bytes, None);
        assert_eq!(app.io_write_bytes, None);
        assert_eq!(app.user, "roshan");
        assert!(app.cmdline.starts_with("/Applications/"));
        // SSTOP maps to 'T' so the toggle offers Resume; an
        // unresolved uid stays numeric; no path means cmdline
        // is the name, never invented argv.
        assert_eq!(snap.procs[2].state, 'T');
        assert_eq!(snap.procs[2].user, "501");
        assert_eq!(snap.procs[2].cmdline, "frozen");
        assert_eq!(snap.procs[3].state, 'Z');
        assert_eq!(snap.procs[3].state_label(), "Zombie");

        assert_eq!(SamplerKind::MacosLibproc.label(), "macOS libproc sampler");
        assert!(SamplerKind::MacosLibproc.is_supported());
        #[cfg(target_os = "macos")]
        assert_eq!(SamplerKind::current(), SamplerKind::MacosLibproc);
    }

    #[test]
    fn windows_snapshot_conversion_and_sampler_labels() {
        use platform::process_sampler::{
            WindowsCpuSample, WindowsMemoryStatus, WindowsProcessSample, WindowsSystemSample,
        };
        let proc = |pid, name: &str, suspended, running| WindowsProcessSample {
            pid,
            ppid: 4,
            name: name.into(),
            user_time_100ns: 3_000_000,
            kernel_time_100ns: 2_000_000,
            working_set_bytes: 64 * 1024 * 1024,
            private_bytes: 48 * 1024 * 1024,
            virtual_bytes: 512 * 1024 * 1024,
            threads: 2,
            handles: 321,
            session_id: 1,
            base_priority: 8,
            suspended_threads: suspended,
            running_threads: running,
            io: platform::process_control::ProcessIoCounters::from_raw([1, 2, 3, 4000, 5000, 6000]),
        };
        let snap = windows_snapshot(WindowsSystemSample {
            processes: vec![
                proc(0, "", Some(0), Some(1)),
                proc(4242, "crabbyfiles.exe", Some(0), Some(1)),
                proc(777, "frozen.exe", Some(2), Some(0)),
                proc(888, "mystery.exe", None, None),
            ],
            cores: vec![
                WindowsCpuSample {
                    idle_time_100ns: 80_000_000,
                    kernel_time_100ns: 100_000_000,
                    user_time_100ns: 20_000_000,
                },
                WindowsCpuSample {
                    idle_time_100ns: 90_000_000,
                    kernel_time_100ns: 100_000_000,
                    user_time_100ns: 10_000_000,
                },
            ],
            memory: Some(WindowsMemoryStatus {
                total_phys_bytes: 16 << 30,
                avail_phys_bytes: 8 << 30,
                total_pagefile_bytes: 20 << 30,
                avail_pagefile_bytes: 12 << 30,
            }),
            uptime_secs: Some(3600),
        });
        assert_eq!(snap.sampler, SamplerKind::WindowsNtQuery);
        assert_eq!(snap.sampler_error, None);
        assert_eq!(snap.cores.len(), 2);
        // Aggregate = sum of cores, in 100 Hz ticks.
        assert_eq!(snap.cpu.total, (120_000_000 + 110_000_000) / 100_000);
        assert_eq!(snap.cpu.idle, 170_000_000 / 100_000);
        assert_eq!(snap.mem.total_kb, (16 << 30) / 1024);
        assert_eq!(snap.mem.used_pct(), 50.0);
        // Pagefile commit is not presented as swap.
        assert_eq!(snap.mem.swap_total_kb, 0);
        assert_eq!(snap.uptime_secs, 3600);

        assert_eq!(snap.procs[0].name, "System Idle Process");
        let app = &snap.procs[1];
        assert_eq!(app.state, 'R');
        assert_eq!(app.ticks, 50);
        assert_eq!(app.rss_kb, 64 * 1024);
        assert_eq!(app.handle_count, Some(321));
        assert_eq!(app.fd_count, None);
        assert_eq!(app.io_read_bytes, Some(4000));
        assert_eq!(app.user, "unknown");
        // Fully suspended maps to 'T' so the toggle offers Resume.
        assert_eq!(snap.procs[2].state, 'T');
        assert_eq!(snap.procs[2].state_label(), "Stopped");
        // Unknown thread records stay unknown.
        assert_eq!(snap.procs[3].state, '?');

        // Sampler selection labels are honest per platform.
        assert!(SamplerKind::Unsupported
            .empty_message(None)
            .contains("No process sampler on this platform"));
        assert!(SamplerKind::WindowsNtQuery
            .empty_message(Some("NTSTATUS 0xC0000022"))
            .contains("sampler failed"));
        #[cfg(target_os = "linux")]
        assert_eq!(SamplerKind::current(), SamplerKind::LinuxProc);
        #[cfg(windows)]
        assert_eq!(SamplerKind::current(), SamplerKind::WindowsNtQuery);
    }
    // ---------- Leap-4 hostile-input sweeps ----------

    /// Deterministic mutation sweep: parsers must never panic
    /// and must keep outputs bounded, whatever bytes a hostile
    /// process/file feeds them. Fixed seed, no randomness
    /// dependency.
    #[test]
    fn leap4_parser_sweep_no_panics_bounded_outputs() {
        let seeds: &[&str] = &[
            "4242 (firefox) S 1 4242 4242 0 -1 4194304 100 0 0 0 500 250 0 0 20 0 12 0 987654 5000000 1000",
            "cpu  100 0 50 800 10 0 5 0 0 0\ncpu0 50 0 25 400 5 0 2 0 0 0\n",
            "MemTotal: 16000000 kB\nMemAvailable: 8000000 kB\nCached: 1000 kB\n",
            "root:x:0:0:root:/root:/bin/sh\nada:x:1000:1000:Ada:/home/ada:/bin/bash\n",
            "some avg10=1.50 avg60=2.00 avg300=3.00 total=12345\nfull avg10=0.50 avg60=0.00 avg300=0.00 total=999\n",
            "Name:\tfirefox\nVmRSS:\t204800 kB\nUid:\t1000\t1000\t1000\t1000\nThreads:\t12\n",
            "read_bytes: 4096\nwrite_bytes: 8192\n",
            "0.50 0.40 0.30 1/234 5678\n",
        ];
        let mut state: u64 = 0x5eed_1eaf_0004;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as usize
        };
        for seed in seeds {
            for _ in 0..400 {
                let mut bytes = seed.as_bytes().to_vec();
                for _ in 0..(next() % 12 + 1) {
                    if bytes.is_empty() {
                        break;
                    }
                    let i = next() % bytes.len();
                    match next() % 3 {
                        0 => bytes[i] = (next() % 256) as u8,
                        1 => bytes.insert(i, b'9'),
                        _ => {
                            bytes.remove(i);
                        }
                    }
                }
                let text = String::from_utf8_lossy(&bytes);
                if let Some(p) = parse_stat(&text) {
                    assert!(p.name.chars().count() <= bounded::MAX_NAME_CHARS + 1);
                }
                let (_total, cores) = parse_proc_stat(&text);
                assert!(cores.len() <= 1_024);
                let _ = parse_meminfo(&text);
                assert!(parse_passwd(&text).len() <= 8_192);
                let _ = parse_pressure_some_avg10(&text);
                let mut p = ProcInfo::default();
                apply_status(&mut p, &text);
                let _ = parse_proc_io(&text);
                let _ = parse_loadavg(&text);
                let cmd = parse_cmdline(&bytes, "seed");
                assert!(cmd.chars().count() <= bounded::MAX_CMDLINE_CHARS + 2);
            }
        }
        // Extreme counters saturate instead of overflow-panicking.
        let huge = format!(
            "cpu {} {} {} {} {} 0 0 0\n",
            u64::MAX,
            u64::MAX,
            u64::MAX,
            u64::MAX,
            u64::MAX
        );
        let (total, _) = parse_proc_stat(&huge);
        assert_eq!(total.total, u64::MAX);
        let stat = format!(
            "7 (x) S 1 7 7 0 -1 0 0 0 0 0 {} {} 0 0 20 0 1 0 424242 0 0",
            u64::MAX,
            u64::MAX
        );
        let p = parse_stat(&stat).unwrap();
        assert_eq!(p.ticks, u64::MAX);
        assert_eq!(p.start_ticks, 424242);
    }

    #[test]
    fn leap4_cmdline_bounded_and_redacted_at_ingestion() {
        let mut raw = b"app\0--token=supersecret\0".to_vec();
        for _ in 0..1_000 {
            raw.extend_from_slice(b"arg\0");
        }
        let cmd = parse_cmdline(&raw, "app");
        assert!(!cmd.contains("supersecret"), "{cmd}");
        assert!(cmd.contains("--token=•••"));
        assert!(cmd.chars().count() <= bounded::MAX_CMDLINE_CHARS + 2);
        assert!(cmd.ends_with('…'), "truncation marked: {cmd}");
        // One giant arg is cut per-arg, not materialised whole.
        let raw = [b"app\0".as_slice(), &vec![b'x'; 100_000]].concat();
        let cmd = parse_cmdline(&raw, "app");
        assert!(cmd.chars().count() <= bounded::MAX_CMDLINE_CHARS + 2);
    }

    #[test]
    fn leap4_tracker_reused_pid_inherits_no_cpu_delta() {
        let mk = |start: u64, ticks: u64| SystemSnapshot {
            procs: vec![ProcInfo {
                pid: 99,
                name: "x".into(),
                start_ticks: start,
                ticks,
                ..Default::default()
            }],
            ..Default::default()
        };
        let mut tracker = Tracker::new();
        let _ = tracker.update(&mk(1000, 10_000), 1.0);
        // Same pid, new start time, huge tick count: a new
        // process, so no delta is credited.
        let rows = tracker.update(&mk(2000, 999_999), 1.0);
        assert_eq!(rows[0].cpu_pct, 0.0);
        // Same instance continues to delta normally.
        let rows = tracker.update(&mk(2000, 1_000_099), 1.0);
        assert!(rows[0].cpu_pct > 0.0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn leap4_verify_identity_refuses_reused_pid_without_signalling() {
        // Our own pid with a wrong start time: verification
        // must refuse. No signal is ever sent by this test.
        let me = sample_system()
            .procs
            .into_iter()
            .find(|p| p.pid == std::process::id())
            .expect("own process in snapshot");
        let identity = ProcessIdentity::of(&me);
        assert!(identity.start_ticks != 0);
        assert!(verify_process_identity(&identity).is_ok());
        let reused = ProcessIdentity {
            start_ticks: identity.start_ticks + 1,
            ..identity.clone()
        };
        assert!(verify_process_identity(&reused).is_err());
        let renamed = ProcessIdentity {
            name: "not-us".into(),
            ..identity
        };
        assert!(verify_process_identity(&renamed).is_err());
    }

    #[test]
    fn chief0100_proc_stat_never_shifts_or_duplicates() {
        // A malformed counter must drop the row whole: filter_map
        // shifting would read iowait as idle and invent a busy%.
        let (total, cores) =
            parse_proc_stat("cpu  100 0 X 800 0 0 0 0 0 0\ncpu0 60 0 40 400 0 0 0 0 0 0\n");
        assert_eq!(total, CpuTimes::default());
        assert_eq!(cores.len(), 1);
        // Duplicate aggregate/core rows poison that entity; a
        // non-canonical core index or counter drops the row.
        let (total, cores) = parse_proc_stat(
            "cpu 1 0 1 8 0 0 0 0 0 0\ncpu 2 0 2 6 0 0 0 0 0 0\n\
             cpu0 1 0 1 8 0 0 0 0 0 0\ncpu0 1 0 1 8 0 0 0 0 0 0\n\
             cpu01 1 0 1 8 0 0 0 0 0 0\ncpu1 +1 0 1 8 0 0 0 0 0 0\n\
             cpu2 01 0 1 8 0 0 0 0 0 0\ncpu3 1 0 1 8 0 0 0 0 0 0 99\n",
        );
        assert_eq!(total, CpuTimes::default());
        assert!(cores.is_empty(), "{cores:?}");
    }

    #[test]
    fn chief0100_meminfo_exact_grammar_and_duplicates() {
        let m = parse_meminfo(
            "MemTotal: 8000000 kB\nMemTotal: 1 kB\nMemAvailable: 9000000 kB\n\
             MemFree: 100 MB\nCached: 500000\nSwapTotal: +2000 kB\nSwapFree: 001500 kB\n",
        );
        // Duplicate poisons MemTotal; avail>total is inconsistent
        // once total is known-good in the second fixture below.
        assert_eq!(m.total_kb, 0);
        assert_eq!(
            (m.free_kb, m.cached_kb, m.swap_total_kb, m.swap_free_kb),
            (0, 0, 0, 0)
        );
        let m = parse_meminfo(
            "MemTotal: 8000 kB\nMemAvailable: 9000 kB\nMemFree: 9000 kB\n\
             Cached: 9000 kB\nSwapTotal: 2000 kB\nSwapFree: 3000 kB\n",
        );
        assert_eq!(m.total_kb, 8000);
        assert_eq!(
            (m.avail_kb, m.free_kb, m.cached_kb, m.swap_free_kb),
            (0, 0, 0, 0)
        );
        assert_eq!(m.swap_total_kb, 2000);
    }

    #[test]
    fn chief0100_pressure_and_loadavg_canonical() {
        for bad in [
            "some avg10=NaN avg60=0.00\n",
            "some avg10=inf avg60=0.00\n",
            "some avg10=-1.00 avg60=0.00\n",
            "some avg10=100.01 avg60=0.00\n",
            "some avg10=1e1 avg60=0.00\n",
            "some avg10=+1.00 avg60=0.00\n",
            "some avg10=01.00 avg60=0.00\n",
            "some avg10=1.0 avg60=0.00\n",
            "some avg10=1.00 avg10=2.00\n",
            "some avg10=1.00\nsome avg10=2.00\n",
        ] {
            assert_eq!(parse_pressure_some_avg10(bad), None, "{bad}");
        }
        assert_eq!(
            parse_pressure_some_avg10("some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"),
            Some(0.0)
        );
        // Non-canonical / over-cap loads are unknown (0 slot),
        // never clamped into a plausible-looking value.
        assert_eq!(parse_loadavg("1e2 +1.00 01.00 1/10 42"), (0.0, 0.0, 0.0));
        assert_eq!(
            parse_loadavg("100000.01 1.5 -0.50 1/10 42"),
            (0.0, 0.0, 0.0)
        );
        assert_eq!(
            parse_loadavg("0.00 12.34 100000.00 1/10 42"),
            (0.0, 12.34, 100000.0)
        );
    }

    #[test]
    fn chief0100_proc_io_and_passwd_duplicates() {
        assert_eq!(
            parse_proc_io("read_bytes: 10\nread_bytes: junk\nwrite_bytes: 5\nwrite_bytes: 6\n"),
            (None, None)
        );
        assert_eq!(
            parse_proc_io("read_bytes:+10\nwrite_bytes: 005\n"),
            (None, None)
        );
        assert_eq!(
            parse_proc_io("read_bytes: 10 junk\nwrite_bytes: 5\n"),
            (None, Some(5))
        );
        let users = parse_passwd(
            "root:x:0:0:root:/root:/bin/bash\n\
             dup:x:1000:1000::/home/dup:/bin/sh\n\
             other:x:1000:1000::/home/other:/bin/sh\n\
             root:x:1001:1001::/home/root2:/bin/sh\n\
             short:x:1002\n\
             bad name:x:1003:1003::/home/bad:/bin/sh\n\
             plus:x:+1004:1004::/home/plus:/bin/sh\n\
             ok:x:1005:1005::/home/ok:/bin/sh\n",
        );
        assert_eq!(users.get(&0).map(String::as_str), None, "{users:?}");
        assert_eq!(users.get(&1000), None);
        assert_eq!(users.get(&1001), None);
        assert_eq!(users.get(&1002), None);
        assert_eq!(users.get(&1003), None);
        assert_eq!(users.get(&1004), None);
        assert_eq!(users.get(&1005).map(String::as_str), Some("ok"));
    }

    #[test]
    fn chief0100_stat_and_status_false_ready() {
        let good = "4242 (proc) R 100 4242 4242 0 -1 4194304 10 0 0 0 150 50 0 0 20 0 7 0 9999 104857600 2500";
        assert!(parse_stat(good).is_some());
        for bad in [
            good.replacen("4242", "0", 1),
            good.replacen("4242", "+4242", 1),
            good.replacen("4242", "04242", 1),
            good.replacen("(proc)", "()", 1),
            good.replacen("(proc)", "(pro\u{202e}c)", 1),
            good.replacen(" R ", " Rjunk ", 1),
            good.replacen(" R ", " ? ", 1),
            // num_threads / starttime / vsize malformed must
            // not default to 1 / 0 / 0.
            good.replacen(" 7 0 9999", " x 0 9999", 1),
            good.replacen(" 7 0 9999", " 7 0 x", 1),
            good.replacen("104857600", "x", 1),
        ] {
            assert!(parse_stat(&bad).is_none(), "{bad}");
        }
        // Duplicate / wrong-unit status fields restore the
        // pre-existing value instead of last-wins or invented 0.
        let mut p = parse_stat(good).unwrap();
        p.rss_kb = 111;
        p.uid = 222;
        p.threads = 3;
        apply_status(
            &mut p,
            "VmRSS:\t20480 kB\nVmRSS:\t1 kB\nUid:\t1000\t1000\t1000\t1000\nUid:\t0\nThreads:\t9\nThreads:\t1\nVmSwap:\t512 MB\n",
        );
        assert_eq!((p.rss_kb, p.uid, p.threads, p.swap_kb), (111, 222, 3, 0));
        let mut p = parse_stat(good).unwrap();
        apply_status(&mut p, "VmRSS:\t+20480 kB\nUid:\t01000\nThreads:\tx\n");
        assert_eq!((p.rss_kb, p.uid, p.threads), (0, 0, 7));
    }

    #[test]
    fn leap5_hostile_numbers_and_empty_plan_do_not_panic() {
        assert_eq!(parse_loadavg("NaN inf -5"), (0.0, 0.0, 0.0));
        assert_eq!(human_cpu_time(f64::INFINITY), "0:00");
        assert_eq!(human_cpu_time(1e30), human_cpu_time(1e12));
        let empty = EndTreePlan {
            root_pid: 2,
            root_name: "x".into(),
            targets: Vec::new(),
            identities: Vec::new(),
        };
        assert_eq!(empty.descendant_names(4), "");
        // Duplicate options / same output path refuse up front.
        let dup = parse_args(
            ["--export-csv", "a.csv", "--export-csv", "b.csv"]
                .into_iter()
                .map(String::from),
        );
        assert!(dup.is_err());
        let same = parse_args(
            ["--export-csv", "a.out", "--export-json", "a.out"]
                .into_iter()
                .map(String::from),
        );
        assert!(same.is_err());
        // Saturating status counters.
        let mut p = ProcInfo::default();
        apply_status(&mut p, "VmRSS:\t99999999999999999999999 kB\nUid:\t1000\n");
        assert_eq!(p.rss_kb, u64::MAX);
        assert_eq!(p.uid, 1000);
        assert!(encode_png_argb(&[], u32::MAX, u32::MAX).is_empty());
        assert!(encode_png_argb(&[0xff00_0000], 1, 1).starts_with(&[137, 80, 78, 71]));
    }

    #[test]
    fn leap4_export_redacts_injected_cmdline() {
        let mut r = row(42, "app", 1.0, 1024);
        r.proc.cmdline = "app --password=hunter2 run".into();
        let csv = export_csv(&[r.clone()]);
        assert!(!csv.contains("hunter2"), "{csv}");
        let json = export_json(&[r], &SystemSnapshot::default());
        assert!(!json.contains("hunter2"), "{json}");
    }
}
