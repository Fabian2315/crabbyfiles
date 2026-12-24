//! Real system readouts, read-only, from Linux `/proc` and
//! `/sys`. Parsers are pure functions over file contents so
//! they are unit-tested with fixtures; the `read_*` functions
//! are thin file reads on Linux and honest "unavailable" on
//! other platforms (Windows/macOS backends are future work and
//! are labelled as such in the UI, never faked).
//!
//! Sources:
//! - CPU times + per-core count: `/proc/stat`
//! - Memory: `/proc/meminfo` (MemTotal / MemAvailable)
//! - Load average: `/proc/loadavg`
//! - Uptime: `/proc/uptime`
//! - Network totals: `/proc/net/dev`
//! - Battery: `/sys/class/power_supply/*/capacity|status|type`

/// One CPU times sample from the aggregate `cpu` line of
/// `/proc/stat`, in USER_HZ ticks. Percentages need two
/// samples; see [`cpu_busy_percent`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuTimes {
    pub user: u64,
    pub nice: u64,
    pub system: u64,
    pub idle: u64,
    pub iowait: u64,
    pub irq: u64,
    pub softirq: u64,
    pub steal: u64,
}

/// Extended invisible/format set (same as model/scheduler):
/// interface/battery names and status are displayed, so a
/// narrower hand list let U+061C/U+180B/U+E0041 spoof them.
fn is_format_spoof(c: char) -> bool {
    (c as u32 & 0xffff) >= 0xfffe
        || matches!(c,
        '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}'
        | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
        | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
        | '\u{fff9}'..='\u{fffb}' | '\u{fffc}'
        | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
        | '\u{e0000}'..='\u{e007f}' | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}')
}

fn canonical_u64(s: &str) -> Option<u64> {
    if s.is_empty()
        || s.len() > 20
        || !s.bytes().all(|b| b.is_ascii_digit())
        || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

/// Kernel /proc fields are separated by ASCII spaces (runs of
/// them, for alignment) and lines end in LF. Any other
/// whitespace (tab, NBSP, CR) is a forged second spelling of
/// the file, not a separator to repair (proof137).
fn proc_fields(line: &str) -> Option<Vec<&str>> {
    if line.chars().any(|c| c.is_whitespace() && c != ' ') {
        return None;
    }
    Some(line.split(' ').filter(|f| !f.is_empty()).collect())
}

/// One sysfs value: exact text with at most one trailing LF.
fn sysfs_value(text: &str) -> &str {
    text.strip_suffix('\n').unwrap_or(text)
}

impl CpuTimes {
    pub fn total(&self) -> u64 {
        // Saturating: hostile counters near u64::MAX must
        // not panic (debug) or wrap (release).
        [
            self.user,
            self.nice,
            self.system,
            self.idle,
            self.iowait,
            self.irq,
            self.softirq,
            self.steal,
        ]
        .iter()
        .fold(0u64, |a, v| a.saturating_add(*v))
    }
    pub fn idle_all(&self) -> u64 {
        self.idle.saturating_add(self.iowait)
    }
}

/// Parse the aggregate `cpu` line (not `cpu0`, `cpu1`, ...).
pub fn parse_cpu_times(stat: &str) -> Option<CpuTimes> {
    if stat.contains('\r') {
        return None;
    }

    let mut found: Option<CpuTimes> = None;
    // Bounded scan like the sibling parsers (proof21): a junk
    // prefix must not make this walk an unbounded string.
    for line in stat.lines().take(65_536) {
        let Some(parts) = proc_fields(line) else {
            // A cpu line in a non-kernel spelling poisons the
            // aggregate rather than being skipped for a later one.
            if line.starts_with("cpu") {
                return None;
            }
            continue;
        };
        if parts.first() != Some(&"cpu") {
            continue;
        }
        // Every field must parse canonically: dropping a bad
        // token would shift all later counters into wrong slots.
        let nums: Vec<u64> = parts[1..]
            .iter()
            .map(|s| canonical_u64(s))
            .collect::<Option<Vec<u64>>>()?;
        if !(8..=10).contains(&nums.len()) {
            return None;
        }
        let times = CpuTimes {
            user: nums[0],
            nice: nums[1],
            system: nums[2],
            idle: nums[3],
            iowait: nums[4],
            irq: nums[5],
            softirq: nums[6],
            steal: nums[7],
        };
        // Differing duplicate aggregate is ambiguous (proof176);
        // an identical repeat is the same reading.
        match found {
            None => found = Some(times),
            Some(prev) if prev == times => {}
            Some(_) => return None,
        }
    }
    found
}

/// Count `cpuN` lines in `/proc/stat`.
pub fn parse_cpu_count(stat: &str) -> usize {
    if stat.contains('\r') {
        return 0;
    }

    let mut seen: Vec<(u64, Vec<u64>)> = Vec::new();
    let mut poisoned: Vec<u64> = Vec::new();
    for line in stat.lines().take(8192) {
        let Some(parts) = proc_fields(line) else {
            continue;
        };
        let name = parts.first().copied().unwrap_or("");
        if let Some(n) = name
            .strip_prefix("cpu")
            .and_then(canonical_u64)
            .filter(|n| *n < 4096)
        {
            // A bare `cpu0` with no counters is not a CPU line.
            let counters: Vec<u64> = match parts[1..]
                .iter()
                .map(|s| canonical_u64(s))
                .collect::<Option<Vec<u64>>>()
            {
                Some(c) if (8..=10).contains(&c.len()) => c,
                _ => continue,
            };
            if poisoned.contains(&n) {
                continue;
            }
            match seen.iter().position(|(id, _)| *id == n) {
                None => seen.push((n, counters)),
                Some(i) if seen[i].1 == counters => {}
                // Differing duplicate cpuN drops that CPU only.
                Some(i) => {
                    seen.remove(i);
                    poisoned.push(n);
                }
            }
            if seen.len() >= 1024 {
                break;
            }
        }
    }
    seen.len()
}

/// Busy percentage between two samples. `None` when the
/// interval has no elapsed ticks (or counters went backwards),
/// so the UI can say "sampling" instead of inventing a number.
pub fn cpu_busy_percent(prev: &CpuTimes, now: &CpuTimes) -> Option<f32> {
    // Any counter going backwards is a reset/forged sample,
    // not a reading: idle growing faster than total used to
    // saturate into a false 0% busy.
    let pairs = [
        (prev.user, now.user),
        (prev.nice, now.nice),
        (prev.system, now.system),
        (prev.idle, now.idle),
        (prev.iowait, now.iowait),
        (prev.irq, now.irq),
        (prev.softirq, now.softirq),
        (prev.steal, now.steal),
    ];
    if pairs.iter().any(|(a, b)| b < a) {
        return None;
    }
    let total_delta = now.total().checked_sub(prev.total())?;
    if total_delta == 0 {
        return None;
    }
    // Every counter is monotonic; one going backwards (or idle
    // outgrowing total) is an inconsistent pair, not 0% busy.
    for (p, n) in [
        (prev.user, now.user),
        (prev.nice, now.nice),
        (prev.system, now.system),
        (prev.idle, now.idle),
        (prev.iowait, now.iowait),
        (prev.irq, now.irq),
        (prev.softirq, now.softirq),
        (prev.steal, now.steal),
    ] {
        n.checked_sub(p)?;
    }
    let idle_delta = now.idle_all().checked_sub(prev.idle_all())?;
    let busy = total_delta.checked_sub(idle_delta)?;
    Some((busy as f64 / total_delta as f64 * 100.0) as f32)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryInfo {
    pub total_kb: u64,
    pub available_kb: u64,
}

impl MemoryInfo {
    pub fn used_kb(&self) -> u64 {
        self.total_kb.saturating_sub(self.available_kb)
    }
    pub fn used_percent(&self) -> f32 {
        if self.total_kb == 0 {
            return 0.0;
        }
        (self.used_kb() as f64 / self.total_kb as f64 * 100.0) as f32
    }
}

pub fn parse_meminfo(text: &str) -> Option<MemoryInfo> {
    if text.contains('\r') {
        return None;
    }

    let mut total: Option<u64> = None;
    let mut available: Option<u64> = None;
    // Junk lines must not crowd out the real fields
    // (proof18): scan a large bounded prefix.
    for line in text.lines().take(65_536) {
        // A MemTotal/MemAvailable line in a non-kernel spelling
        // poisons the readout; other lines are not ours to judge.
        let Some(parts) = proc_fields(line) else {
            if line.starts_with("MemTotal:") || line.starts_with("MemAvailable:") {
                return None;
            }
            continue;
        };
        // Unit must be exactly kB (a `100 MB` line is not
        // 100 kB); a malformed or differing duplicate occurrence
        // poisons the field (proof176), identical repeat is fine.
        match parts.first().copied() {
            Some("MemTotal:") => {
                let value = match parts[1..] {
                    [v, "kB"] => canonical_u64(v)?,
                    _ => return None,
                };
                match total {
                    None => total = Some(value),
                    Some(prev) if prev == value => {}
                    Some(_) => return None,
                }
            }
            Some("MemAvailable:") => {
                let value = match parts[1..] {
                    [v, "kB"] => canonical_u64(v)?,
                    _ => return None,
                };
                match available {
                    None => available = Some(value),
                    Some(prev) if prev == value => {}
                    Some(_) => return None,
                }
            }
            _ => {}
        }
    }
    match (total, available) {
        (Some(total_kb), Some(available_kb)) if total_kb > 0 && available_kb <= total_kb => {
            Some(MemoryInfo {
                total_kb,
                available_kb,
            })
        }
        _ => None,
    }
}

/// `(1 min, 5 min, 15 min)` load averages.
fn canonical_decimal(s: &str) -> Option<f64> {
    // Kernel decimal: digits with optional fraction, no sign,
    // exponent, NaN or inf.
    let (int, frac) = match s.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (s, None),
    };
    if int.is_empty()
        || int.len() > 15
        || !int.bytes().all(|b| b.is_ascii_digit())
        || (int.len() > 1 && int.starts_with('0'))
        || frac
            .is_some_and(|f| f.is_empty() || f.len() > 6 || !f.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    s.parse::<f64>().ok().filter(|v| v.is_finite() && *v >= 0.0)
}

pub fn parse_loadavg(text: &str) -> Option<(f32, f32, f32)> {
    // Exact kernel shape: five single-space fields, one LF.
    let parts: Vec<&str> = sysfs_value(text).split(' ').collect();
    let [a, b, c, run_total, pid] = parts[..] else {
        return None;
    };
    let a = canonical_decimal(a)? as f32;
    let b = canonical_decimal(b)? as f32;
    let c = canonical_decimal(c)? as f32;
    let (run, total) = run_total.split_once('/')?;
    let run = canonical_u64(run)?;
    let total = canonical_u64(total)?;
    if total == 0 || run > total || canonical_u64(pid)? == 0 {
        return None;
    }
    if parts.len() == 5 {
        // Last pid is a pid_t (proof14, mirroring QS proof13).
        if canonical_u64(parts[4])
            .filter(|pid| *pid > 0 && *pid <= u32::MAX as u64)
            .is_none()
        {
            return None;
        }
    }
    // NaN/inf/negative/absurd load is corrupt, not a reading.
    // Absurd load is corrupt, not a reading (proof9 cap on
    // top of main canonical shape).
    [a, b, c]
        .iter()
        .all(|v| *v <= 1_000_000.0)
        .then_some((a, b, c))
}

/// Uptime seconds (first field of `/proc/uptime`).
pub fn parse_uptime(text: &str) -> Option<f64> {
    let parts: Vec<&str> = sysfs_value(text).split(' ').collect();
    let [up, idle] = parts[..] else {
        return None;
    };
    let up = canonical_decimal(up)?;
    let idle = canonical_decimal(idle)?;
    // Century-plus wall uptime is corrupt (proof9 cap).
    // Idle is NOT wall clock: /proc/uptime sums idle time
    // across all CPUs, so a many-thread box idle for months
    // legitimately reports idle far past one century of
    // seconds. Bound it relative to uptime instead: idle
    // cannot exceed uptime x CPU count, and 8192 is the
    // largest CPU count Linux is configured for, so idle
    // beyond up x 8192 is forged/corrupt on any host.
    // (Host available_parallelism would make this pure
    // parser host-dependent and reject readings taken on a
    // bigger box than the one parsing them.)
    let century = 100.0 * 365.25 * 86_400.0;
    (up <= century && idle <= up * 8192.0).then_some(up)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetInterface {
    pub name: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
}

/// Parse `/proc/net/dev`. Header lines are skipped by shape:
/// data lines carry a `name:` prefix and 16 counters.
pub fn parse_net_dev(text: &str) -> Vec<NetInterface> {
    if text.contains('\r') {
        return Vec::new();
    }

    let mut out: Vec<(NetInterface, Vec<u64>)> = Vec::new();
    let mut poisoned: Vec<String> = Vec::new();
    for line in text.lines().take(4096) {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        // Interface name field is space-padded for alignment;
        // any other whitespace in the name area is forged.
        if name.chars().any(|c| c.is_whitespace() && c != ' ') {
            continue;
        }
        let name = name.trim_matches(' ');
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.len() > 64
            || name.contains(['/', '\\'])
            || name
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || is_format_spoof(c))
            // Interface names are plain tokens; control/format
            // or punctuation spellings are not a name (proof19).
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            || poisoned.iter().any(|n| n == name)
        {
            continue;
        }
        let Some(fields) = proc_fields(rest) else {
            continue;
        };
        let nums: Vec<u64> = match fields
            .iter()
            .map(|s| canonical_u64(s))
            .collect::<Option<Vec<u64>>>()
        {
            Some(n) if n.len() == 16 => n,
            _ => continue,
        };
        // Differing duplicate interface drops both copies
        // (proof176); identical repeat is the same reading.
        if let Some(i) = out.iter().position(|(iface, _)| iface.name == name) {
            if out[i].1 != nums {
                out.remove(i);
                poisoned.push(name.to_string());
            }
            continue;
        }
        // Flood cap (proof9): duplicates/floods must not crowd
        // out or shadow real rows.
        if out.len() >= 256 {
            break;
        }
        out.push((
            NetInterface {
                name: name.to_string(),
                rx_bytes: nums[0],
                rx_packets: nums[1],
                tx_bytes: nums[8],
                tx_packets: nums[9],
            },
            nums,
        ));
    }
    out.into_iter().map(|(iface, _)| iface).collect()
}

impl NetInterface {
    pub fn is_loopback(&self) -> bool {
        // Loopback aliases are loopback (proof23, mirroring
        // lock/login proof22): lo0 and lo:<digits>.
        self.name == "lo"
            || self.name == "lo0"
            || self
                .name
                .strip_prefix("lo:")
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    }
}

/// Busiest non-loopback interface by total bytes, if any.
pub fn primary_interface(ifaces: &[NetInterface]) -> Option<&NetInterface> {
    ifaces
        .iter()
        .filter(|i| !i.is_loopback())
        .max_by_key(|i| i.rx_bytes.saturating_add(i.tx_bytes))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatteryInfo {
    /// `/sys/class/power_supply` entry name, e.g. `BAT0`.
    pub name: String,
    pub percent: u8,
    /// Raw status string: Charging / Discharging / Full / ...
    pub status: String,
}

impl BatteryInfo {
    pub fn is_charging(&self) -> bool {
        self.status == "Charging"
    }
    pub fn is_full(&self) -> bool {
        self.status == "Full"
    }
}

/// Parse one battery from its sysfs file contents. `type` must
/// be `Battery` (mains adapters report `Mains` and are not
/// batteries); capacity must be canonical 0..=100 (no clamping).
pub fn parse_battery(
    name: &str,
    type_text: &str,
    capacity_text: &str,
    status_text: &str,
) -> Option<BatteryInfo> {
    if sysfs_value(type_text) != "Battery"
        || name.is_empty()
        || name == "."
        || name == ".."
        || name.len() > 64
        || name.contains(['/', '\\'])
        || name
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || is_format_spoof(c))
    {
        return None;
    }
    // No clamping: 250% / -5% is a broken source, not 100/0.
    // (Supersedes proof16's 101..=110 clamp: main's later
    // contract refuses 101 outright.)
    let percent = canonical_u64(sysfs_value(capacity_text)).filter(|v| *v <= 100)? as u8;
    // Exact sysfs status vocabulary (same set crabby-lock
    // accepts); padded/lowercase/invented statuses are a
    // broken source, not a charging state to guess at.
    let status = sysfs_value(status_text);
    if !matches!(
        status,
        "Charging" | "Discharging" | "Full" | "Not charging" | "Unknown"
    ) {
        return None;
    }
    // Name is a sysfs entry name (proof16): path/bidi/space
    // payloads must not reach UI/source labels, and "Full"
    // at 0% is incoherent (mirroring quicksettings probe).
    if name.starts_with('.')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return None;
    }
    // "Full" below 90% is incoherent (proof24, mirroring
    // quicksettings): not a full battery.
    if percent < 90 && status == "Full" {
        return None;
    }
    Some(BatteryInfo {
        name: name.to_string(),
        percent,
        status: status.to_string(),
    })
}

/// `1.4 GiB`, `512 MiB`, `900 B` (binary units, labelled).
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else if value >= 100.0 {
        format!("{value:.0} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// A point-in-time system snapshot for the System / Battery /
/// Network widgets. Every field is optional: absent hardware
/// or a missing file stays absent, with `source_note` saying
/// where the numbers came from (or why there are none).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SystemSnapshot {
    pub cpu_times: Option<CpuTimes>,
    pub cpu_count: usize,
    pub memory: Option<MemoryInfo>,
    pub load: Option<(f32, f32, f32)>,
    pub uptime_secs: Option<f64>,
    pub interfaces: Vec<NetInterface>,
    pub batteries: Vec<BatteryInfo>,
    /// e.g. "Live readout from /proc and /sys" or the reason
    /// nothing could be read on this platform.
    pub source_note: String,
}

#[cfg(target_os = "linux")]
pub fn read_snapshot() -> SystemSnapshot {
    let stat = std::fs::read_to_string("/proc/stat").unwrap_or_default();
    let mut batteries = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/sys/class/power_supply") {
        for entry in entries.flatten() {
            let path = entry.path();
            let read = |f: &str| std::fs::read_to_string(path.join(f)).unwrap_or_default();
            if let Some(b) = parse_battery(
                &entry.file_name().to_string_lossy(),
                &read("type"),
                &read("capacity"),
                &read("status"),
            ) {
                batteries.push(b);
            }
        }
    }
    batteries.sort_by(|a, b| a.name.cmp(&b.name));
    SystemSnapshot {
        cpu_times: parse_cpu_times(&stat),
        cpu_count: parse_cpu_count(&stat),
        memory: std::fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|t| parse_meminfo(&t)),
        load: std::fs::read_to_string("/proc/loadavg")
            .ok()
            .and_then(|t| parse_loadavg(&t)),
        uptime_secs: std::fs::read_to_string("/proc/uptime")
            .ok()
            .and_then(|t| parse_uptime(&t)),
        interfaces: std::fs::read_to_string("/proc/net/dev")
            .map(|t| parse_net_dev(&t))
            .unwrap_or_default(),
        batteries,
        source_note: "Live readout from /proc and /sys".into(),
    }
}

#[cfg(not(target_os = "linux"))]
pub fn read_snapshot() -> SystemSnapshot {
    SystemSnapshot {
        source_note: format!(
            "System readout is not wired up on {} yet (Linux /proc backend only)",
            std::env::consts::OS
        ),
        ..SystemSnapshot::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STAT: &str = "\
cpu  1000 10 500 8000 200 0 50 20 0 0
cpu0 500 5 250 4000 100 0 25 10 0 0
cpu1 500 5 250 4000 100 0 25 10 0 0
intr 12345
";

    #[test]
    fn cpu_parse_and_busy_percent() {
        let a = parse_cpu_times(STAT).unwrap();
        assert_eq!(a.user, 1000);
        assert_eq!(a.idle_all(), 8200);
        assert_eq!(parse_cpu_count(STAT), 2);
        // 1000 ticks later, 250 idle: 75% busy.
        let mut b = a;
        b.user += 750;
        b.idle += 250;
        assert_eq!(cpu_busy_percent(&a, &b), Some(75.0));
        // No elapsed ticks / backwards counters: no number.
        assert_eq!(cpu_busy_percent(&a, &a), None);
        assert_eq!(cpu_busy_percent(&b, &a), None);
        assert_eq!(parse_cpu_times("cpu0 1 2 3\n"), None);
        assert_eq!(parse_cpu_count(""), 0);
    }

    #[test]
    fn meminfo_load_uptime() {
        let mem = parse_meminfo(
            "MemTotal:       16384000 kB\nMemFree:         100000 kB\nMemAvailable:    8192000 kB\n",
        )
        .unwrap();
        assert_eq!(mem.used_kb(), 8_192_000);
        assert!((mem.used_percent() - 50.0).abs() < 0.01);
        assert_eq!(parse_meminfo("MemTotal: 0 kB\n"), None);
        assert_eq!(parse_meminfo("garbage"), None);
        assert_eq!(
            parse_loadavg("0.52 0.58 0.59 2/123 4567"),
            Some((0.52, 0.58, 0.59))
        );
        assert_eq!(parse_loadavg("x y"), None);
        assert_eq!(parse_uptime("12345.67 98765.43"), Some(12345.67));
        assert_eq!(parse_uptime(""), None);
    }

    #[test]
    fn net_dev_parse_and_primary() {
        let text = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 26693776    7988    0    0    0     0          0         0 26693776    7988    0    0    0     0       0          0
  eth0: 1413480    1425    0    0    0     0          0         0   190685    1406    0    0    0     0       0          0
 wlan0:  500000     900    0    0    0     0          0         0   100000     800    0    0    0     0       0          0
";
        let ifaces = parse_net_dev(text);
        assert_eq!(ifaces.len(), 3);
        assert_eq!(ifaces[1].name, "eth0");
        assert_eq!(ifaces[1].rx_bytes, 1_413_480);
        assert_eq!(ifaces[1].tx_packets, 1406);
        // Loopback is busiest but never "primary".
        assert_eq!(primary_interface(&ifaces).unwrap().name, "eth0");
        assert!(primary_interface(&ifaces[..1]).is_none());
        assert!(parse_net_dev("").is_empty());
    }

    #[test]
    fn battery_parse() {
        let b = parse_battery("BAT0", "Battery\n", "87\n", "Discharging\n").unwrap();
        assert_eq!(b.percent, 87);
        assert!(!b.is_charging() && !b.is_full());
        // Out-of-range capacity is a broken source, not clamped
        // to a plausible-looking 100 (proof39).
        // Over-100 capacity is refused, not clamped to a
        // plausible full battery (proof17; this fixture
        // previously encoded the loose clamp contract).
        assert_eq!(parse_battery("BAT0", "Battery", "101", "Charging"), None);
        assert_eq!(parse_battery("BAT0", "Battery", "101", "Full"), None);
        // Mains adapters are not batteries; junk capacity is absent.
        assert_eq!(parse_battery("AC", "Mains", "100", "Full"), None);
        assert_eq!(parse_battery("BAT0", "Battery", "?", "Full"), None);
    }

    #[test]
    fn byte_formatting() {
        assert_eq!(format_bytes(900), "900 B");
        assert_eq!(format_bytes(1536), "1.5 KiB");
        assert_eq!(format_bytes(512 * 1024 * 1024), "512 MiB");
        assert_eq!(format_bytes(8 * 1024 * 1024 * 1024), "8.0 GiB");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn live_snapshot_reads_proc() {
        // The test host is Linux with /proc mounted; the readout
        // must be real, not a fixture.
        let snap = read_snapshot();
        assert!(snap.cpu_times.is_some(), "cpu times from /proc/stat");
        assert!(snap.cpu_count >= 1);
        assert!(snap.memory.is_some(), "memory from /proc/meminfo");
        assert!(snap.load.is_some());
        assert!(snap.uptime_secs.is_some());
        assert!(!snap.interfaces.is_empty());
    }
}

#[cfg(test)]
mod proof39_tests {
    use super::*;
    #[test]
    fn proof39_system_parsers_strict() {
        // Bad token must not shift fields.
        assert_eq!(parse_cpu_times("cpu 1 x 3 4 5 6 7 8\n"), None);
        assert_eq!(parse_cpu_times("cpu +1 2 3 4 5 6 7 8\n"), None);
        assert_eq!(parse_cpu_count("cpu0 1 2 3 4 5 6 7 8\ncpu0 1 2 3 4 5 6 7 8\ncpu001 1 2 3 4 5 6 7 8\ncpu1 1 2 3 4 5 6 7 8\n"), 2);
        assert_eq!(
            parse_meminfo("MemTotal: 100 MB\nMemAvailable: 50 kB\n"),
            None
        );
        // Differing duplicate MemTotal poisons (proof176;
        // was first-wins).
        assert_eq!(
            parse_meminfo("MemTotal: 100 kB\nMemTotal: 200 kB\nMemAvailable: 50 kB\n"),
            None
        );
        assert_eq!(
            parse_meminfo("MemTotal: 100 kB\nMemAvailable: 150 kB\n"),
            None
        );
        assert_eq!(parse_loadavg("NaN 0 0"), None);
        assert_eq!(parse_loadavg("-1 0 0"), None);
        assert_eq!(parse_loadavg("1e3 0 0"), None);
        assert_eq!(parse_uptime("-5 1"), None);
        assert_eq!(parse_uptime("inf 1"), None);
        let dev = "eth0: 1 2 0 0 0 0 0 0 3 4 0 0 0 0 0 0\n";
        assert_eq!(parse_net_dev(dev).len(), 1);
        assert!(parse_net_dev("eth0: 1 x 0 0 0 0 0 0 3 4 0 0 0 0 0 0\n").is_empty());
        assert_eq!(parse_net_dev(&format!("{dev}{dev}")).len(), 1);
        assert_eq!(parse_battery("BAT0", "Battery", "250", "Charging"), None);
        assert_eq!(parse_battery("BAT0", "Battery", "-5", "Charging"), None);
        assert_eq!(parse_battery("BAT0", "Battery", "+50", "Charging"), None);
        assert_eq!(parse_battery("../evil", "Battery", "50", "Charging"), None);
        let big = CpuTimes {
            user: u64::MAX,
            nice: 1,
            system: 0,
            idle: 0,
            iowait: 0,
            irq: 0,
            softirq: 0,
            steal: 0,
        };
        assert_eq!(big.total(), u64::MAX);
        let ifaces = vec![NetInterface {
            name: "eth0".into(),
            rx_bytes: u64::MAX,
            tx_bytes: 1,
            rx_packets: 0,
            tx_packets: 0,
        }];
        assert!(primary_interface(&ifaces).is_some());
    }

    #[test]
    fn proof53_system_coherence() {
        assert_eq!(parse_cpu_count("cpu0 1 2 3\ncpu1 1 2 3 4 5 6 7 8\n"), 1);
        let prev = CpuTimes {
            user: 100,
            nice: 0,
            system: 0,
            idle: 100,
            iowait: 0,
            irq: 0,
            softirq: 0,
            steal: 0,
        };
        // Idle grew more than total: inconsistent counters, not 0%.
        let now = CpuTimes {
            user: 0,
            nice: 0,
            system: 0,
            idle: 250,
            iowait: 0,
            irq: 0,
            softirq: 0,
            steal: 0,
        };
        assert_eq!(cpu_busy_percent(&prev, &now), None);
        // A single counter going backwards is also inconsistent.
        let now2 = CpuTimes {
            user: 50,
            nice: 0,
            system: 0,
            idle: 300,
            iowait: 0,
            irq: 0,
            softirq: 0,
            steal: 0,
        };
        assert_eq!(cpu_busy_percent(&prev, &now2), None);
        for bad in [
            "0.1 0.2 0.3 5/2 123",
            "0.1 0.2 0.3 0/0 123",
            "0.1 0.2 0.3 1/2 0",
        ] {
            assert_eq!(parse_loadavg(bad), None, "{bad}");
        }
        assert_eq!(parse_battery("BAT\u{200b}0", "Battery", "50", "Full"), None);
        assert_eq!(
            parse_battery("BAT0", "Battery", "50", "Not\u{a0}charging"),
            None
        );
        let dev = ".: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16\n\
                   eth0: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16\n";
        let ifaces = parse_net_dev(dev);
        assert_eq!(ifaces.len(), 1);
        assert_eq!(ifaces[0].name, "eth0");
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;
    #[test]
    fn hostile_proc_fixtures_never_panic_or_shift() {
        let max = CpuTimes {
            user: u64::MAX,
            nice: 1,
            system: 1,
            idle: u64::MAX,
            iowait: 1,
            irq: 0,
            softirq: 0,
            steal: 0,
        };
        assert_eq!(max.total(), u64::MAX);
        assert_eq!(max.idle_all(), u64::MAX);
        assert!(parse_cpu_times("cpu 1 garbage 2 3 4 5 6 7 8\n").is_none());
        assert!(parse_loadavg("nan inf -1 1/2 3").is_none());
        assert!(parse_uptime("inf 1").is_none());
        assert!(parse_uptime("-5 1").is_none());
        let dev = "  eth0: 1 garbage 3 4 5 6 7 8 9 10 11 12 13 14 15 16\n";
        assert!(parse_net_dev(dev).is_empty());
    }
    #[test]
    fn proof93_system_names_extended_format_refused() {
        let counters = "1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16";
        for bad in [
            "eth\u{61c}0",
            "eth\u{180b}0",
            "eth\u{e0041}0",
            "eth\u{3164}0",
        ] {
            assert!(
                parse_net_dev(&format!("  {bad}: {counters}\n")).is_empty(),
                "{bad:?}"
            );
            assert!(
                parse_battery(bad, "Battery\n", "50\n", "Charging\n").is_none(),
                "{bad:?}"
            );
        }
        assert!(parse_battery("BAT0", "Battery\n", "50\n", "Charg\u{61c}ing\n").is_none());
    }
}

#[cfg(test)]
mod proof106_tests {
    use super::*;
    #[test]
    fn proof106_canonical_parity_extra_format_set() {
        // Parity with agent-types/agent-host/office canonical set:
        // Egyptian format controls, unassigned specials and plane
        // noncharacters render as nothing/replacement and must not
        // split identity/display judgement.
        for c in [
            '\u{13430}',
            '\u{1343f}',
            '\u{fdd0}',
            '\u{fdef}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{1fffe}',
            '\u{10ffff}',
        ] {
            assert!(is_format_spoof(c), "{c:?} must be format-spoof");
        }
        assert!(!(is_format_spoof('a')));
    }
}

#[cfg(test)]
mod proof137_tests {
    use super::*;
    #[test]
    fn proof137_proc_ascii_grammar_and_battery_exact() {
        // Kernel /proc uses ASCII spaces + LF only; Unicode/tab/
        // CRLF separators are a forged second spelling.
        assert!(parse_cpu_times("cpu\u{a0}1 2 3 4 5 6 7 8\n").is_none());
        assert!(parse_cpu_times("cpu\t1 2 3 4 5 6 7 8\n").is_none());
        assert!(parse_cpu_times("cpu 1 2 3 4 5 6 7 8\r\n").is_none());
        assert_eq!(
            parse_cpu_count("cpu0\t1 2 3 4 5 6 7 8\ncpu1 1 2 3 4 5 6 7 8\n"),
            1
        );
        assert!(parse_meminfo("MemTotal:\u{a0}100 kB\nMemAvailable: 50 kB\n").is_none());
        assert!(parse_meminfo("MemTotal: 100 kB\r\nMemAvailable: 50 kB\r\n").is_none());
        assert!(parse_loadavg("0.1\u{a0}0.2 0.3 1/2 123").is_none());
        assert!(
            parse_loadavg("0.1  0.2 0.3 1/2 123\n").is_none(),
            "doubled space"
        );
        assert!(parse_loadavg(" 0.1 0.2 0.3 1/2 123\n").is_none());
        assert!(parse_uptime("1.0\t2.0\n").is_none());
        assert!(parse_uptime("1.0 2.0\r\n").is_none());
        let counters = "1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16";
        assert!(parse_net_dev(&format!("eth0:\t{counters}\n")).is_empty());
        assert!(parse_net_dev(&format!("\u{a0}eth0: {counters}\n")).is_empty());
        // sysfs: one trailing LF only, exact status vocabulary.
        assert!(parse_battery("BAT0", "Battery\r\n", "50\n", "Full\n").is_none());
        assert!(parse_battery("BAT0", " Battery\n", "50\n", "Full\n").is_none());
        assert!(parse_battery("BAT0", "Battery\n", "50\n\n", "Full\n").is_none());
        assert!(parse_battery("BAT0", "Battery\n", "50\r\n", "Full\n").is_none());
        assert!(parse_battery("BAT0", "Battery\n", "50\n", " Full\n").is_none());
        assert!(parse_battery("BAT0", "Battery\n", "50\n", "charging\n").is_none());
        assert!(parse_battery("BAT0", "Battery\n", "50\n", "Plugged in\n").is_none());
        assert!(parse_battery("BAT0", "Battery\n", "50\n", "Not charging\n").is_some());
    }
}

#[cfg(test)]
mod proof176_tests {
    use super::*;
    #[test]
    fn proof176_differing_duplicates_poison_identity() {
        let agg = "cpu  1000 10 500 8000 200 0 50 20 0 0\n";
        assert!(parse_cpu_times(agg).is_some());
        assert!(
            parse_cpu_times(&format!("{agg}{agg}")).is_some(),
            "identical dup"
        );
        assert_eq!(
            parse_cpu_times(&format!("{agg}cpu  2000 10 500 8000 200 0 50 20 0 0\n")),
            None,
            "differing duplicate aggregate"
        );
        let cpu0 = "cpu0 500 5 250 4000 100 0 25 10 0 0\n";
        let cpu1 = "cpu1 500 5 250 4000 100 0 25 10 0 0\n";
        assert_eq!(parse_cpu_count(&format!("{cpu0}{cpu0}{cpu1}")), 2);
        assert_eq!(
            parse_cpu_count(&format!(
                "{cpu0}cpu0 900 5 250 4000 100 0 25 10 0 0\n{cpu1}"
            )),
            1,
            "differing duplicate cpu0 drops cpu0 only"
        );
        let mem = "MemTotal: 16384000 kB\nMemAvailable: 8192000 kB\n";
        assert!(parse_meminfo(mem).is_some());
        assert!(parse_meminfo(&format!("{mem}MemTotal: 16384000 kB\n")).is_some());
        assert_eq!(
            parse_meminfo(&format!("{mem}MemTotal: 32768000 kB\n")),
            None,
            "differing duplicate MemTotal"
        );
        assert_eq!(
            parse_meminfo(&format!("{mem}MemAvailable: 4096000 kB\n")),
            None,
            "differing duplicate MemAvailable"
        );
        let counters = "1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16";
        let eth = format!("eth0: {counters}\n");
        let wlan = format!("wlan0: {counters}\n");
        assert_eq!(parse_net_dev(&format!("{eth}{eth}{wlan}")).len(), 2);
        let differing = parse_net_dev(&format!(
            "{eth}eth0: 99 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16\n{wlan}"
        ));
        assert_eq!(
            differing
                .iter()
                .map(|i| i.name.as_str())
                .collect::<Vec<_>>(),
            ["wlan0"],
            "differing duplicate interface drops both"
        );
        // Hand-built battery: exact sysfs vocabulary only.
        for (status, charging, full) in [
            ("Charging", true, false),
            ("Full", false, true),
            ("charging", false, false),
            ("CHARGING", false, false),
            (" Charging", false, false),
            ("full ", false, false),
        ] {
            let b = BatteryInfo {
                name: "BAT0".into(),
                percent: 50,
                status: status.into(),
            };
            assert_eq!(
                (b.is_charging(), b.is_full()),
                (charging, full),
                "{status:?}"
            );
        }
    }
}

#[cfg(test)]
mod proof9_tests {
    use super::*;
    #[test]
    fn proof9_meminfo_duplicates_units_and_overavailable_refused() {
        // Duplicate keys: ambiguous, last must not silently win.
        assert!(
            parse_meminfo("MemTotal: 1000 kB\nMemTotal: 2000 kB\nMemAvailable: 500 kB\n").is_none()
        );
        // Malformed duplicate must not erase the valid value
        // into a false None-or-wrong reading either way: refuse.
        assert!(
            parse_meminfo("MemTotal: 1000 kB\nMemAvailable: 500 kB\nMemAvailable: junk kB\n")
                .is_none()
        );
        // Wrong unit is not kB.
        assert!(parse_meminfo("MemTotal: 1000 MB\nMemAvailable: 500 MB\n").is_none());
        assert!(parse_meminfo("MemTotal: 1000\nMemAvailable: 500\n").is_none());
        // Available > total is corrupt, not clamped to "0 used".
        assert!(parse_meminfo("MemTotal: 1000 kB\nMemAvailable: 1500 kB\n").is_none());
        // Extra trailing junk on a value line.
        assert!(parse_meminfo("MemTotal: 1000 kB extra\nMemAvailable: 500 kB\n").is_none());
        assert!(parse_meminfo("MemTotal: 1000 kB\nMemAvailable: 500 kB\n").is_some());
    }
    #[test]
    fn proof9_cpu_busy_idle_delta_over_total_is_none() {
        let prev = CpuTimes {
            user: 0,
            nice: 0,
            system: 0,
            idle: 0,
            iowait: 0,
            irq: 0,
            softirq: 0,
            steal: 0,
        };
        let now = CpuTimes { idle: 100, ..prev };
        // total delta 100, idle delta 100 -> 0% is honest here.
        assert_eq!(cpu_busy_percent(&prev, &now), Some(0.0));
        // Forged: idle grows more than total (other counters
        // went backwards) -> not a 0% reading.
        let prev2 = CpuTimes {
            user: 100,
            idle: 0,
            ..prev
        };
        let now2 = CpuTimes {
            user: 0,
            idle: 150,
            ..prev
        };
        assert_eq!(cpu_busy_percent(&prev2, &now2), None);
    }
    #[test]
    fn proof9_battery_percent_out_of_range_and_status_spoof_refused() {
        assert!(parse_battery("BAT0", "Battery", "250", "Discharging").is_none());
        assert!(parse_battery("BAT0", "Battery", "-5", "Discharging").is_none());
        assert!(parse_battery("BAT0", "Battery", "50", "Discharging\u{202e}Full").is_none());
        assert!(parse_battery("BAT0", "Battery", "50", &"x".repeat(500)).is_none());
        assert!(parse_battery("BAT0", "Battery", "50", "Discharging").is_some());
    }
    #[test]
    fn proof9_net_dev_duplicates_and_flood_capped() {
        let line = "  eth0: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16\n";
        let dup = format!("{line}{line}");
        assert_eq!(parse_net_dev(&dup).len(), 1, "duplicate interface kept");
        let mut flood = String::new();
        for i in 0..5000 {
            flood.push_str(&format!(
                "  if{i}: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16\n"
            ));
        }
        assert!(parse_net_dev(&flood).len() <= 256);
        // Extra counters beyond the 16 are a different format.
        let extra = "  eth0: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17\n";
        assert!(parse_net_dev(extra).is_empty());
    }
    #[test]
    fn proof9_loadavg_uptime_trailing_junk_and_huge_refused() {
        assert!(parse_loadavg("0.5 0.5 0.5 junk").is_none());
        assert!(parse_loadavg("1e30 0.5 0.5").is_none());
        assert!(parse_loadavg("0.5 0.5 0.5 2/123 4567").is_some());
        assert!(parse_uptime("123.4 junk").is_none());
        assert!(parse_uptime("1e30 1").is_none());
        assert!(parse_uptime("123.4 100.0").is_some());
    }
    #[test]
    fn proof9_cpu_count_dedupes_and_times_refuse_extra_fields() {
        assert_eq!(
            parse_cpu_count("cpu 1 2 3 4 5 6 7 8\ncpu0 1 2 3 4 5 6 7 8\ncpu0 1 2 3 4 5 6 7 8\ncpu0 1 2 3 4 5 6 7 8\ncpu1 1 2 3 4 5 6 7 8\n"),
            2
        );
        assert!(parse_cpu_times("cpu 1 2 3 4 5 6 7 8 9 10 11\n").is_none());
        assert!(parse_cpu_times("cpu 1 2 3 4 5 6 7 8\n").is_some());
    }
    #[test]
    fn proof9r_uptime_idle_is_cpu_summed_not_wall_clock() {
        // /proc/uptime idle sums idle time across all CPUs:
        // a 128-thread box up 320 days mostly idle reports
        // ~3.5e9 idle CPU-seconds, past a one-century wall cap.
        assert_eq!(parse_uptime("27648000.00 3500000000.00"), Some(27648000.0));
        // 32 threads up ~3 years likewise.
        assert_eq!(parse_uptime("94672800.00 3000000000.00"), Some(94672800.0));
        // Absurd/forged idle is still refused: no plausible
        // CPU count sums to this in a minute of uptime, and
        // NaN/inf/negative shapes never parse.
        assert_eq!(parse_uptime("60.00 999999999999.00"), None);
        assert_eq!(parse_uptime("60.00 NaN"), None);
        assert_eq!(parse_uptime("60.00 inf"), None);
        assert_eq!(parse_uptime("60.00 -1.00"), None);
        // Century-plus wall uptime itself stays refused.
        assert_eq!(parse_uptime("9999999999.00 9999999999.00"), None);
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_proc_numbers_canonical_and_unambiguous() {
        assert!(parse_cpu_times("cpu 1 2 3 4 5 6 7 8\n").is_some());
        assert_eq!(parse_cpu_times("cpu +1 2 3 4 5 6 7 8\n"), None);
        assert_eq!(parse_cpu_times("cpu 01 2 3 4 5 6 7 8\n"), None);
        assert_eq!(
            parse_cpu_times("cpu 1 2 3 4 5 6 7 8\ncpu 9 9 9 9 9 9 9 9\n"),
            None,
            "duplicate aggregate cpu line"
        );
        assert_eq!(parse_cpu_count("cpu0 1 2 3 4 5 6 7 8\ncpu+1 1 2 3 4 5 6 7 8\ncpu01 1 2 3 4 5 6 7 8\ncpu2 1 2 3 4 5 6 7 8\n"), 2);
        assert_eq!(
            parse_meminfo("MemTotal: +100 kB\nMemAvailable: 50 kB\n"),
            None
        );
        assert_eq!(parse_loadavg("1e0 0.50 0.25 1/100 123"), None);
        assert_eq!(parse_loadavg("+1.00 0.50 0.25 1/100 123"), None);
        assert_eq!(
            parse_loadavg("1.00 0.50 0.25 200/100 123"),
            None,
            "running > total"
        );
        assert_eq!(parse_loadavg("1.00 0.50 0.25 1/100 0"), None, "pid 0");
        assert_eq!(parse_uptime("1e5 2e5"), None);
        assert_eq!(parse_battery("BAT0", "Battery", "+73", "Charging"), None);
        assert_eq!(
            parse_battery("BAT0", "battery", "73", "Charging"),
            None,
            "case-variant type"
        );
        assert_eq!(
            parse_battery("BAT0", "Battery", "73", "charging"),
            None,
            "case-variant status"
        );
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_loadavg_pid_beyond_u32_refused() {
        assert_eq!(parse_loadavg("0.52 0.58 0.59 2/123 4294967296"), None);
    }
}

#[cfg(test)]
mod proof16_tests {
    use super::*;

    #[test]
    fn proof16_battery_full_at_zero_and_spoof_name_refused() {
        assert!(
            parse_battery("BAT0", "Battery", "0", "Full").is_none(),
            "Full at 0% accepted"
        );
        assert!(
            parse_battery("../BAT\u{202e}0", "Battery", "50", "Discharging").is_none(),
            "path/bidi battery name accepted"
        );
        assert!(parse_battery("BAT0", "Battery", "99", "Full").is_some());
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;

    #[test]
    fn proof17_battery_capacity_over_100_refused() {
        let full =
            parse_battery("BAT0", "Battery", "100", "Discharging").expect("100% battery refused");
        assert_eq!(full.percent, 100);
        assert!(
            parse_battery("BAT0", "Battery", "101", "Discharging").is_none(),
            "101% capacity accepted as a real battery"
        );
    }
}

#[cfg(test)]
mod proof18_tests {
    use super::*;

    #[test]
    fn proof18_meminfo_junk_lines_do_not_crowd_out_real_fields() {
        let mut text = String::new();
        for i in 0..2000 {
            text.push_str(&format!("Junk{i}: 1 kB\n"));
        }
        text.push_str("MemTotal: 1000 kB\nMemAvailable: 250 kB\n");
        let info = parse_meminfo(&text).expect("real fields crowded out");
        assert_eq!(info.total_kb, 1000);
        assert_eq!(info.available_kb, 250);
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;

    #[test]
    fn proof19_net_dev_conflicting_duplicate_and_control_name_dropped() {
        // First-wins duplicates let a spoofed first row shadow
        // the real counters; control characters in a name are
        // not an interface name.
        let row = |rx: u64| format!("{rx} {}", vec!["0"; 15].join(" "));
        let text = format!(
            "eth0: {}\neth0: {}\nbad\u{1b}name: {}\nwlan0: {}\n",
            row(100),
            row(999_999),
            row(5),
            row(7)
        );
        let ifaces = parse_net_dev(&text);
        assert!(
            !ifaces.iter().any(|i| i.name == "eth0"),
            "conflicting duplicate kept: {ifaces:?}"
        );
        assert!(
            ifaces.iter().all(|i| !i.name.contains('\u{1b}')),
            "control name kept: {ifaces:?}"
        );
        assert!(ifaces.iter().any(|i| i.name == "wlan0"), "{ifaces:?}");
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    #[test]
    fn proof21_cpu_times_junk_prefix_bounded() {
        let mut text = "junk line\n".repeat(100_000);
        text.push_str("cpu 1 2 3 4 5 6 7 8\n");
        assert_eq!(
            parse_cpu_times(&text),
            None,
            "unbounded junk prefix scanned to find cpu line"
        );
    }
    #[test]
    fn proof21_uptime_idle_absurd_refused() {
        assert_eq!(parse_uptime("100.00 9999999999.00\n"), None);
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_loopback_alias_is_not_primary_interface() {
        let mk = |name: &str, bytes: u64| NetInterface {
            name: name.into(),
            rx_bytes: bytes,
            tx_bytes: 0,
            rx_packets: 0,
            tx_packets: 0,
        };
        assert!(mk("lo0", 0).is_loopback());
        assert!(mk("lo:0", 0).is_loopback());
        let ifaces = vec![mk("lo0", u64::MAX / 2), mk("eth0", 10)];
        assert_eq!(
            primary_interface(&ifaces).map(|i| i.name.as_str()),
            Some("eth0")
        );
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_battery_full_at_low_percent_refused() {
        assert!(parse_battery("BAT0", "Battery", "20", "Full").is_none());
        assert!(parse_battery("BAT0", "Battery", "99", "Full").is_some());
    }
}
