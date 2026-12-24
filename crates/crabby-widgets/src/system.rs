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
        .into_iter()
        .fold(0u64, u64::saturating_add)
    }
    pub fn idle_all(&self) -> u64 {
        self.idle.saturating_add(self.iowait)
    }
}

fn canonical_u64(v: &str) -> Option<u64> {
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) || (v.len() > 1 && v.starts_with('0'))
    {
        return None;
    }
    v.parse().ok()
}

/// Plain decimal as /proc writes it: no sign, exponent,
/// leading zeros or bare fraction.
fn canonical_decimal(v: &str) -> Option<f64> {
    let (whole, frac) = v.split_once('.')?;
    if canonical_u64(whole).is_none()
        || frac.is_empty()
        || frac.len() > 6
        || !frac.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    v.parse().ok()
}

/// Parse the aggregate `cpu` line (not `cpu0`, `cpu1`, ...).
pub fn parse_cpu_times(stat: &str) -> Option<CpuTimes> {
    let mut found: Option<CpuTimes> = None;
    // Bounded scan like the sibling parsers (proof21): a junk
    // prefix must not make this walk an unbounded string.
    for line in stat.lines().take(65_536) {
        let mut parts = line.split_whitespace();
        if parts.next() != Some("cpu") {
            continue;
        }
        if found.is_some() {
            return None; // duplicate aggregate line: ambiguous
        }
        // Strict positional parse: a malformed field must
        // not be skipped, shifting later counters into the
        // wrong slots.
        let mut nums: Vec<u64> = Vec::new();
        for p in parts {
            nums.push(canonical_u64(p)?);
        }
        // Kernel reports exactly 10 counters (older: 8/9);
        // extra fields are a different/corrupt format.
        if !(8..=10).contains(&nums.len()) {
            return None;
        }
        found = Some(CpuTimes {
            user: nums[0],
            nice: nums[1],
            system: nums[2],
            idle: nums[3],
            iowait: nums[4],
            irq: nums[5],
            softirq: nums[6],
            steal: nums[7],
        });
    }
    found
}

/// Count `cpuN` lines in `/proc/stat`.
pub fn parse_cpu_count(stat: &str) -> usize {
    // Distinct cpuN indices, capped: duplicated lines must
    // not inflate the core count the UI divides by.
    let mut seen: Vec<u32> = Vec::new();
    for line in stat.lines().take(8192) {
        let name = line.split_whitespace().next().unwrap_or("");
        if name.len() > 3 && name.starts_with("cpu") {
            if let Some(n) = canonical_u64(&name[3..]).and_then(|n| u32::try_from(n).ok()) {
                if n < 4096 && !seen.contains(&n) {
                    seen.push(n);
                }
            }
        }
        if seen.len() >= 1024 {
            break;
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
    let mut total: Option<u64> = None;
    let mut available: Option<u64> = None;
    // Junk lines must not crowd out the real fields
    // (proof18): scan a large bounded prefix.
    for line in text.lines().take(65_536) {
        let mut parts = line.split_whitespace();
        let slot = match parts.next() {
            Some("MemTotal:") => &mut total,
            Some("MemAvailable:") => &mut available,
            _ => continue,
        };
        // Duplicate key, wrong/missing unit, malformed value,
        // or trailing junk: ambiguous/corrupt, refuse whole
        // rather than last-wins or clamping into a reading.
        if slot.is_some() {
            return None;
        }
        let value: u64 = canonical_u64(parts.next()?)?;
        if parts.next() != Some("kB") || parts.next().is_some() {
            return None;
        }
        *slot = Some(value);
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
pub fn parse_loadavg(text: &str) -> Option<(f32, f32, f32)> {
    let parts: Vec<&str> = text.split_whitespace().take(6).collect();
    if parts.len() < 3 || parts.len() > 5 {
        return None;
    }
    let a = canonical_decimal(parts[0])? as f32;
    let b = canonical_decimal(parts[1])? as f32;
    let c = canonical_decimal(parts[2])? as f32;
    // Optional kernel tail is exactly "running/total pid";
    // any other trailing junk is a different/corrupt format.
    if parts.len() >= 4 {
        let (run, tot) = parts[3].split_once('/')?;
        let run = canonical_u64(run)?;
        let tot = canonical_u64(tot)?;
        if tot == 0 || run > tot {
            return None;
        }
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
    [a, b, c]
        .iter()
        .all(|v| v.is_finite() && *v >= 0.0 && *v <= 1_000_000.0)
        .then_some((a, b, c))
}

/// Uptime seconds (first field of `/proc/uptime`).
pub fn parse_uptime(text: &str) -> Option<f64> {
    // "/proc/uptime" is exactly "up idle" seconds; trailing
    // junk or a century-plus value is corrupt, not a reading.
    let parts: Vec<&str> = text.split_whitespace().take(3).collect();
    if parts.is_empty() || parts.len() > 2 {
        return None;
    }
    let v: f64 = canonical_decimal(parts[0])?;
    if let Some(idle) = parts.get(1) {
        let idle: f64 = canonical_decimal(idle)?;
        // Idle is bounded by uptime x cpu cap (proof21): it
        // can exceed uptime on multicore, but not by centuries
        // over a 100-second uptime.
        if !idle.is_finite() || idle < 0.0 || idle > v * 1024.0 + 1.0 {
            return None;
        }
    }
    (v.is_finite() && (0.0..=100.0 * 365.25 * 86_400.0).contains(&v)).then_some(v)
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
    let mut out: Vec<NetInterface> = Vec::new();
    let mut conflicted: Vec<String> = Vec::new();
    for line in text.lines().take(65_536) {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        // Interface names are plain tokens; control/format
        // characters are not a name (proof19).
        if name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            continue;
        }
        // Strict positional parse (see parse_cpu_times).
        let mut nums: Vec<u64> = Vec::new();
        let mut malformed = false;
        for p in rest.split_whitespace() {
            match canonical_u64(p) {
                Some(n) => nums.push(n),
                None => {
                    malformed = true;
                    break;
                }
            }
        }
        // Exactly the kernel's 16 counters, and the list is
        // capped: floods must not crowd out real rows.
        if malformed || nums.len() != 16 {
            continue;
        }
        let iface = NetInterface {
            name: name.to_string(),
            rx_bytes: nums[0],
            rx_packets: nums[1],
            tx_bytes: nums[8],
            tx_packets: nums[9],
        };
        // A conflicting duplicate drops the interface
        // (proof19): first-wins let a spoofed first row
        // shadow the real counters. Identical duplicates
        // collapse to one.
        match out.iter().find(|i| i.name == name) {
            Some(prev) if *prev != iface => {
                if !conflicted.iter().any(|n| n == name) {
                    conflicted.push(name.to_string());
                }
            }
            Some(_) => {}
            None => {
                if out.len() < 256 {
                    out.push(iface);
                }
            }
        }
    }
    out.retain(|i| !conflicted.iter().any(|n| n == &i.name));
    out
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
        self.status.eq_ignore_ascii_case("charging")
    }
    pub fn is_full(&self) -> bool {
        self.status.eq_ignore_ascii_case("full")
    }
}

/// Parse one battery from its sysfs file contents. `type` must
/// be `Battery` (mains adapters report `Mains` and are not
/// batteries); capacity over 100 is refused, never clamped.
pub fn parse_battery(
    name: &str,
    type_text: &str,
    capacity_text: &str,
    status_text: &str,
) -> Option<BatteryInfo> {
    if type_text.strip_suffix('\n').unwrap_or(type_text) != "Battery" {
        return None;
    }
    // A capacity over 100 is corrupt evidence, not a full
    // battery to clamp into plausibility (proof17: refuse,
    // never clamp). Status is an allowlist:
    // raw sysfs text must not carry spoof/control payloads
    // into the UI.
    let percent: i64 = canonical_u64(capacity_text.strip_suffix('\n').unwrap_or(capacity_text))?
        .try_into()
        .ok()?;
    if !(0..=100).contains(&percent) {
        return None;
    }
    let status = status_text.strip_suffix('\n').unwrap_or(status_text);
    if !["Charging", "Discharging", "Full", "Not charging", "Unknown"].contains(&status) {
        return None;
    }
    // Name is a sysfs entry name (proof16): path/bidi/space
    // payloads must not reach UI/source labels, and "Full"
    // at 0% is incoherent (mirroring quicksettings probe).
    if name.is_empty()
        || name.len() > 64
        || name.starts_with('.')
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
        percent: percent as u8,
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
            parse_cpu_count("cpu 1 2 3\ncpu0 1\ncpu0 1\ncpu0 1\ncpu1 1\n"),
            2
        );
        assert!(parse_cpu_times("cpu 1 2 3 4 5 6 7 8 9 10 11\n").is_none());
        assert!(parse_cpu_times("cpu 1 2 3 4 5 6 7 8\n").is_some());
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
        assert_eq!(parse_cpu_count("cpu0 1\ncpu+1 1\ncpu01 1\ncpu2 1\n"), 2);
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
