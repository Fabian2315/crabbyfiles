//! Real Linux readouts from /proc and /sys (read-only, no
//! privileges). Every field is optional and carries its source
//! so the UI can label exactly where a number came from - or
//! honestly say the hardware/source is absent (common in VMs:
//! no battery, no backlight, no Bluetooth adapter, no rfkill).
//!
//! Parsers are pure functions over file contents so they are
//! unit-tested without touching the host.

use std::path::Path;

use crate::model::{Battery, QuickState};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Readout {
    pub label: String,
    pub value: String,
    pub source: String,
    pub available: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Probe {
    pub battery: Option<Battery>,
    pub brightness_pct: Option<u8>,
    pub wifi_present: bool,
    pub wifi_up: bool,
    pub wifi_iface: Option<String>,
    pub bluetooth_present: bool,
    pub rfkill_blocked: Option<bool>,
    pub cpu_governor: Option<String>,
    pub load_avg: Option<(f32, f32, f32)>,
    pub readouts: Vec<Readout>,
}

fn read(path: &Path) -> Option<String> {
    use std::io::Read;
    // Bounded, non-blocking, regular-file only: a hostile
    // sysfs-shaped tree (FIFO, huge file) cannot hang/OOM us.
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let flags = 0o4000; // O_NONBLOCK (sysfs entries may be symlinks)
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let flags = 0x0004;
        options.custom_flags(flags);
    }
    let file = options.open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut text = String::new();
    file.take(4097).read_to_string(&mut text).ok()?;
    if text.len() > 4096 {
        return None;
    }
    Some(text.trim().to_string())
}
fn clean_name(name: &str) -> String {
    name.chars()
        .take(128)
        .map(|c| {
            if c.is_control()
                || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            {
                ' '
            } else {
                c
            }
        })
        .collect::<String>()
        .trim()
        .to_string()
}
fn list(dir: &Path) -> Vec<String> {
    let mut out: Vec<String> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.take(65_536)
                .filter_map(|e| e.ok())
                .map(|e| clean_name(&e.file_name().to_string_lossy()))
                .filter(|n| !n.is_empty())
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out.truncate(4096);
    out
}

/// /sys/class/power_supply/BAT*/capacity + status (+ time hints).
pub fn parse_battery(capacity: &str, status: &str, name: &str) -> Option<Battery> {
    // Parse wide and clamp: some drivers report >100 while
    // calibrating, and a negative or non-numeric value is no
    // readout at all rather than a wrapped percentage.
    let cap = capacity.trim();
    if cap.is_empty()
        || !cap.bytes().all(|b| b.is_ascii_digit())
        || (cap.len() > 1 && cap.starts_with('0'))
    {
        return None;
    }
    let raw: i64 = cap.parse().ok()?;
    // Over-100 is a broken/forged readout, not "full":
    // clamping it hid exactly the state low-battery logic
    // needs to distrust.
    if raw > 100 {
        return None;
    }
    let percent = raw as u8;
    let status = status.trim();
    // Exact sysfs status vocabulary; garbage status is no
    // readout, not a discharging battery.
    if !["Charging", "Discharging", "Full", "Not charging", "Unknown"]
        .iter()
        .any(|s| status.eq_ignore_ascii_case(s))
    {
        return None;
    }
    // The name becomes a path component in `source`; a
    // traversal name must not mint a fake sysfs path.
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || name.starts_with('.')
    {
        return None;
    }
    // Incoherent status/capacity (proof13/proof24): "Full"
    // below 90% (real full reports 95-100) or "Not charging"
    // at 0% is a broken/forged readout, not a plugged-in
    // full battery that suppresses low-battery logic.
    if (percent < 90 && status.eq_ignore_ascii_case("Full"))
        || (percent == 0 && status.eq_ignore_ascii_case("Not charging"))
    {
        return None;
    }
    Some(Battery {
        percent,
        charging: status.eq_ignore_ascii_case("Charging"),
        // Only known AC states prove plugged; Unknown/garbage
        // must not suppress low-battery logic.
        plugged: ["Charging", "Full", "Not charging"]
            .iter()
            .any(|s| status.eq_ignore_ascii_case(s)),
        minutes_left: None,
        source: format!("/sys/class/power_supply/{name}"),
    })
}

/// Estimate minutes from energy/power or charge/current pairs
/// (micro-units in sysfs; the ratio is unit-free).
pub fn estimate_minutes(remaining: f64, rate: f64) -> Option<u32> {
    if !remaining.is_finite() || !rate.is_finite() || remaining <= 0.0 || rate <= 0.0 {
        return None;
    }
    let minutes = (remaining / rate * 60.0).round();
    if !minutes.is_finite() || minutes < 1.0 {
        return None;
    }
    // Beyond a week the estimate is noise from a near-zero
    // rate: refuse, never clamp into a plausible runtime
    // (proof18).
    if minutes > 7.0 * 24.0 * 60.0 {
        return None;
    }
    Some(minutes as u32)
}

/// /sys/class/backlight/*/actual_brightness over max_brightness.
pub fn parse_brightness(actual: &str, max: &str) -> Option<u8> {
    // sysfs integers in canonical decimal only: float /
    // scientific / signed spellings are not brightness values.
    let canonical = |v: &str| -> Option<u64> {
        let v = v.trim();
        if v.is_empty()
            || v.len() > 10
            || !v.bytes().all(|b| b.is_ascii_digit())
            || (v.len() > 1 && v.starts_with('0'))
        {
            return None;
        }
        v.parse().ok()
    };
    let a = canonical(actual)?;
    let m = canonical(max)?;
    // actual > max is incoherent, not "100%": refuse rather
    // than clamp a forged/broken readout into full bright.
    if m == 0 || a > m {
        return None;
    }
    let pct = ((a as f64 / m as f64) * 100.0).round() as u8;
    // A lit panel (actual > 0) rounding to 0% is a readout
    // too coarse to state as a percent, not "off" (proof13).
    if a > 0 && pct == 0 {
        return None;
    }
    Some(pct)
}

/// /proc/loadavg: "0.52 0.58 0.59 2/123 4567".
pub fn parse_loadavg(s: &str) -> Option<(f32, f32, f32)> {
    // Exact /proc shape: three plain decimals, running/total,
    // last pid. Trailing junk, exponents and signed spellings
    // are not a loadavg readout.
    let fields: Vec<&str> = s.split_whitespace().collect();
    if fields.len() != 5 {
        return None;
    }
    let plain = |v: &str| -> Option<f32> {
        let (whole, frac) = v.split_once('.')?;
        if whole.is_empty()
            || frac.is_empty()
            || frac.len() > 6
            || !whole.bytes().all(|b| b.is_ascii_digit())
            || !frac.bytes().all(|b| b.is_ascii_digit())
            || (whole.len() > 1 && whole.starts_with('0'))
        {
            return None;
        }
        let value: f32 = v.parse().ok()?;
        (value.is_finite() && value <= 100_000.0).then_some(value)
    };
    let canonical = |v: &str| {
        !v.is_empty()
            && v.bytes().all(|b| b.is_ascii_digit())
            && !(v.len() > 1 && v.starts_with('0'))
    };
    let (running, total) = fields[3].split_once('/')?;
    if !canonical(running) || !canonical(total) || !canonical(fields[4]) {
        return None;
    }
    // Coherence: running cannot exceed total, total and the
    // last pid are never zero in a real /proc/loadavg.
    let (running, total, pid): (u64, u64, u64) = (
        running.parse().ok()?,
        total.parse().ok()?,
        fields[4].parse().ok()?,
    );
    if total == 0 || running > total || pid == 0 || pid > u64::from(u32::MAX) {
        return None;
    }
    Some((plain(fields[0])?, plain(fields[1])?, plain(fields[2])?))
}

/// rfkill state file: 0 = unblocked, 1 = soft-blocked,
/// 2 = hard-blocked.
pub fn parse_rfkill_state(s: &str) -> Option<bool> {
    match s.strip_suffix('\n').unwrap_or(s) {
        "0" => Some(false),
        "1" | "2" => Some(true),
        _ => None,
    }
}

pub fn probe_linux() -> Probe {
    let mut p = Probe::default();
    let mut rows: Vec<Readout> = Vec::new();
    let mut row = |label: &str, value: String, source: &str, available: bool| {
        rows.push(Readout {
            label: label.into(),
            value,
            source: source.into(),
            available,
        });
    };

    // Battery.
    let ps = Path::new("/sys/class/power_supply");
    for name in list(ps) {
        let dir = ps.join(&name);
        if read(&dir.join("type")).as_deref() == Some("Battery") {
            if let (Some(cap), Some(st)) = (read(&dir.join("capacity")), read(&dir.join("status")))
            {
                let mut bat = parse_battery(&cap, &st, &name);
                if let Some(b) = bat.as_mut() {
                    // Time estimate from energy_now/power_now or
                    // charge_now/current_now when present. That
                    // ratio is time-to-empty; while charging use
                    // (full-now)/rate, never label it time-to-full
                    // from the discharging ratio.
                    // Canonical sysfs integers only: free-form
                    // f64 spellings (1e9, +5, 007, inf) are
                    // not energy readings (proof18).
                    let num = |f: &str| {
                        read(&dir.join(f)).and_then(|s| {
                            let s = s.trim();
                            if s.is_empty()
                                || s.len() > 19
                                || !s.bytes().all(|b| b.is_ascii_digit())
                                || (s.len() > 1 && s.starts_with('0'))
                            {
                                return None;
                            }
                            s.parse::<f64>().ok().filter(|v| v.is_finite())
                        })
                    };
                    b.minutes_left = if b.charging {
                        match (num("energy_full"), num("energy_now"), num("power_now")) {
                            (Some(full), Some(now), Some(w)) if full > now => {
                                estimate_minutes(full - now, w)
                            }
                            _ => {
                                match (num("charge_full"), num("charge_now"), num("current_now")) {
                                    (Some(full), Some(now), Some(i)) if full > now => {
                                        estimate_minutes(full - now, i)
                                    }
                                    _ => None,
                                }
                            }
                        }
                    } else {
                        match (num("energy_now"), num("power_now")) {
                            (Some(e), Some(w)) => estimate_minutes(e, w),
                            _ => match (num("charge_now"), num("current_now")) {
                                (Some(c), Some(i)) => estimate_minutes(c, i),
                                _ => None,
                            },
                        }
                    };
                }
                if bat.is_some() {
                    p.battery = bat;
                    break;
                }
                // Invalid first battery must not hide a valid second.
            }
        }
    }
    match &p.battery {
        Some(b) => row("Battery", b.label(), &b.source.clone(), true),
        None => row(
            "Battery",
            "No battery found (desktop or VM)".into(),
            "/sys/class/power_supply",
            false,
        ),
    }

    // Backlight.
    let bl = Path::new("/sys/class/backlight");
    for name in list(bl) {
        let dir = bl.join(&name);
        if let (Some(a), Some(m)) = (
            read(&dir.join("actual_brightness")),
            read(&dir.join("max_brightness")),
        ) {
            p.brightness_pct = parse_brightness(&a, &m);
            if p.brightness_pct.is_some() {
                row(
                    "Brightness",
                    format!("{}%", p.brightness_pct.unwrap()),
                    &format!("/sys/class/backlight/{name}"),
                    true,
                );
                break;
            }
        }
    }
    if p.brightness_pct.is_none() {
        row(
            "Brightness",
            "No backlight device (external display or VM)".into(),
            "/sys/class/backlight",
            false,
        );
    }

    // Network interfaces: wireless ones have a `wireless` or
    // `phy80211` entry; operstate says up/down.
    let net = Path::new("/sys/class/net");
    for name in list(net) {
        let dir = net.join(&name);
        if dir.join("wireless").exists() || dir.join("phy80211").exists() {
            p.wifi_present = true;
            p.wifi_up = read(&dir.join("operstate")).as_deref() == Some("up");
            p.wifi_iface = Some(name.clone());
            break;
        }
    }
    if p.wifi_present {
        row(
            "Wi-Fi",
            format!(
                "{} ({})",
                p.wifi_iface.clone().unwrap_or_default(),
                if p.wifi_up { "up" } else { "down" }
            ),
            "/sys/class/net",
            true,
        );
    } else {
        let ifaces = list(net);
        row(
            "Wi-Fi",
            format!("No wireless interface; present: {}", ifaces.join(", ")),
            "/sys/class/net",
            false,
        );
    }

    // Bluetooth adapters.
    let bt = list(Path::new("/sys/class/bluetooth"));
    p.bluetooth_present = !bt.is_empty();
    if p.bluetooth_present {
        row(
            "Bluetooth",
            format!("Adapter {}", bt.join(", ")),
            "/sys/class/bluetooth",
            true,
        );
    } else {
        row(
            "Bluetooth",
            "No adapter found".into(),
            "/sys/class/bluetooth",
            false,
        );
    }

    // rfkill (airplane derivation: blocked only if every radio is).
    let rf = Path::new("/sys/class/rfkill");
    let radios = list(rf);
    if radios.is_empty() {
        row(
            "Airplane (rfkill)",
            "No rfkill radios exposed".into(),
            "/sys/class/rfkill",
            false,
        );
    } else {
        let states: Vec<Option<bool>> = radios
            .iter()
            .map(|n| read(&rf.join(n).join("state")).and_then(|s| parse_rfkill_state(&s)))
            .collect();
        p.rfkill_blocked = if states.iter().any(|s| s.is_none()) {
            None // unknown radio state is not "not blocked"
        } else {
            Some(states.iter().all(|s| *s == Some(true)))
        };
        row(
            "Airplane (rfkill)",
            format!(
                "{} radio(s), {}",
                radios.len(),
                match p.rfkill_blocked {
                    Some(true) => "all blocked",
                    Some(false) => "not all blocked",
                    None => "state unknown",
                }
            ),
            "/sys/class/rfkill",
            true,
        );
    }

    // CPU governor hints at the active power profile.
    let gov = read(Path::new(
        "/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor",
    ));
    p.cpu_governor = gov.clone();
    match &gov {
        Some(g) => row(
            "CPU governor",
            g.clone(),
            "/sys/devices/system/cpu/cpu0/cpufreq",
            true,
        ),
        None => row(
            "CPU governor",
            "Not exposed (VM or no cpufreq)".into(),
            "/sys/devices/system/cpu/cpu0/cpufreq",
            false,
        ),
    }

    // Volume has no plain /proc or /sys readout; PipeWire/Pulse
    // is a socket protocol. Say so instead of inventing a number.
    row(
        "Volume",
        "No /proc/sys readout; PipeWire".into(),
        "wpctl (planned backend)",
        false,
    );

    p.load_avg = read(Path::new("/proc/loadavg")).and_then(|s| parse_loadavg(&s));
    if let Some((a, b, c)) = p.load_avg {
        row(
            "Load average",
            format!("{a:.2} {b:.2} {c:.2}"),
            "/proc/loadavg",
            true,
        );
    }

    p.readouts = rows;
    p
}

impl Probe {
    /// Seed a QuickState from real readouts where available;
    /// absent hardware keeps the model default and the UI labels
    /// it as such (never presented as measured).
    pub fn seed_state(&self, state: &mut QuickState) {
        if let Some(b) = &self.battery {
            state.battery = Some(b.clone());
        }
        // Brightness seeding is deferred past repair below
        // (proof23): a dark panel (0) is a real reading the
        // summary reports unknown, not the 5% floor, and a
        // forged >100 is unknown, not full brightness.
        let seed_brightness = self.brightness_pct;
        // Adapter presence / interface operstate do not prove
        // radio power (unassociated wifi is operstate down with
        // the radio on; a present BT adapter may be powered
        // off). Only rfkill-blocked (below) is a power fact.
        let _ = (self.wifi_present, self.wifi_up, self.bluetooth_present);
        if let Some(blocked) = self.rfkill_blocked {
            if state.airplane != blocked {
                // Go through apply so unblocking restores the
                // saved radios instead of repair_invariants
                // discarding them, and blocking remembers them.
                state.apply(&crate::model::Change::Toggle(
                    crate::model::Toggle::Airplane,
                    blocked,
                ));
            }
        }
        // Governor is a hint, not the power profile (ppd often
        // leaves the governor alone); never overwrite the
        // persisted/actual profile from it.
        let _ = &self.cpu_governor;
        // Seeding can combine readouts into an inconsistent
        // state (rfkill blocked while an interface reports up);
        // repair cross-toggle invariants before anyone renders it.
        state.repair_invariants();
        match seed_brightness {
            Some(0) => state.brightness = 0,
            Some(v) if v <= 100 => state.brightness = v.clamp(5, 100),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn battery_parse() {
        let b = parse_battery("82\n", "Discharging", "BAT0").unwrap();
        assert_eq!(b.percent, 82);
        assert!(!b.charging && !b.plugged);
        let c = parse_battery("55", "Charging", "BAT1").unwrap();
        assert!(c.charging && c.plugged);
        assert!(parse_battery("x", "Charging", "BAT0").is_none());
    }

    #[test]
    fn brightness_and_load_and_rfkill_parse() {
        assert_eq!(parse_brightness("750", "1000"), Some(75));
        assert_eq!(parse_brightness("0", "0"), None);
        assert_eq!(
            parse_loadavg("0.52 0.58 0.59 2/123 4567"),
            Some((0.52, 0.58, 0.59))
        );
        assert_eq!(parse_rfkill_state("0"), Some(false));
        assert_eq!(parse_rfkill_state("1"), Some(true));
        assert_eq!(parse_rfkill_state("2"), Some(true));
        assert_eq!(parse_rfkill_state("?"), None);
        assert_eq!(estimate_minutes(30_000_000.0, 10_000_000.0), Some(180));
        assert_eq!(estimate_minutes(1.0, 0.0), None);
    }

    #[test]
    fn probe_never_panics_and_labels_sources() {
        let p = probe_linux();
        assert!(!p.readouts.is_empty());
        for r in &p.readouts {
            assert!(!r.source.is_empty(), "{}", r.label);
        }
        let mut s = QuickState::default();
        p.seed_state(&mut s);
    }
    #[test]
    fn hostile_probe_values_are_refused_not_displayed() {
        assert!(parse_battery("150", "Charging", "BAT0").is_none());
        // Proof12: over-100 capacity refuses, never clamps.
        assert!(parse_battery("999999999999", "Charging", "BAT0").is_none());
        assert!(parse_battery("-5", "Charging", "BAT0").is_none());
        assert!(parse_battery("NaN", "Charging", "BAT0").is_none());
        assert_eq!(estimate_minutes(f64::NAN, 10.0), None);
        assert_eq!(estimate_minutes(10.0, f64::INFINITY), None);
        assert_eq!(estimate_minutes(1e18, 1.0), None);
        assert_eq!(parse_brightness("-1", "100"), None);
        assert_eq!(parse_brightness("nan", "100"), None);
        assert_eq!(parse_brightness("50", "inf"), None);
        assert_eq!(parse_brightness("150", "100"), None); // proof12: no clamp
        assert_eq!(parse_loadavg("nan 0.1 0.2 1/2 3"), None);
        assert_eq!(parse_loadavg("-1 0.1 0.2 1/2 3"), None);
        assert_eq!(parse_loadavg("inf 0.1 0.2 1/2 3"), None);
    }

    #[test]
    fn depth_unknown_battery_status_and_adapter_presence_are_not_claims() {
        let b = parse_battery("50", "Unknown", "BAT0").unwrap();
        assert!(!b.plugged && !b.charging);
        // Proof12: garbage status is no readout at all.
        assert!(parse_battery("50", "garbage", "BAT0").is_none());
        assert!(parse_battery("50", "Not charging", "BAT0").unwrap().plugged);
        assert!(parse_battery("99", "Full", "BAT0").unwrap().plugged);
        let probe = Probe {
            bluetooth_present: true,
            ..Default::default()
        };
        let mut state = QuickState::default();
        state.bluetooth = false;
        probe.seed_state(&mut state);
        assert!(
            !state.bluetooth,
            "adapter present does not prove powered on"
        );
    }

    #[test]
    fn seed_state_repairs_invariants_and_keeps_profile() {
        let probe = Probe {
            wifi_present: true,
            wifi_up: true,
            rfkill_blocked: Some(true),
            cpu_governor: Some("some-future-governor".into()),
            ..Default::default()
        };
        let mut state = QuickState::default();
        state.power_profile = crate::model::PowerProfile::Performance;
        probe.seed_state(&mut state);
        assert!(state.airplane);
        assert!(!state.wifi, "airplane invariant repaired after seeding");
        assert_eq!(state.saved_radios(), Some((true, false)));
        assert_eq!(
            state.power_profile,
            crate::model::PowerProfile::Performance,
            "unknown governor must not overwrite the profile"
        );
        let probe = Probe {
            cpu_governor: Some("schedutil".into()),
            ..Default::default()
        };
        probe.seed_state(&mut state);
        assert_eq!(
            state.power_profile,
            crate::model::PowerProfile::Performance,
            "governor is a hint, not the profile"
        );
    }
}

#[cfg(test)]
mod proof7_tests {
    use super::*;
    use crate::model::Change;
    #[test]
    fn proof7_seed_unblocked_restores_saved_radios() {
        let mut state = QuickState::default(); // wifi on, bt off
        state.apply(&Change::Toggle(crate::model::Toggle::Airplane, true));
        assert!(state.airplane && !state.wifi);
        assert_eq!(state.saved_radios(), Some((true, false)));
        let p = Probe {
            rfkill_blocked: Some(false),
            ..Default::default()
        };
        p.seed_state(&mut state);
        assert!(!state.airplane);
        assert!(state.wifi, "saved radio state destroyed by seeding");
        assert_eq!(state.saved_radios(), None);
    }
}

#[cfg(test)]
mod proof10_tests {
    use super::*;
    #[test]
    fn proof10_probe_canonical_sysfs_numbers() {
        assert!(parse_battery("+50", "Charging", "BAT0").is_none());
        assert!(parse_battery("050", "Charging", "BAT0").is_none());
        assert_eq!(parse_brightness("750", "1000"), Some(75));
        assert_eq!(parse_brightness("+750", "1000"), None);
        assert_eq!(parse_brightness("7.5e2", "1000"), None);
        assert_eq!(parse_brightness("750.0", "1000"), None);
        assert_eq!(parse_rfkill_state("01"), None);
        assert_eq!(parse_rfkill_state("+1"), None);
        assert_eq!(parse_rfkill_state("1\n"), Some(true));
    }
    #[test]
    fn proof10_loadavg_exact_shape() {
        assert_eq!(
            parse_loadavg("0.52 0.58 0.59 2/123 4567"),
            Some((0.52, 0.58, 0.59))
        );
        assert_eq!(parse_loadavg("0.52 0.58 0.59 2/123 4567 junk"), None);
        assert_eq!(parse_loadavg("0.52 0.58 0.59"), None);
        assert_eq!(parse_loadavg("5.2e-1 0.58 0.59 2/123 4567"), None);
        assert_eq!(parse_loadavg("+0.52 0.58 0.59 2/123 4567"), None);
        assert_eq!(parse_loadavg("0.52 0.58 0.59 2/123 +4567"), None);
    }
}

#[cfg(test)]
mod proof12_tests {
    use super::*;

    #[test]
    fn proof12_probe_clamps_and_garbage_status_refused() {
        assert!(
            parse_battery("150", "Charging", "BAT0").is_none(),
            "capacity clamped"
        );
        assert!(
            parse_battery("50", "garbage", "BAT0").is_none(),
            "garbage status yielded battery"
        );
        assert!(
            parse_battery("50", "Charging", "../../etc").is_none(),
            "hostile name interpolated"
        );
        assert!(
            parse_brightness("150", "100").is_none(),
            "brightness clamped"
        );
        assert!(
            parse_loadavg("0.10 0.20 0.30 999/1 0").is_none(),
            "running>total/pid0 accepted"
        );
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    #[test]
    fn proof13_probe_incoherent_readouts_refused() {
        assert!(
            parse_battery("0", "Full", "BAT0").is_none(),
            "full at 0% accepted"
        );
        assert_ne!(
            parse_brightness("1", "1000"),
            Some(0),
            "lit panel reported 0%"
        );
        assert_eq!(
            parse_loadavg("0.10 0.20 0.30 1/100 999999999999"),
            None,
            "pid above u32 accepted"
        );
    }
}

#[cfg(test)]
mod proof18_tests {
    use super::*;

    #[test]
    fn proof18_estimate_minutes_refuses_implausible_not_clamps() {
        assert_eq!(estimate_minutes(1.0e12, 1.0), None);
        assert_eq!(estimate_minutes(60.0, 1.0), Some(3600));
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_seed_brightness_dark_and_forged_not_clamped() {
        let mut s = QuickState::default();
        Probe {
            brightness_pct: Some(0),
            ..Default::default()
        }
        .seed_state(&mut s);
        assert_eq!(s.brightness, 0, "dark panel seeded as floor brightness");
        let mut s = QuickState::default();
        Probe {
            brightness_pct: Some(255),
            ..Default::default()
        }
        .seed_state(&mut s);
        assert_eq!(s.brightness, 70, "forged 255 seeded as full brightness");
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_battery_full_at_low_percent_not_plugged_full() {
        assert!(
            parse_battery("20", "Full", "BAT0").is_none(),
            "20% Full claimed full"
        );
        assert!(parse_battery("89", "Full", "BAT0").is_none());
        assert!(
            parse_battery("0", "Not charging", "BAT0").is_none(),
            "0% not-charging claimed plugged"
        );
        assert!(parse_battery("99", "Full", "BAT0").is_some());
    }
}
