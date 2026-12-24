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
    // One trailing newline is the sysfs shape. Trimming here
    // would launder padded/format-spoofed contents into the
    // canonical values the strict parsers below demand.
    let text = text.strip_suffix('\n').unwrap_or(&text);
    if text.is_empty() || text.trim() != text || text.chars().any(is_format_spoof) {
        return None;
    }
    Some(text.to_string())
}
fn is_format_spoof(c: char) -> bool {
    c.is_control()
        || (c as u32 & 0xffff) >= 0xfffe
        || matches!(c,
        '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}' | '\u{1160}'
        | '\u{17b4}' | '\u{17b5}' | '\u{180b}'..='\u{180f}'
        | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
        | '\u{fff9}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
        | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}')
}
fn clean_name(name: &str) -> String {
    name.chars()
        .take(128)
        .map(|c| if is_format_spoof(c) { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_string()
}
fn list(dir: &Path) -> Vec<String> {
    // Only plain sysfs entry names, exactly as on disk: a name
    // that cleaning would change (format payload, spaces) must
    // not be joined back into a path naming a different entry.
    let plain = |n: &str| {
        !n.is_empty()
            && n.len() <= 64
            && !n.starts_with(['.', '-'])
            && !n.contains("..")
            && n.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    };
    let mut out: Vec<String> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.take(65_536)
                .filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| plain(n) && clean_name(n) == *n)
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out.dedup();
    out.truncate(4096);
    out
}

/// Canonical unsigned decimal as sysfs/proc write it: no sign,
/// no leading zeros, no fraction/exponent.
fn canon_u64(s: &str) -> Option<u64> {
    // One trailing newline is the sysfs file shape; padding is not.
    let s = s.strip_suffix('\n').unwrap_or(s);
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

/// Canonical non-negative decimal (loadavg shape): `0`, `12`,
/// `0.52`; no sign, exponent, leading zeros, or bare dot.
fn canon_decimal(s: &str) -> Option<f32> {
    let (int, frac) = match s.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (s, None),
    };
    if int.is_empty()
        || int.len() > 6
        || !int.bytes().all(|b| b.is_ascii_digit())
        || (int.len() > 1 && int.starts_with('0'))
        || frac.is_some_and(|f| f.len() != 2 || !f.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let v: f32 = s.parse().ok()?;
    (v.is_finite() && v >= 0.0).then_some(v)
}

/// /sys/class/power_supply/BAT*/capacity + status (+ time hints).
pub fn parse_battery(capacity: &str, status: &str, name: &str) -> Option<Battery> {
    // The name becomes a displayed source path: a plain sysfs
    // entry name only, never a path escape.
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return None;
    }
    // Canon spelling (main) + proof12 refusal: over-100 is a
    // broken/forged readout, not "full" to clamp into; exact
    // sysfs status vocabulary only, garbage is no readout.
    let raw = canon_u64(capacity)?;
    if raw > 100 {
        return None;
    }
    let percent = raw as u8;
    let status = status.strip_suffix('\n').unwrap_or(status);
    if !matches!(
        status,
        "Charging" | "Discharging" | "Full" | "Not charging" | "Unknown"
    ) {
        return None;
    }
    // Incoherent status/capacity (proof13/proof24): "Full"
    // below 90% (real full reports 95-100) or "Not charging"
    // at 0% is a broken/forged readout, not a plugged-in
    // full battery that suppresses low-battery logic.
    if (percent < 90 && status == "Full") || (percent == 0 && status == "Not charging") {
        return None;
    }
    Some(Battery {
        percent,
        // sysfs status strings are exact-case; a padded or
        // lowercased variant is unknown, not charging evidence.
        charging: status == "Charging",
        // Only known AC states prove plugged; Unknown/garbage
        // must not suppress low-battery logic.
        plugged: matches!(status, "Charging" | "Full" | "Not charging"),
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
    // Canon spelling (main); proof12: actual > max is
    // incoherent, refuse rather than clamp to full bright.
    let a = canon_u64(actual)?;
    let m = canon_u64(max)?;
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
    // Exact /proc shape: three loads, running/total, last pid.
    // Missing/extra/garbage tail fields are not a readout.
    let s = s.strip_suffix('\n').unwrap_or(s);
    if s.trim() != s || s.contains('\t') || s.contains("  ") {
        return None;
    }
    let fields: Vec<&str> = s.split(' ').collect();
    if fields.iter().take(3).any(|f| !f.contains('.')) {
        return None;
    }
    if fields.len() != 5 {
        return None;
    }
    let canon_u32 = |v: &str| -> Option<u32> {
        if v.is_empty()
            || v.len() > 10
            || !v.bytes().all(|b| b.is_ascii_digit())
            || (v.len() > 1 && v.starts_with('0'))
        {
            return None;
        }
        v.parse().ok()
    };
    let (running, total) = fields[3].split_once('/')?;
    let (running, total, pid) = (
        canon_u32(running)?,
        canon_u32(total)?,
        canon_u32(fields[4])?,
    );
    // Kernel counts are consistent: at least the reading task
    // runs, total covers running, last pid is a real pid.
    if running == 0 || total < running || pid == 0 {
        return None;
    }
    let values: (f32, f32, f32) = (
        canon_decimal(fields[0])?,
        canon_decimal(fields[1])?,
        canon_decimal(fields[2])?,
    );
    // "nan"/"inf"/negative load averages parse as floats but are
    // not readouts; refuse them instead of displaying nonsense.
    // Values above 100k are likewise not a loadavg readout.
    if [values.0, values.1, values.2]
        .iter()
        .all(|v| v.is_finite() && *v >= 0.0 && *v <= 100_000.0)
    {
        Some(values)
    } else {
        None
    }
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
                    let num = |f: &str| {
                        read(&dir.join(f))
                            .and_then(|s| canon_u64(&s))
                            .map(|v| v as f64)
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
    ))
    .filter(|g| {
        !g.is_empty()
            && g.len() <= 32
            && g.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
    });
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
            let mut b = b.clone();
            b.percent = b.percent.min(100);
            state.battery = Some(b);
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
    fn proof41_probe_values_canonical_decimal_only() {
        assert!(parse_battery("+50", "Charging", "BAT0").is_none());
        assert!(parse_battery("050", "Charging", "BAT0").is_none());
        assert_eq!(parse_brightness("75.0", "100"), None);
        assert_eq!(parse_brightness("1e2", "1000"), None);
        assert_eq!(parse_brightness("+75", "100"), None);
        assert_eq!(parse_brightness("075", "100"), None);
        assert_eq!(parse_loadavg("1e2 0.1 0.2 1/2 3"), None);
        assert_eq!(parse_loadavg("+1.0 0.1 0.2 1/2 3"), None);
        assert_eq!(parse_loadavg("01.0 0.1 0.2 1/2 3"), None);
        assert_eq!(parse_loadavg(".5 0.1 0.2 1/2 3"), None);
        assert_eq!(parse_loadavg("1. 0.1 0.2 1/2 3"), None);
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
    #[test]
    fn proof62_loadavg_exact_shape_and_battery_name_safe() {
        assert_eq!(parse_loadavg("0.52 0.58 0.59"), None);
        assert_eq!(parse_loadavg("0.52 0.58 0.59 2/123 4567 extra"), None);
        assert_eq!(parse_loadavg("0.52 0.58 0.59 garbage 4567"), None);
        assert_eq!(parse_loadavg("0.52 0.58 0.59 2/123 +4567"), None);
        assert!(parse_battery("50", "Charging", "../evil").is_none());
        assert!(parse_battery("50", "Charging", "BAT 0").is_none());
        assert!(parse_battery("50", "Charging", "").is_none());
    }
}

#[cfg(test)]
mod proof82_tests {
    use super::*;
    #[test]
    fn proof82_probe_canonical_values_and_seed_coherence() {
        // sysfs status is exact-case; padded/lowercase is not a
        // readout at all (proof12 garbage-status refusal is
        // stricter than main's unknown-but-present battery).
        for st in ["charging", " Charging", "CHARGING"] {
            assert!(parse_battery("50", st, "BAT0").is_none(), "{st:?}");
        }
        assert!(parse_battery(" 50", "Charging", "BAT0").is_none());
        assert_eq!(parse_brightness(" 75", "100"), None);
        assert_eq!(parse_rfkill_state(" 1"), None);
        // /proc/loadavg: single spaces, two-decimal loads.
        assert_eq!(parse_loadavg("0.5 0.58 0.59 2/123 4567"), None);
        assert_eq!(parse_loadavg("0.52  0.58 0.59 2/123 4567"), None);
        assert_eq!(parse_loadavg("0.52\t0.58 0.59 2/123 4567"), None);
        // A directly-constructed hostile probe cannot seed an
        // out-of-range panel state.
        let probe = Probe {
            brightness_pct: Some(200),
            battery: Some(crate::model::Battery {
                percent: 200,
                charging: false,
                plugged: false,
                minutes_left: None,
                source: "x".into(),
            }),
            ..Default::default()
        };
        let mut state = QuickState::default();
        probe.seed_state(&mut state);
        // Proof18/23 contract supersedes proof82 clamping for
        // brightness: a forged >100 seed is unknown, so the
        // default stands instead of a plausible full panel.
        assert_eq!(state.brightness, QuickState::default().brightness);
        assert_eq!(state.battery.unwrap().percent, 100);
    }

    #[test]
    fn proof101_probe_canonical_extended_format_set() {
        for c in [
            '\u{115f}',
            '\u{1160}',
            '\u{17b4}',
            '\u{17b5}',
            '\u{180b}',
            '\u{2028}',
            '\u{206a}',
            '\u{2800}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{1bca0}',
            '\u{1d173}',
            '\u{e0000}',
            '\u{e0041}',
            '\u{e0100}',
        ] {
            assert!(
                !clean_name(&format!("a{c}b")).contains(c),
                "U+{:04X}",
                c as u32
            );
        }
    }
}

#[cfg(test)]
mod proof109_tests {
    use super::*;
    #[test]
    fn proof109_canonical_parity_extra_format_set() {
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
            assert_eq!(clean_name(&format!("a{c}b")), "a b", "{c:?}");
        }
    }
}

#[cfg(test)]
mod proof124_tests {
    use super::*;
    #[test]
    fn proof124_loadavg_counts_consistent() {
        for bad in [
            "0.52 0.58 0.59 5/2 4567",
            "0.52 0.58 0.59 0/123 4567",
            "0.52 0.58 0.59 2/0 4567",
            "0.52 0.58 0.59 2/123 0",
        ] {
            assert_eq!(parse_loadavg(bad), None, "{bad}");
        }
        assert!(parse_loadavg("0.52 0.58 0.59 1/1 1").is_some());
    }
    #[test]
    fn proof124_read_does_not_trim_padding_into_canonical() {
        let dir = std::env::temp_dir().join(format!("crabby-qs-proof124-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("capacity");
        std::fs::write(&f, "82\n").unwrap();
        assert_eq!(read(&f).as_deref(), Some("82"));
        for bad in [
            " 82\n",
            "82 \n",
            "82\n\n",
            "\t82\n",
            "82\r\n",
            "8\u{202e}2\n",
        ] {
            std::fs::write(&f, bad).unwrap();
            assert_eq!(read(&f), None, "{bad:?}");
        }
        std::fs::write(&f, "Not charging\n").unwrap();
        assert_eq!(read(&f).as_deref(), Some("Not charging"));
        let _ = std::fs::remove_dir_all(&dir);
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
