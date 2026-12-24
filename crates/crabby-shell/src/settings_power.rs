//! Crabby Settings: Power & Battery completeness model.
//!
//! Self-contained pure model (std only, no dependencies) covering
//! battery/AC readout, power profiles, screen/sleep/hibernate
//! timeouts, lid/power-button actions, battery saver, per-app battery
//! usage, charge limits, wake timers, session actions
//! (sleep/hibernate/restart/shutdown), energy reports, and semantic
//! agent get/set with permissions, confirmation, and audit.
//!
//! Honesty / safety rules:
//! - The Linux readout only *reads* `/sys/class/power_supply`; it
//!   never writes sysfs. A machine with no battery (desktop, VM)
//!   reports that plainly instead of inventing a percentage.
//! - The model itself executes nothing: profile, charge-limit,
//!   wake-timer, and session changes are [`PlannedCommand`]s (argv
//!   + privilege), and `execute_plan`/`ConfirmedPlan::execute`
//!   still refuse ([`EXECUTION_ENABLED`] is `false` for the model).
//!   The reviewed backend at the bottom of this file
//!   (`execute_plan_with` and friends) is what runs confirmed,
//!   allowlisted, unprivileged plans with read-back; Root steps
//!   (charge limits, governor, RTC wake) refuse there too.
//! - Shutdown/restart always need a typed confirmation phrase, even
//!   for an agent whose permission table says `Allow`; agent
//!   permission for any session action is capped at `Ask`.
//! - Settings rows say whether a value is a live readout, a stored
//!   preference, or a plan awaiting a backend.
//!
//! Persistence is a small `key=value` text format (one key per line,
//! `#` comments, unknown keys ignored for forward compatibility) so
//! it can be embedded in, or sit beside, the shell's settings file.
//! Invalid values fall back or clamp, so a hand-edited file can never
//! produce an unsafe configuration; [`PowerSettings::validate`]
//! reports every out-of-range or inconsistent value instead.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The *model* never executes commands; plans stay inert until
/// the backend executor (`execute_plan_with`) runs a confirmed,
/// allowlisted plan. This flag describes the model entry points.
pub const EXECUTION_ENABLED: bool = false;

// ------------------------------------------------------------------
// Validation ranges
// ------------------------------------------------------------------

pub const MIN_TIMEOUT_MIN: u32 = 1;
pub const MAX_TIMEOUT_MIN: u32 = 24 * 60;
pub const MIN_SAVER_THRESHOLD_PCT: u8 = 5;
pub const MAX_SAVER_THRESHOLD_PCT: u8 = 95;
pub const MIN_CHARGE_LIMIT_PCT: u8 = 50;
pub const MAX_CHARGE_LIMIT_PCT: u8 = 100;
pub const MIN_CRITICAL_PCT: u8 = 2;
pub const MAX_CRITICAL_PCT: u8 = 20;
pub const MIN_LOW_PCT: u8 = 5;
pub const MAX_LOW_PCT: u8 = 50;
pub const MAX_SESSION_DELAY_SECS: u32 = 3600;
pub const MAX_WAKE_TIMERS: usize = 32;
pub const MAX_APP_POLICIES: usize = 128;
pub const MAX_ENERGY_SAMPLES: usize = 10_080; // one week, per minute

// ------------------------------------------------------------------
// Battery / AC readout (Linux sysfs, read-only)
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatteryStatus {
    Charging,
    Discharging,
    Full,
    NotCharging,
    Unknown,
}

impl BatteryStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Charging => "Charging",
            Self::Discharging => "Discharging",
            Self::Full => "Full",
            Self::NotCharging => "Not charging",
            Self::Unknown => "Unknown",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Charging => "charging",
            Self::Discharging => "discharging",
            Self::Full => "full",
            Self::NotCharging => "not-charging",
            Self::Unknown => "unknown",
        }
    }
    /// Parse the kernel `status` file value (case-insensitive).
    pub fn from_sysfs(text: &str) -> Self {
        match text.trim().to_ascii_lowercase().as_str() {
            "charging" => Self::Charging,
            "discharging" => Self::Discharging,
            "full" => Self::Full,
            "not charging" => Self::NotCharging,
            _ => Self::Unknown,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatteryHealth {
    Good,
    Overheat,
    Dead,
    OverVoltage,
    UnspecifiedFailure,
    Cold,
    WatchdogTimerExpire,
    SafetyTimerExpire,
    Unknown,
}

impl BatteryHealth {
    pub fn label(self) -> &'static str {
        match self {
            Self::Good => "Good",
            Self::Overheat => "Overheating",
            Self::Dead => "Dead",
            Self::OverVoltage => "Over voltage",
            Self::UnspecifiedFailure => "Unspecified failure",
            Self::Cold => "Cold",
            Self::WatchdogTimerExpire => "Watchdog timer expired",
            Self::SafetyTimerExpire => "Safety timer expired",
            Self::Unknown => "Unknown",
        }
    }
    pub fn is_fault(self) -> bool {
        !matches!(self, Self::Good | Self::Unknown)
    }
    /// Parse the kernel `health` file value (case-insensitive).
    pub fn from_sysfs(text: &str) -> Self {
        match text.trim().to_ascii_lowercase().as_str() {
            "good" => Self::Good,
            "overheat" => Self::Overheat,
            "dead" => Self::Dead,
            "over voltage" => Self::OverVoltage,
            "unspec failure" => Self::UnspecifiedFailure,
            "cold" => Self::Cold,
            "watchdog timer expire" => Self::WatchdogTimerExpire,
            "safety timer expire" => Self::SafetyTimerExpire,
            _ => Self::Unknown,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatteryTechnology {
    LiIon,
    LiPoly,
    LiFe,
    NiMh,
    NiCd,
    Unknown,
}

impl BatteryTechnology {
    pub fn label(self) -> &'static str {
        match self {
            Self::LiIon => "Lithium-ion",
            Self::LiPoly => "Lithium polymer",
            Self::LiFe => "Lithium iron phosphate",
            Self::NiMh => "Nickel-metal hydride",
            Self::NiCd => "Nickel-cadmium",
            Self::Unknown => "Unknown",
        }
    }
    pub fn from_sysfs(text: &str) -> Self {
        match text.trim() {
            "Li-ion" => Self::LiIon,
            "Li-poly" => Self::LiPoly,
            "LiFe" => Self::LiFe,
            "NiMH" => Self::NiMh,
            "NiCd" => Self::NiCd,
            _ => Self::Unknown,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapacityLevel {
    Unknown,
    Critical,
    Low,
    Normal,
    High,
    Full,
}

impl CapacityLevel {
    pub fn label(self) -> &'static str {
        match self {
            Self::Unknown => "Unknown",
            Self::Critical => "Critical",
            Self::Low => "Low",
            Self::Normal => "Normal",
            Self::High => "High",
            Self::Full => "Full",
        }
    }
    pub fn from_sysfs(text: &str) -> Self {
        match text.trim().to_ascii_lowercase().as_str() {
            "critical" => Self::Critical,
            "low" => Self::Low,
            "normal" => Self::Normal,
            "high" => Self::High,
            "full" => Self::Full,
            _ => Self::Unknown,
        }
    }
}

/// One battery as read from sysfs. Every measured field is `Option`:
/// kernels, firmware, VMs, and desktops omit different subsets, and
/// `None` must render as "not reported", never as zero.
#[derive(Clone, Debug, PartialEq)]
pub struct BatteryInfo {
    /// Sysfs directory name, e.g. `BAT0`. Validated, path-safe.
    pub name: String,
    pub present: bool,
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    /// Whether a serial number exists. The value itself is not kept:
    /// it is an identifier a settings page does not need to display
    /// or an agent needs to read.
    pub has_serial: bool,
    pub technology: BatteryTechnology,
    pub status: BatteryStatus,
    pub health: BatteryHealth,
    pub capacity_level: CapacityLevel,
    /// Charge percentage 0..=100 (`capacity` file).
    pub capacity_pct: Option<u8>,
    pub cycle_count: Option<u32>,
    /// `voltage_now`, microvolts in sysfs, stored as millivolts.
    pub voltage_mv: Option<u32>,
    pub voltage_min_design_mv: Option<u32>,
    pub voltage_max_design_mv: Option<u32>,
    /// `energy_now`/`energy_full*`, microwatt-hours in sysfs,
    /// stored as milliwatt-hours.
    pub energy_now_mwh: Option<u64>,
    pub energy_full_mwh: Option<u64>,
    pub energy_full_design_mwh: Option<u64>,
    /// `charge_now`/`charge_full*` fallback (microamp-hours in
    /// sysfs, milliamp-hours here) for batteries without energy.
    pub charge_now_mah: Option<u64>,
    pub charge_full_mah: Option<u64>,
    pub charge_full_design_mah: Option<u64>,
    /// `power_now` (microwatts in sysfs) as milliwatts.
    pub power_now_mw: Option<u64>,
    /// `current_now` (microamps in sysfs) as milliamps.
    pub current_ma: Option<u64>,
    /// `temp`, tenths of a degree Celsius in sysfs.
    pub temp_deci_c: Option<i32>,
    /// Existing firmware charge thresholds, when the kernel exposes
    /// them (`charge_control_start/end_threshold`, percent).
    pub charge_start_threshold_pct: Option<u8>,
    pub charge_end_threshold_pct: Option<u8>,
}

impl BatteryInfo {
    pub fn empty(name: &str) -> Self {
        Self {
            name: name.to_string(),
            present: true,
            manufacturer: None,
            model: None,
            has_serial: false,
            technology: BatteryTechnology::Unknown,
            status: BatteryStatus::Unknown,
            health: BatteryHealth::Unknown,
            capacity_level: CapacityLevel::Unknown,
            capacity_pct: None,
            cycle_count: None,
            voltage_mv: None,
            voltage_min_design_mv: None,
            voltage_max_design_mv: None,
            energy_now_mwh: None,
            energy_full_mwh: None,
            energy_full_design_mwh: None,
            charge_now_mah: None,
            charge_full_mah: None,
            charge_full_design_mah: None,
            power_now_mw: None,
            current_ma: None,
            temp_deci_c: None,
            charge_start_threshold_pct: None,
            charge_end_threshold_pct: None,
        }
    }

    /// Wear estimate: full-charge capacity vs design capacity.
    /// `None` when either figure is unreported or design is zero.
    pub fn health_pct(&self) -> Option<u8> {
        let (full, design) = match (self.energy_full_mwh, self.energy_full_design_mwh) {
            (Some(f), Some(d)) => (f, d),
            _ => match (self.charge_full_mah, self.charge_full_design_mah) {
                (Some(f), Some(d)) => (f, d),
                _ => return None,
            },
        };
        if design == 0 {
            return None;
        }
        Some(((full.saturating_mul(100)) / design).min(100) as u8)
    }

    /// Minutes to empty (discharging) or to full (charging) from the
    /// instantaneous power draw. `None` without energy + power data,
    /// or when not charging/discharging; an estimate, labelled so.
    pub fn time_remaining_min(&self) -> Option<u32> {
        let power = self.power_now_mw.filter(|p| *p > 0)?;
        let remaining_mwh = match self.status {
            BatteryStatus::Discharging => self.energy_now_mwh?,
            BatteryStatus::Charging => self.energy_full_mwh?.saturating_sub(self.energy_now_mwh?),
            _ => return None,
        };
        Some((remaining_mwh.saturating_mul(60) / power).min(u32::MAX as u64) as u32)
    }

    pub fn summary(&self) -> String {
        if !self.present {
            return format!("{}: not present", self.name);
        }
        match self.capacity_pct {
            Some(pct) => format!("{}: {}%, {}", self.name, pct, self.status.label()),
            None => format!(
                "{}: charge not reported, {}",
                self.name,
                self.status.label()
            ),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcAdapter {
    pub name: String,
    /// `online` file: `None` when the kernel does not report it.
    pub online: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SupplyKind {
    Battery,
    Mains,
    Ups,
    Usb,
    Unknown,
}

impl SupplyKind {
    pub fn from_sysfs(text: &str) -> Self {
        match text.trim() {
            "Battery" => Self::Battery,
            "Mains" => Self::Mains,
            "UPS" => Self::Ups,
            "USB" | "USB_C" | "USB_PD" => Self::Usb,
            _ => Self::Unknown,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SnapshotSource {
    LinuxSysfs,
    /// Parsed from caller-supplied fixture data (tests, previews).
    Fixture,
    /// No readout available; the reason is user-presentable.
    Unavailable(String),
}

/// A point-in-time power readout. Empty `batteries` is a normal,
/// honest result on desktops and VMs.
#[derive(Clone, Debug, PartialEq)]
pub struct PowerSnapshot {
    pub batteries: Vec<BatteryInfo>,
    pub ac_adapters: Vec<AcAdapter>,
    pub source: SnapshotSource,
    pub read_at_unix: Option<i64>,
}

impl PowerSnapshot {
    pub fn unavailable(reason: &str) -> Self {
        Self {
            batteries: Vec::new(),
            ac_adapters: Vec::new(),
            source: SnapshotSource::Unavailable(reason.to_string()),
            read_at_unix: None,
        }
    }
    pub fn has_battery(&self) -> bool {
        self.batteries.iter().any(|b| b.present)
    }
    pub fn primary_battery(&self) -> Option<&BatteryInfo> {
        self.batteries.iter().find(|b| b.present)
    }
    /// `Some(true)` any adapter online, `Some(false)` adapters exist
    /// and all are offline, `None` nothing reported.
    pub fn on_ac(&self) -> Option<bool> {
        if self.ac_adapters.iter().any(|a| a.online == Some(true)) {
            Some(true)
        } else if self.ac_adapters.iter().any(|a| a.online == Some(false)) {
            Some(false)
        } else {
            None
        }
    }
    pub fn is_charging(&self) -> bool {
        self.batteries
            .iter()
            .any(|b| b.present && b.status == BatteryStatus::Charging)
    }
    /// One honest line for a header/tray tooltip.
    pub fn summary(&self) -> String {
        if let SnapshotSource::Unavailable(reason) = &self.source {
            return format!("Power status unavailable: {reason}");
        }
        match self.primary_battery() {
            None => match self.on_ac() {
                Some(true) => {
                    "No battery detected (desktop or virtual machine); on AC power".into()
                }
                _ => "No battery detected (desktop or virtual machine)".into(),
            },
            Some(b) => {
                let mut s = b.summary();
                if let Some(min) = b.time_remaining_min() {
                    s.push_str(&format!(
                        ", about {} remaining (estimate)",
                        fmt_minutes(min)
                    ));
                }
                s
            }
        }
    }
}

/// "2 h 5 min" / "45 min" / "1 h".
pub fn fmt_minutes(min: u32) -> String {
    match (min / 60, min % 60) {
        (0, m) => format!("{m} min"),
        (h, 0) => format!("{h} h"),
        (h, m) => format!("{h} h {m} min"),
    }
}

/// Sysfs supply names are short identifiers (`BAT0`, `AC`, `ucsi-…`).
/// Reject anything path-like before it reaches a file path or a
/// planned command argument.
pub fn valid_supply_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        && !name.starts_with('.')
}

fn parse_u64(text: &str) -> Option<u64> {
    // Canonical kernel spelling (optional trailing newline):
    // signed, leading-zero or padded values are not readings.
    let text = text.strip_suffix('\n').unwrap_or(text);
    if text.is_empty()
        || !text.bytes().all(|b| b.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return None;
    }
    text.parse::<u64>().ok()
}
fn parse_i64(text: &str) -> Option<i64> {
    let text = text.strip_suffix('\n').unwrap_or(text);
    let digits = text.strip_prefix('-').unwrap_or(text);
    if digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
        || text == "-0"
    {
        return None;
    }
    text.parse::<i64>().ok()
}
/// Micro-unit sysfs value -> milli-unit, rounding to nearest.
/// Checked: a near-u64::MAX counter must not overflow-panic
/// or wrap into a small plausible reading.
fn micro_to_milli(text: &str) -> Option<u64> {
    parse_u64(text)
        .and_then(|v| v.checked_add(500))
        .map(|v| v / 1000)
}
fn pct_field(text: &str) -> Option<u8> {
    // Over-range is corrupt, never clamped to a full battery.
    parse_u64(text)
        .and_then(|v| u8::try_from(v).ok())
        .filter(|v| *v <= 100)
}
fn u32_field(v: Option<u64>) -> Option<u32> {
    v.and_then(|v| u32::try_from(v).ok())
}

/// Files read per supply directory. A whitelist: never follow a
/// surprise sysfs entry, never read unbounded content.
pub const SUPPLY_FILES: &[&str] = &[
    "type",
    "present",
    "status",
    "health",
    "capacity",
    "capacity_level",
    "cycle_count",
    "technology",
    "manufacturer",
    "model_name",
    "serial_number",
    "voltage_now",
    "voltage_min_design",
    "voltage_max_design",
    "energy_now",
    "energy_full",
    "energy_full_design",
    "charge_now",
    "charge_full",
    "charge_full_design",
    "power_now",
    "current_now",
    "temp",
    "online",
    "charge_control_start_threshold",
    "charge_control_end_threshold",
];

/// Parse one supply directory from `(filename, contents)` pairs.
/// Pure and fixture-friendly; the sysfs reader below is a thin shell
/// over this. Returns `None` for an invalid name or unknown type.
pub fn parse_supply_files(
    name: &str,
    files: &[(&str, &str)],
) -> Option<(SupplyKind, Option<BatteryInfo>, Option<AcAdapter>)> {
    if !valid_supply_name(name) {
        return None;
    }
    // Duplicate keys are ambiguous: a duplicated field reads
    // as absent, and a duplicated type refuses the supply.
    if files.iter().filter(|(k, _)| *k == "type").count() > 1 {
        return None;
    }
    let get = |key: &str| {
        let mut it = files.iter().filter(|(k, _)| *k == key);
        match (it.next(), it.next()) {
            (Some((_, v)), None) => Some(*v),
            _ => None,
        }
    };
    let kind = SupplyKind::from_sysfs(get("type")?);
    match kind {
        SupplyKind::Battery | SupplyKind::Ups => {
            let mut b = BatteryInfo::empty(name);
            // Only an explicit "1" is present; junk is not.
            b.present = match get("present") {
                Some(v) => v.strip_suffix('\n').unwrap_or(v) == "1",
                None => true,
            };
            b.manufacturer = get("manufacturer").map(|v| v.trim().to_string());
            b.model = get("model_name").map(|v| v.trim().to_string());
            b.has_serial = get("serial_number").is_some_and(|v| !v.trim().is_empty());
            if let Some(v) = get("technology") {
                b.technology = BatteryTechnology::from_sysfs(v);
            }
            if let Some(v) = get("status") {
                b.status = BatteryStatus::from_sysfs(v);
            }
            if let Some(v) = get("health") {
                b.health = BatteryHealth::from_sysfs(v);
            }
            if let Some(v) = get("capacity_level") {
                b.capacity_level = CapacityLevel::from_sysfs(v);
            }
            b.capacity_pct = get("capacity").and_then(pct_field);
            b.cycle_count = u32_field(get("cycle_count").and_then(parse_u64));
            b.voltage_mv = u32_field(get("voltage_now").and_then(micro_to_milli));
            b.voltage_min_design_mv = u32_field(get("voltage_min_design").and_then(micro_to_milli));
            b.voltage_max_design_mv = u32_field(get("voltage_max_design").and_then(micro_to_milli));
            b.energy_now_mwh = get("energy_now").and_then(micro_to_milli);
            b.energy_full_mwh = get("energy_full").and_then(micro_to_milli);
            b.energy_full_design_mwh = get("energy_full_design").and_then(micro_to_milli);
            b.charge_now_mah = get("charge_now").and_then(micro_to_milli);
            b.charge_full_mah = get("charge_full").and_then(micro_to_milli);
            b.charge_full_design_mah = get("charge_full_design").and_then(micro_to_milli);
            b.power_now_mw = get("power_now").and_then(micro_to_milli);
            b.current_ma = get("current_now").and_then(micro_to_milli);
            b.temp_deci_c = get("temp")
                .and_then(parse_i64)
                .and_then(|v| i32::try_from(v).ok());
            b.charge_start_threshold_pct =
                get("charge_control_start_threshold").and_then(pct_field);
            b.charge_end_threshold_pct = get("charge_control_end_threshold").and_then(pct_field);
            if let (Some(start), Some(end)) =
                (b.charge_start_threshold_pct, b.charge_end_threshold_pct)
            {
                if start > end {
                    b.charge_start_threshold_pct = None;
                    b.charge_end_threshold_pct = None;
                }
            }
            Some((kind, Some(b), None))
        }
        SupplyKind::Mains | SupplyKind::Usb => {
            // Only exact 0/1 is a reading; junk is unknown,
            // not guessed offline.
            let online = get("online").and_then(|v| match v.strip_suffix('\n').unwrap_or(v) {
                "1" => Some(true),
                "0" => Some(false),
                _ => None,
            });
            Some((
                kind,
                None,
                Some(AcAdapter {
                    name: name.to_string(),
                    online,
                }),
            ))
        }
        SupplyKind::Unknown => None,
    }
}

/// Parse a kernel `uevent` blob (`POWER_SUPPLY_*=value` lines) into
/// the same model. Useful for fixtures captured from real laptops.
pub fn parse_uevent(
    name: &str,
    text: &str,
) -> Option<(SupplyKind, Option<BatteryInfo>, Option<AcAdapter>)> {
    let mut files: Vec<(&str, &str)> = Vec::new();
    // Map uevent keys onto sysfs filenames, then reuse one parser.
    const MAP: &[(&str, &str)] = &[
        ("POWER_SUPPLY_TYPE", "type"),
        ("POWER_SUPPLY_PRESENT", "present"),
        ("POWER_SUPPLY_STATUS", "status"),
        ("POWER_SUPPLY_HEALTH", "health"),
        ("POWER_SUPPLY_CAPACITY", "capacity"),
        ("POWER_SUPPLY_CAPACITY_LEVEL", "capacity_level"),
        ("POWER_SUPPLY_CYCLE_COUNT", "cycle_count"),
        ("POWER_SUPPLY_TECHNOLOGY", "technology"),
        ("POWER_SUPPLY_MANUFACTURER", "manufacturer"),
        ("POWER_SUPPLY_MODEL_NAME", "model_name"),
        ("POWER_SUPPLY_SERIAL_NUMBER", "serial_number"),
        ("POWER_SUPPLY_VOLTAGE_NOW", "voltage_now"),
        ("POWER_SUPPLY_VOLTAGE_MIN_DESIGN", "voltage_min_design"),
        ("POWER_SUPPLY_VOLTAGE_MAX_DESIGN", "voltage_max_design"),
        ("POWER_SUPPLY_ENERGY_NOW", "energy_now"),
        ("POWER_SUPPLY_ENERGY_FULL", "energy_full"),
        ("POWER_SUPPLY_ENERGY_FULL_DESIGN", "energy_full_design"),
        ("POWER_SUPPLY_CHARGE_NOW", "charge_now"),
        ("POWER_SUPPLY_CHARGE_FULL", "charge_full"),
        ("POWER_SUPPLY_CHARGE_FULL_DESIGN", "charge_full_design"),
        ("POWER_SUPPLY_POWER_NOW", "power_now"),
        ("POWER_SUPPLY_CURRENT_NOW", "current_now"),
        ("POWER_SUPPLY_TEMP", "temp"),
        ("POWER_SUPPLY_ONLINE", "online"),
        (
            "POWER_SUPPLY_CHARGE_CONTROL_START_THRESHOLD",
            "charge_control_start_threshold",
        ),
        (
            "POWER_SUPPLY_CHARGE_CONTROL_END_THRESHOLD",
            "charge_control_end_threshold",
        ),
    ];
    for line in text.lines().take(4096) {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        // Exact kernel key spelling; padded keys are not
        // uevent rows. Duplicates stay duplicated so the
        // supply parser can refuse them as ambiguous.
        if let Some((_, file)) = MAP.iter().find(|(uk, _)| *uk == k) {
            files.push((file, v));
        }
    }
    parse_supply_files(name, &files)
}

/// Read every supply under `root` (normally `/sys/class/power_supply`).
/// Read-only, whitelist-only, each file capped at 4 KiB. A missing or
/// empty root is an honest empty snapshot, not an error.
pub fn read_power_supplies_from(root: &Path, read_at_unix: Option<i64>) -> PowerSnapshot {
    let mut snap = PowerSnapshot {
        batteries: Vec::new(),
        ac_adapters: Vec::new(),
        source: SnapshotSource::LinuxSysfs,
        read_at_unix,
    };
    let Ok(entries) = std::fs::read_dir(root) else {
        snap.source = SnapshotSource::Unavailable(format!(
            "{} is not readable on this system",
            root.display()
        ));
        return snap;
    };
    let mut dirs: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    dirs.sort();
    for dir in dirs {
        let Some(name) = dir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !valid_supply_name(name) {
            continue;
        }
        let mut owned: Vec<(String, String)> = Vec::new();
        for file in SUPPLY_FILES {
            if let Ok(text) = std::fs::read_to_string(dir.join(file)) {
                owned.push((file.to_string(), text.chars().take(4096).collect()));
            }
        }
        let refs: Vec<(&str, &str)> = owned
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        if let Some((_, battery, adapter)) = parse_supply_files(name, &refs) {
            if let Some(b) = battery {
                snap.batteries.push(b);
            }
            if let Some(a) = adapter {
                snap.ac_adapters.push(a);
            }
        }
    }
    snap
}

/// Live readout on Linux; an explicit unavailable stub elsewhere
/// (Windows/macOS backends are future work, not silent pretence).
pub fn read_power_snapshot(read_at_unix: Option<i64>) -> PowerSnapshot {
    #[cfg(target_os = "linux")]
    {
        read_power_supplies_from(Path::new("/sys/class/power_supply"), read_at_unix)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = read_at_unix;
        PowerSnapshot::unavailable("battery readout is only implemented on Linux so far")
    }
}

// ------------------------------------------------------------------
// Planned commands (never executed here)
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Privilege {
    /// Runs as the user, typically via a polkit-authorized daemon.
    UserSession,
    /// Needs a polkit prompt / admin authentication.
    Polkit,
    /// Needs root; a settings page must never do this silently.
    Root,
}

impl Privilege {
    pub fn label(self) -> &'static str {
        match self {
            Self::UserSession => "user session",
            Self::Polkit => "admin authentication (polkit)",
            Self::Root => "root",
        }
    }
}

/// A command a backend *would* run. Argv form only (no shell string),
/// so nothing here can smuggle shell syntax. This module contains no
/// code path that spawns it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedCommand {
    pub argv: Vec<String>,
    pub privilege: Privilege,
    pub description: String,
}

impl PlannedCommand {
    pub fn new(argv: &[&str], privilege: Privilege, description: &str) -> Self {
        Self {
            argv: argv.iter().map(|s| s.to_string()).collect(),
            privilege,
            description: description.to_string(),
        }
    }
    /// Display form for a confirmation dialog / audit detail.
    pub fn display(&self) -> String {
        self.argv.join(" ")
    }
    /// Always false in this module; see [`EXECUTION_ENABLED`].
    pub fn is_executable_here(&self) -> bool {
        EXECUTION_ENABLED
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StubError {
    /// Backend not implemented; the plan is the deliverable.
    NotImplemented(&'static str),
    /// Execution deliberately disabled in the settings model.
    ExecutionDisabled,
}

impl StubError {
    pub fn message(self) -> String {
        match self {
            Self::NotImplemented(what) => format!("not implemented yet: {what}"),
            Self::ExecutionDisabled => {
                "execution is disabled in the settings model; a reviewed backend must run plans"
                    .into()
            }
        }
    }
}

/// The only "execute" entry point, and it always refuses. Callers get
/// a typed error instead of a silent no-op pretending success.
pub fn execute_plan(_plan: &[PlannedCommand]) -> Result<(), StubError> {
    Err(StubError::ExecutionDisabled)
}

// ------------------------------------------------------------------
// Power profiles
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PowerProfile {
    Saver,
    Balanced,
    Performance,
}

impl PowerProfile {
    pub const ALL: [Self; 3] = [Self::Saver, Self::Balanced, Self::Performance];
    pub fn label(self) -> &'static str {
        match self {
            Self::Saver => "Power saver",
            Self::Balanced => "Balanced",
            Self::Performance => "Performance",
        }
    }
    pub fn description(self) -> &'static str {
        match self {
            Self::Saver => "Longest battery life; limits background work and peak clocks",
            Self::Balanced => "Everyday default; scales with load",
            Self::Performance => "Highest clocks and responsiveness; uses more power",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Saver => "saver",
            Self::Balanced => "balanced",
            Self::Performance => "performance",
        }
    }
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|p| p.name() == name.trim())
    }
    /// `power-profiles-daemon` profile name.
    pub fn powerprofilesctl_name(self) -> &'static str {
        match self {
            Self::Saver => "power-saver",
            Self::Balanced => "balanced",
            Self::Performance => "performance",
        }
    }
    /// CPU frequency governor a fallback backend would select.
    pub fn cpufreq_governor(self) -> &'static str {
        match self {
            Self::Saver => "powersave",
            Self::Balanced => "schedutil",
            Self::Performance => "performance",
        }
    }
}

/// Commands that would apply a profile, best route first. Plan only:
/// the daemon route needs polkit, the governor route needs root, and
/// neither is ever run unprivileged or silently from settings.
pub fn plan_profile_commands(profile: PowerProfile) -> Vec<PlannedCommand> {
    vec![
        PlannedCommand::new(
            &["powerprofilesctl", "set", profile.powerprofilesctl_name()],
            Privilege::Polkit,
            "Set profile via power-profiles-daemon",
        ),
        PlannedCommand::new(
            &[
                "cpupower",
                "frequency-set",
                "-g",
                profile.cpufreq_governor(),
            ],
            Privilege::Root,
            "Fallback: set CPU frequency governor directly (admin only)",
        ),
    ]
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProfileSettings {
    pub on_ac: PowerProfile,
    pub on_battery: PowerProfile,
    /// Re-apply the per-source profile when AC state changes.
    pub auto_switch_on_ac_change: bool,
    /// Battery saver (below its threshold) overrides both.
    pub saver_overrides_profile: bool,
}

impl Default for ProfileSettings {
    fn default() -> Self {
        Self {
            on_ac: PowerProfile::Balanced,
            on_battery: PowerProfile::Balanced,
            auto_switch_on_ac_change: true,
            saver_overrides_profile: true,
        }
    }
}

impl ProfileSettings {
    /// Profile in effect for a snapshot state. Unknown AC state
    /// falls back to the AC choice (desktops/VMs have no battery).
    pub fn effective(&self, on_ac: Option<bool>, saver_active: bool) -> PowerProfile {
        if saver_active && self.saver_overrides_profile {
            return PowerProfile::Saver;
        }
        match on_ac {
            Some(false) => self.on_battery,
            _ => self.on_ac,
        }
    }
}

// ------------------------------------------------------------------
// Screen / sleep / hibernate timeouts (AC vs battery)
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowerSource {
    Ac,
    Battery,
}

impl PowerSource {
    pub const ALL: [Self; 2] = [Self::Ac, Self::Battery];
    pub fn label(self) -> &'static str {
        match self {
            Self::Ac => "Plugged in",
            Self::Battery => "On battery",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Ac => "ac",
            Self::Battery => "battery",
        }
    }
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|s| s.name() == name.trim())
    }
}

/// Idle timeouts for one power source. `None` means "never".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdleTimeouts {
    pub dim_screen_min: Option<u32>,
    pub screen_off_min: Option<u32>,
    pub lock_min: Option<u32>,
    pub sleep_min: Option<u32>,
    pub hibernate_min: Option<u32>,
}

impl IdleTimeouts {
    pub fn ac_default() -> Self {
        Self {
            dim_screen_min: Some(5),
            screen_off_min: Some(10),
            lock_min: Some(10),
            sleep_min: Some(30),
            hibernate_min: None,
        }
    }
    pub fn battery_default() -> Self {
        Self {
            dim_screen_min: Some(2),
            screen_off_min: Some(5),
            lock_min: Some(5),
            sleep_min: Some(15),
            hibernate_min: Some(180),
        }
    }
    /// Named field access for agent get/set and row apply.
    pub fn get(&self, field: &str) -> Option<Option<u32>> {
        match field {
            "dim" => Some(self.dim_screen_min),
            "screen" => Some(self.screen_off_min),
            "lock" => Some(self.lock_min),
            "sleep" => Some(self.sleep_min),
            "hibernate" => Some(self.hibernate_min),
            _ => None,
        }
    }
    pub fn set(&mut self, field: &str, minutes: Option<u32>) -> bool {
        match field {
            "dim" => self.dim_screen_min = minutes,
            "screen" => self.screen_off_min = minutes,
            "lock" => self.lock_min = minutes,
            "sleep" => self.sleep_min = minutes,
            "hibernate" => self.hibernate_min = minutes,
            _ => return false,
        }
        true
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeoutSettings {
    pub on_ac: IdleTimeouts,
    pub on_battery: IdleTimeouts,
    /// Require sign-in after wake from sleep/hibernate.
    pub require_sign_in_on_wake: bool,
    /// Dynamic lock: lock when a paired device moves away.
    pub dynamic_lock: bool,
}

impl Default for TimeoutSettings {
    fn default() -> Self {
        Self {
            on_ac: IdleTimeouts::ac_default(),
            on_battery: IdleTimeouts::battery_default(),
            require_sign_in_on_wake: true,
            dynamic_lock: false,
        }
    }
}

impl TimeoutSettings {
    pub fn for_source(&self, source: PowerSource) -> &IdleTimeouts {
        match source {
            PowerSource::Ac => &self.on_ac,
            PowerSource::Battery => &self.on_battery,
        }
    }
    pub fn for_source_mut(&mut self, source: PowerSource) -> &mut IdleTimeouts {
        match source {
            PowerSource::Ac => &mut self.on_ac,
            PowerSource::Battery => &mut self.on_battery,
        }
    }
}

/// Selectable timeout steps for a picker row (`None` = never).
pub const TIMEOUT_CHOICES_MIN: &[Option<u32>] = &[
    Some(1),
    Some(2),
    Some(3),
    Some(5),
    Some(10),
    Some(15),
    Some(20),
    Some(30),
    Some(45),
    Some(60),
    Some(90),
    Some(120),
    Some(180),
    Some(300),
    None,
];

pub fn fmt_timeout(minutes: Option<u32>) -> String {
    match minutes {
        None => "Never".into(),
        Some(m) => fmt_minutes(m),
    }
}

/// Next choice in the picker, wrapping; unknown values snap to the
/// first choice at or above them.
pub fn cycle_timeout(current: Option<u32>, dir: i32) -> Option<u32> {
    let idx = TIMEOUT_CHOICES_MIN
        .iter()
        .position(|c| *c == current)
        .unwrap_or_else(|| {
            TIMEOUT_CHOICES_MIN
                .iter()
                .position(|c| match (c, current) {
                    (Some(c), Some(cur)) => *c >= cur,
                    (None, _) => true,
                    _ => false,
                })
                .unwrap_or(0)
        });
    let len = TIMEOUT_CHOICES_MIN.len() as i32;
    TIMEOUT_CHOICES_MIN[((idx as i32 + dir).rem_euclid(len)) as usize]
}

// ------------------------------------------------------------------
// Lid / power button / sleep button
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ButtonAction {
    DoNothing,
    Sleep,
    Hibernate,
    Shutdown,
    Lock,
    TurnOffDisplay,
    Ask,
}

impl ButtonAction {
    pub const ALL: [Self; 7] = [
        Self::DoNothing,
        Self::Sleep,
        Self::Hibernate,
        Self::Shutdown,
        Self::Lock,
        Self::TurnOffDisplay,
        Self::Ask,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Self::DoNothing => "Do nothing",
            Self::Sleep => "Sleep",
            Self::Hibernate => "Hibernate",
            Self::Shutdown => "Shut down",
            Self::Lock => "Lock",
            Self::TurnOffDisplay => "Turn off display",
            Self::Ask => "Ask me",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::DoNothing => "nothing",
            Self::Sleep => "sleep",
            Self::Hibernate => "hibernate",
            Self::Shutdown => "shutdown",
            Self::Lock => "lock",
            Self::TurnOffDisplay => "display-off",
            Self::Ask => "ask",
        }
    }
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|a| a.name() == name.trim())
    }
    /// `systemd-logind` `Handle*Key`/`HandleLidSwitch` value.
    pub fn logind_value(self) -> &'static str {
        match self {
            Self::DoNothing => "ignore",
            Self::Sleep => "suspend",
            Self::Hibernate => "hibernate",
            Self::Shutdown => "poweroff",
            Self::Lock => "lock",
            Self::TurnOffDisplay => "ignore",
            Self::Ask => "ignore",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ButtonSettings {
    pub lid_close_ac: ButtonAction,
    pub lid_close_battery: ButtonAction,
    /// Ignore lid close while an external display is attached.
    pub ignore_lid_when_docked: bool,
    pub power_button: ButtonAction,
    pub sleep_button: ButtonAction,
}

impl Default for ButtonSettings {
    fn default() -> Self {
        Self {
            lid_close_ac: ButtonAction::Sleep,
            lid_close_battery: ButtonAction::Sleep,
            ignore_lid_when_docked: true,
            power_button: ButtonAction::Ask,
            sleep_button: ButtonAction::Sleep,
        }
    }
}

impl ButtonSettings {
    pub fn lid_action(&self, source: PowerSource, docked: bool) -> ButtonAction {
        if docked && self.ignore_lid_when_docked {
            return ButtonAction::DoNothing;
        }
        match source {
            PowerSource::Ac => self.lid_close_ac,
            PowerSource::Battery => self.lid_close_battery,
        }
    }
    /// logind drop-in a backend would write (root-owned). Returned as
    /// text for review; writing it is a privileged backend's job.
    pub fn logind_dropin(&self) -> String {
        format!(
            "# Crabby Settings power buttons (review before installing)\n\
             [Login]\n\
             HandleLidSwitch={}\n\
             HandleLidSwitchExternalPower={}\n\
             HandlePowerKey={}\n\
             HandleSuspendKey={}\n",
            self.lid_close_battery.logind_value(),
            self.lid_close_ac.logind_value(),
            self.power_button.logind_value(),
            self.sleep_button.logind_value(),
        )
    }
}

// ------------------------------------------------------------------
// Battery saver + critical battery
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SaverOverride {
    Auto,
    ForceOn,
    ForceOff,
}

impl SaverOverride {
    pub const ALL: [Self; 3] = [Self::Auto, Self::ForceOn, Self::ForceOff];
    pub fn label(self) -> &'static str {
        match self {
            Self::Auto => "Automatic",
            Self::ForceOn => "Always on",
            Self::ForceOff => "Always off",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::ForceOn => "on",
            Self::ForceOff => "off",
        }
    }
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|v| v.name() == name.trim())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatterySaverSettings {
    pub auto_enable: bool,
    /// Turn on at or below this charge (5..=95).
    pub threshold_pct: u8,
    /// Turn back off when charging starts.
    pub disable_when_charging: bool,
    pub manual_override: SaverOverride,
    pub reduce_brightness: bool,
    /// Brightness cap while saver is active (10..=100).
    pub brightness_cap_pct: u8,
    pub limit_background_apps: bool,
    pub defer_updates: bool,
    pub reduce_visual_effects: bool,
}

impl Default for BatterySaverSettings {
    fn default() -> Self {
        Self {
            auto_enable: true,
            threshold_pct: 20,
            disable_when_charging: true,
            manual_override: SaverOverride::Auto,
            reduce_brightness: true,
            brightness_cap_pct: 70,
            limit_background_apps: true,
            defer_updates: true,
            reduce_visual_effects: false,
        }
    }
}

impl BatterySaverSettings {
    /// Whether saver is in effect. Unknown charge never auto-enables
    /// saver (a desktop must not throttle itself on missing data).
    pub fn is_active(&self, capacity_pct: Option<u8>, charging: bool) -> bool {
        match self.manual_override {
            SaverOverride::ForceOn => true,
            SaverOverride::ForceOff => false,
            SaverOverride::Auto => {
                if !self.auto_enable {
                    return false;
                }
                if charging && self.disable_when_charging {
                    return false;
                }
                capacity_pct.is_some_and(|pct| pct <= self.threshold_pct)
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CriticalAction {
    Sleep,
    Hibernate,
    Shutdown,
    DoNothing,
}

impl CriticalAction {
    pub const ALL: [Self; 4] = [
        Self::Sleep,
        Self::Hibernate,
        Self::Shutdown,
        Self::DoNothing,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Self::Sleep => "Sleep",
            Self::Hibernate => "Hibernate",
            Self::Shutdown => "Shut down",
            Self::DoNothing => "Do nothing",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Sleep => "sleep",
            Self::Hibernate => "hibernate",
            Self::Shutdown => "shutdown",
            Self::DoNothing => "nothing",
        }
    }
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|a| a.name() == name.trim())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CriticalBatterySettings {
    /// Warn at or below this charge (5..=50).
    pub low_pct: u8,
    /// Act at or below this charge (2..=20, below `low_pct`).
    pub critical_pct: u8,
    pub critical_action: CriticalAction,
    pub low_battery_notification: bool,
    pub charging_notification: bool,
    pub full_charge_notification: bool,
}

impl Default for CriticalBatterySettings {
    fn default() -> Self {
        Self {
            low_pct: 20,
            critical_pct: 5,
            critical_action: CriticalAction::Hibernate,
            low_battery_notification: true,
            charging_notification: false,
            full_charge_notification: false,
        }
    }
}

// ------------------------------------------------------------------
// Per-app battery usage + background policy
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackgroundPolicy {
    Optimized,
    Restricted,
    Unrestricted,
}

impl BackgroundPolicy {
    pub const ALL: [Self; 3] = [Self::Optimized, Self::Restricted, Self::Unrestricted];
    pub fn label(self) -> &'static str {
        match self {
            Self::Optimized => "Optimized",
            Self::Restricted => "Restricted",
            Self::Unrestricted => "Unrestricted",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Optimized => "optimized",
            Self::Restricted => "restricted",
            Self::Unrestricted => "unrestricted",
        }
    }
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|v| v.name() == name.trim())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppBatteryPolicy {
    pub app_id: String,
    pub background: BackgroundPolicy,
}

/// Measured/estimated usage for one app over a report period. The
/// accounting backend fills this in; the model only ranks/shares it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppBatteryUsage {
    pub app_id: String,
    pub display_name: String,
    pub energy_mwh: u64,
    pub foreground_min: u32,
    pub background_min: u32,
}

impl AppBatteryUsage {
    pub fn share_pct(&self, total_mwh: u64) -> u8 {
        if total_mwh == 0 {
            return 0;
        }
        ((self.energy_mwh.saturating_mul(100)) / total_mwh).min(100) as u8
    }
}

/// Usage sorted heaviest-first (ties by app id, stable for tests/UI).
pub fn rank_app_usage(usage: &[AppBatteryUsage]) -> Vec<AppBatteryUsage> {
    let mut ranked = usage.to_vec();
    ranked.sort_by(|a, b| {
        b.energy_mwh
            .cmp(&a.energy_mwh)
            .then_with(|| a.app_id.cmp(&b.app_id))
    });
    ranked
}

pub fn valid_app_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

// ------------------------------------------------------------------
// Charge limit
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChargeLimitSettings {
    pub enabled: bool,
    /// Stop charging at this percentage (50..=100).
    pub limit_pct: u8,
    /// Resume charging below this percentage; must be < `limit_pct`.
    /// `None` lets firmware pick its default hysteresis.
    pub start_threshold_pct: Option<u8>,
    /// One full charge now (calibration/travel), then re-apply.
    pub charge_to_full_once: bool,
}

impl Default for ChargeLimitSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            limit_pct: 80,
            start_threshold_pct: Some(75),
            charge_to_full_once: false,
        }
    }
}

impl ChargeLimitSettings {
    /// Sysfs writes a backend would perform for one battery. Root,
    /// plan-only, and the battery name is validated before it can
    /// appear in a path. Empty when the limit is disabled (the plan
    /// to *clear* a limit is `plan_clear_charge_limit`).
    pub fn plan_commands(&self, battery_name: &str) -> Vec<PlannedCommand> {
        if !self.enabled || !valid_supply_name(battery_name) {
            return Vec::new();
        }
        let base = format!("/sys/class/power_supply/{battery_name}");
        let mut plan = Vec::new();
        if let Some(start) = self.start_threshold_pct {
            plan.push(PlannedCommand::new(
                &[
                    "sh",
                    "-c",
                    &format!("echo {start} > {base}/charge_control_start_threshold"),
                ],
                Privilege::Root,
                "Set charge start threshold (firmware permitting)",
            ));
        }
        plan.push(PlannedCommand::new(
            &[
                "sh",
                "-c",
                &format!(
                    "echo {} > {base}/charge_control_end_threshold",
                    self.limit_pct
                ),
            ],
            Privilege::Root,
            "Set charge end threshold (firmware permitting)",
        ));
        plan
    }
}

pub fn plan_clear_charge_limit(battery_name: &str) -> Vec<PlannedCommand> {
    if !valid_supply_name(battery_name) {
        return Vec::new();
    }
    vec![PlannedCommand::new(
        &[
            "sh",
            "-c",
            &format!(
                "echo 100 > /sys/class/power_supply/{battery_name}/charge_control_end_threshold"
            ),
        ],
        Privilege::Root,
        "Clear charge limit (charge to 100%)",
    )]
}

// ------------------------------------------------------------------
// Wake timers
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WakeSchedule {
    /// One-shot at a unix timestamp.
    Once { unix_secs: i64 },
    /// Every day at `minute_of_day` (0..=1439, local time).
    Daily { minute_of_day: u16 },
    /// `weekday_mask` bit 0 = Monday .. bit 6 = Sunday.
    Weekly {
        weekday_mask: u8,
        minute_of_day: u16,
    },
}

impl WakeSchedule {
    pub fn label(&self) -> String {
        match self {
            Self::Once { unix_secs } => format!("Once (unix {unix_secs})"),
            Self::Daily { minute_of_day } => {
                format!("Daily at {}", fmt_minute_of_day(*minute_of_day))
            }
            Self::Weekly {
                weekday_mask,
                minute_of_day,
            } => format!(
                "Weekly ({}) at {}",
                weekday_mask_label(*weekday_mask),
                fmt_minute_of_day(*minute_of_day)
            ),
        }
    }
    /// Minutes from `now_minute_of_day` until the next daily/weekly
    /// firing today-or-later this week is out of scope for weekly;
    /// daily only, `None` for one-shot (caller compares timestamps).
    pub fn minutes_until_daily(&self, now_minute_of_day: u16) -> Option<u32> {
        match self {
            Self::Daily { minute_of_day } => {
                let now = (now_minute_of_day % 1440) as u32;
                let at = (*minute_of_day % 1440) as u32;
                Some((at + 1440 - now) % 1440)
            }
            _ => None,
        }
    }
    fn encode(&self) -> String {
        match self {
            Self::Once { unix_secs } => format!("once:{unix_secs}"),
            Self::Daily { minute_of_day } => format!("daily:{minute_of_day}"),
            Self::Weekly {
                weekday_mask,
                minute_of_day,
            } => format!("weekly:{weekday_mask}:{minute_of_day}"),
        }
    }
    fn decode(text: &str) -> Option<Self> {
        let mut parts = text.split(':');
        match parts.next()? {
            "once" => Some(Self::Once {
                unix_secs: parts.next()?.parse().ok()?,
            }),
            "daily" => Some(Self::Daily {
                minute_of_day: parts.next()?.parse().ok()?,
            }),
            "weekly" => Some(Self::Weekly {
                weekday_mask: parts.next()?.parse().ok()?,
                minute_of_day: parts.next()?.parse().ok()?,
            }),
            _ => None,
        }
    }
}

pub fn fmt_minute_of_day(minute: u16) -> String {
    let m = minute % 1440;
    format!("{:02}:{:02}", m / 60, m % 60)
}

pub fn weekday_mask_label(mask: u8) -> String {
    const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    let days: Vec<&str> = DAYS
        .iter()
        .enumerate()
        .filter(|(i, _)| mask & (1 << i) != 0)
        .map(|(_, d)| *d)
        .collect();
    if days.is_empty() {
        "no days".into()
    } else {
        days.join(" ")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WakeFrom {
    Sleep,
    Hibernate,
    Both,
}

impl WakeFrom {
    pub const ALL: [Self; 3] = [Self::Sleep, Self::Hibernate, Self::Both];
    pub fn label(self) -> &'static str {
        match self {
            Self::Sleep => "Sleep",
            Self::Hibernate => "Hibernate",
            Self::Both => "Sleep and hibernate",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Sleep => "sleep",
            Self::Hibernate => "hibernate",
            Self::Both => "both",
        }
    }
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|v| v.name() == name.trim())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WakeTimer {
    pub id: String,
    pub label: String,
    pub schedule: WakeSchedule,
    pub enabled: bool,
    pub wake_from: WakeFrom,
    /// What to do after waking (free text for the UI, e.g. "Run
    /// backups"); executing it is a scheduler backend's job.
    pub action_label: String,
}

impl WakeTimer {
    /// RTC wake plan for a one-shot timer (`rtcwake` needs root and
    /// a real RTC alarm; recurring timers need a scheduler to arm
    /// each occurrence, so only the arming command is planned).
    pub fn plan_commands(&self) -> Vec<PlannedCommand> {
        if !self.enabled {
            return Vec::new();
        }
        match self.schedule {
            WakeSchedule::Once { unix_secs } => vec![PlannedCommand::new(
                &["rtcwake", "-m", "no", "-t", &unix_secs.to_string()],
                Privilege::Root,
                "Arm RTC wake alarm (does not suspend by itself)",
            )],
            _ => vec![PlannedCommand::new(
                &["crabby-scheduler", "arm-wake-timer", &self.id],
                Privilege::Polkit,
                "Scheduler arms the next occurrence via RTC alarm",
            )],
        }
    }
}

// ------------------------------------------------------------------
// Session actions: sleep / hibernate / restart / shutdown plans
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionAction {
    Sleep,
    Hibernate,
    Restart,
    Shutdown,
    Lock,
    LogOut,
}

impl SessionAction {
    pub const ALL: [Self; 6] = [
        Self::Sleep,
        Self::Hibernate,
        Self::Restart,
        Self::Shutdown,
        Self::Lock,
        Self::LogOut,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Self::Sleep => "Sleep",
            Self::Hibernate => "Hibernate",
            Self::Restart => "Restart",
            Self::Shutdown => "Shut down",
            Self::Lock => "Lock",
            Self::LogOut => "Sign out",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Sleep => "sleep",
            Self::Hibernate => "hibernate",
            Self::Restart => "restart",
            Self::Shutdown => "shutdown",
            Self::Lock => "lock",
            Self::LogOut => "logout",
        }
    }
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|a| a.name() == name.trim())
    }
    /// Ends the session / powers off: typed phrase required.
    pub fn is_destructive(self) -> bool {
        matches!(self, Self::Restart | Self::Shutdown)
    }
    pub fn confirmation(self) -> ConfirmationRequirement {
        match self {
            Self::Shutdown => ConfirmationRequirement::TypedPhrase("SHUTDOWN"),
            Self::Restart => ConfirmationRequirement::TypedPhrase("RESTART"),
            Self::Hibernate | Self::LogOut => ConfirmationRequirement::ClickConfirm,
            Self::Sleep | Self::Lock => ConfirmationRequirement::None,
        }
    }
    fn systemctl_verb(self) -> &'static str {
        match self {
            Self::Sleep => "suspend",
            Self::Hibernate => "hibernate",
            Self::Restart => "reboot",
            Self::Shutdown => "poweroff",
            Self::Lock => "lock-session",
            Self::LogOut => "terminate-session",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfirmationRequirement {
    None,
    ClickConfirm,
    /// User/agent must type this exact phrase (case-sensitive).
    TypedPhrase(&'static str),
}

/// A fully described session action awaiting confirmation. Building
/// or confirming a plan never executes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionActionPlan {
    pub action: SessionAction,
    /// Countdown before acting (0..=3600); cancellable by the UI.
    pub delay_secs: u32,
    /// Save session state for restore after restart/sign-out.
    pub save_session: bool,
    /// Apps/services currently inhibiting this action (unsaved work,
    /// active calls…). Non-empty inhibitors must be shown, and a
    /// destructive plan needs `force` acknowledgement to confirm.
    pub inhibitors: Vec<String>,
    pub force: bool,
    pub commands: Vec<PlannedCommand>,
    pub confirmation: ConfirmationRequirement,
}

pub fn plan_session_action(
    action: SessionAction,
    delay_secs: u32,
    save_session: bool,
    inhibitors: Vec<String>,
    force: bool,
) -> SessionActionPlan {
    let verb = action.systemctl_verb();
    let mut argv: Vec<String> = vec!["systemctl".into(), verb.into()];
    if action == SessionAction::LogOut {
        argv.push("self".into());
    }
    if force && action.is_destructive() {
        argv.push("--force".into());
    }
    let privilege = match action {
        SessionAction::Lock | SessionAction::LogOut => Privilege::UserSession,
        _ => Privilege::Polkit,
    };
    SessionActionPlan {
        action,
        delay_secs: delay_secs.min(MAX_SESSION_DELAY_SECS),
        save_session,
        inhibitors,
        force,
        commands: vec![PlannedCommand {
            argv,
            privilege,
            description: format!("{} via systemd-logind", action.label()),
        }],
        confirmation: action.confirmation(),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfirmError {
    /// Typed phrase missing or not an exact match.
    PhraseMismatch { expected: &'static str },
    /// Click confirmation not given.
    NotConfirmed,
    /// Inhibitors present and force not acknowledged.
    Inhibited { inhibitors: Vec<String> },
}

impl ConfirmError {
    pub fn message(&self) -> String {
        match self {
            Self::PhraseMismatch { expected } => {
                format!("type {expected} exactly to confirm")
            }
            Self::NotConfirmed => "confirmation required".into(),
            Self::Inhibited { inhibitors } => {
                format!("blocked by: {}", inhibitors.join(", "))
            }
        }
    }
}

/// A confirmed plan. Still inert: `execute` always refuses here; a
/// reviewed backend consumes `plan` after its own checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfirmedPlan {
    pub plan: SessionActionPlan,
    pub confirmed_at_unix: Option<i64>,
}

impl ConfirmedPlan {
    pub fn execute(&self) -> Result<(), StubError> {
        execute_plan(&self.plan.commands)
    }
}

/// Confirm a plan. `typed` is checked exactly (after trimming
/// surrounding whitespace) for destructive actions; `clicked` covers
/// click-confirm actions. Inhibitors block unless `plan.force`.
pub fn confirm_session_action(
    plan: SessionActionPlan,
    typed: Option<&str>,
    clicked: bool,
    confirmed_at_unix: Option<i64>,
) -> Result<ConfirmedPlan, ConfirmError> {
    if !plan.inhibitors.is_empty() && !plan.force {
        return Err(ConfirmError::Inhibited {
            inhibitors: plan.inhibitors.clone(),
        });
    }
    match plan.confirmation {
        ConfirmationRequirement::TypedPhrase(expected) => {
            if typed.map(str::trim) != Some(expected) {
                return Err(ConfirmError::PhraseMismatch { expected });
            }
        }
        ConfirmationRequirement::ClickConfirm => {
            if !clicked {
                return Err(ConfirmError::NotConfirmed);
            }
        }
        ConfirmationRequirement::None => {}
    }
    Ok(ConfirmedPlan {
        plan,
        confirmed_at_unix,
    })
}

// ------------------------------------------------------------------
// Energy report
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnergySample {
    pub unix_secs: i64,
    pub capacity_pct: Option<u8>,
    pub power_mw: Option<u64>,
    pub on_ac: bool,
}

/// Aggregated energy use over a period. Estimates are labelled;
/// nothing here pretends to be a calibrated power meter.
#[derive(Clone, Debug, PartialEq)]
pub struct EnergyReport {
    pub period_days: u32,
    pub consumed_mwh: u64,
    pub charged_mwh: u64,
    pub screen_on_min: u32,
    pub sleep_min: u32,
    pub per_app: Vec<AppBatteryUsage>,
    /// Full-charge capacity used for cycle-equivalent math.
    pub battery_full_mwh: Option<u64>,
}

impl EnergyReport {
    pub fn avg_power_mw(&self) -> Option<u64> {
        let hours = (self.period_days as u64).saturating_mul(24);
        if hours == 0 {
            return None;
        }
        Some(self.consumed_mwh / hours)
    }
    /// Equivalent full cycles consumed in the period (x100, so 150
    /// means 1.50 cycles) when battery capacity is known.
    pub fn cycle_equivalents_x100(&self) -> Option<u64> {
        let full = self.battery_full_mwh.filter(|f| *f > 0)?;
        Some(self.consumed_mwh.saturating_mul(100) / full)
    }
    /// Rough grid CO2 for the charged energy at `grams_per_kwh`
    /// (caller supplies the local factor; no baked-in claim).
    pub fn estimated_co2_g(&self, grams_per_kwh: u32) -> u64 {
        self.charged_mwh.saturating_mul(grams_per_kwh as u64) / 1_000_000
    }
    pub fn summary(&self) -> String {
        format!(
            "Last {} day(s): {:.1} Wh consumed, {:.1} Wh charged (estimate)",
            self.period_days,
            self.consumed_mwh as f64 / 1000.0,
            self.charged_mwh as f64 / 1000.0
        )
    }
}

/// Build a report by integrating power samples. Intervals longer
/// than an hour are skipped (machine asleep/off, data gap) rather
/// than extrapolated; on-AC intervals count as charged only when
/// capacity rose, otherwise they are ignored for consumption.
pub fn build_energy_report(
    samples: &[EnergySample],
    per_app: Vec<AppBatteryUsage>,
    period_days: u32,
    battery_full_mwh: Option<u64>,
) -> EnergyReport {
    let mut consumed: u64 = 0;
    let mut charged: u64 = 0;
    let mut sorted: Vec<EnergySample> = samples.to_vec();
    sorted.sort_by_key(|s| s.unix_secs);
    sorted.truncate(MAX_ENERGY_SAMPLES);
    for pair in sorted.windows(2) {
        let (a, b) = (pair[0], pair[1]);
        let dt = b.unix_secs - a.unix_secs;
        if dt <= 0 || dt > 3600 {
            continue;
        }
        let Some(power) = a.power_mw.or(b.power_mw) else {
            continue;
        };
        // mW * s / 3600 = mWh
        let mwh = power.saturating_mul(dt as u64) / 3600;
        if a.on_ac && b.on_ac {
            if let (Some(ca), Some(cb)) = (a.capacity_pct, b.capacity_pct) {
                if cb > ca {
                    charged = charged.saturating_add(mwh);
                }
            }
        } else if !a.on_ac && !b.on_ac {
            consumed = consumed.saturating_add(mwh);
        }
        // Mixed AC state: transition point unknown, skip interval.
    }
    EnergyReport {
        period_days: period_days.clamp(1, 365),
        consumed_mwh: consumed,
        charged_mwh: charged,
        screen_on_min: 0,
        sleep_min: 0,
        per_app: rank_app_usage(&per_app),
        battery_full_mwh,
    }
}

// ------------------------------------------------------------------
// Tray / display preferences
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatteryIndicatorStyle {
    IconOnly,
    Percent,
    TimeRemaining,
    PercentAndTime,
}

impl BatteryIndicatorStyle {
    pub const ALL: [Self; 4] = [
        Self::IconOnly,
        Self::Percent,
        Self::TimeRemaining,
        Self::PercentAndTime,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Self::IconOnly => "Icon only",
            Self::Percent => "Percentage",
            Self::TimeRemaining => "Time remaining",
            Self::PercentAndTime => "Percentage and time",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::IconOnly => "icon",
            Self::Percent => "percent",
            Self::TimeRemaining => "time",
            Self::PercentAndTime => "percent-time",
        }
    }
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|v| v.name() == name.trim())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndicatorSettings {
    pub show_in_tray: bool,
    pub style: BatteryIndicatorStyle,
    pub show_on_lock_screen: bool,
}

impl Default for IndicatorSettings {
    fn default() -> Self {
        Self {
            show_in_tray: true,
            style: BatteryIndicatorStyle::Percent,
            show_on_lock_screen: true,
        }
    }
}

// ------------------------------------------------------------------
// Agent access: semantic get/set, permissions, confirmation, audit
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AgentAction {
    ViewPower,
    ViewBatteryHealth,
    ViewEnergyReport,
    SetProfile,
    SetTimeouts,
    SetBatterySaver,
    SetChargeLimit,
    SetButtonActions,
    SetAppBatteryPolicy,
    ManageWakeTimers,
    RequestSleep,
    RequestHibernate,
    RequestRestart,
    RequestShutdown,
}

impl AgentAction {
    pub const ALL: [Self; 14] = [
        Self::ViewPower,
        Self::ViewBatteryHealth,
        Self::ViewEnergyReport,
        Self::SetProfile,
        Self::SetTimeouts,
        Self::SetBatterySaver,
        Self::SetChargeLimit,
        Self::SetButtonActions,
        Self::SetAppBatteryPolicy,
        Self::ManageWakeTimers,
        Self::RequestSleep,
        Self::RequestHibernate,
        Self::RequestRestart,
        Self::RequestShutdown,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ViewPower => "view-power",
            Self::ViewBatteryHealth => "view-battery-health",
            Self::ViewEnergyReport => "view-energy-report",
            Self::SetProfile => "set-profile",
            Self::SetTimeouts => "set-timeouts",
            Self::SetBatterySaver => "set-battery-saver",
            Self::SetChargeLimit => "set-charge-limit",
            Self::SetButtonActions => "set-button-actions",
            Self::SetAppBatteryPolicy => "set-app-battery-policy",
            Self::ManageWakeTimers => "manage-wake-timers",
            Self::RequestSleep => "request-sleep",
            Self::RequestHibernate => "request-hibernate",
            Self::RequestRestart => "request-restart",
            Self::RequestShutdown => "request-shutdown",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::ViewPower => "View power status",
            Self::ViewBatteryHealth => "View battery health",
            Self::ViewEnergyReport => "View energy report",
            Self::SetProfile => "Change power profile",
            Self::SetTimeouts => "Change screen/sleep timeouts",
            Self::SetBatterySaver => "Change battery saver",
            Self::SetChargeLimit => "Change charge limit",
            Self::SetButtonActions => "Change lid/button actions",
            Self::SetAppBatteryPolicy => "Change per-app battery policy",
            Self::ManageWakeTimers => "Manage wake timers",
            Self::RequestSleep => "Request sleep",
            Self::RequestHibernate => "Request hibernate",
            Self::RequestRestart => "Request restart",
            Self::RequestShutdown => "Request shutdown",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|a| a.as_str() == s.trim())
    }
    pub fn is_mutation(self) -> bool {
        !matches!(
            self,
            Self::ViewPower | Self::ViewBatteryHealth | Self::ViewEnergyReport
        )
    }
    /// Session-ending actions: permission capped at `Ask`, and
    /// restart/shutdown additionally need the typed phrase.
    pub fn is_sensitive(self) -> bool {
        matches!(
            self,
            Self::RequestSleep
                | Self::RequestHibernate
                | Self::RequestRestart
                | Self::RequestShutdown
        )
    }
    pub fn session_action(self) -> Option<SessionAction> {
        match self {
            Self::RequestSleep => Some(SessionAction::Sleep),
            Self::RequestHibernate => Some(SessionAction::Hibernate),
            Self::RequestRestart => Some(SessionAction::Restart),
            Self::RequestShutdown => Some(SessionAction::Shutdown),
            _ => None,
        }
    }
    fn default_permission(self) -> Permission {
        match self {
            Self::ViewPower | Self::ViewBatteryHealth | Self::ViewEnergyReport => Permission::Allow,
            Self::RequestRestart | Self::RequestShutdown => Permission::Deny,
            _ => Permission::Ask,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Permission {
    Deny,
    Ask,
    Allow,
}

impl Permission {
    pub const ALL: [Self; 3] = [Self::Deny, Self::Ask, Self::Allow];
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::Ask => "ask",
            Self::Allow => "allow",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Deny => "Deny",
            Self::Ask => "Ask first",
            Self::Allow => "Allow",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|p| p.as_str() == s.trim())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Ask,
    Deny(&'static str),
}

impl Decision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Ask => "ask",
            Self::Deny(_) => "deny",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditConfig {
    pub enabled: bool,
    pub max_entries: u32,
    pub retention_days: u16,
    pub redact_paths: bool,
    pub require_audit_for_mutations: bool,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_entries: 500,
            retention_days: 30,
            redact_paths: true,
            require_audit_for_mutations: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentSettings {
    pub enabled: bool,
    pub permissions: BTreeMap<AgentAction, Permission>,
    pub require_confirmation_for_sensitive: bool,
    /// Cap on agent actions per session; 0 means unlimited.
    pub max_actions_per_session: u32,
    pub audit: AuditConfig,
}

impl Default for AgentSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            permissions: AgentAction::ALL
                .iter()
                .map(|a| (*a, a.default_permission()))
                .collect(),
            require_confirmation_for_sensitive: true,
            max_actions_per_session: 50,
            audit: AuditConfig::default(),
        }
    }
}

impl AgentSettings {
    pub fn permission(&self, action: AgentAction) -> Permission {
        let stored = self
            .permissions
            .get(&action)
            .copied()
            .unwrap_or_else(|| action.default_permission());
        // Hard cap, whatever the table says: a session action is
        // never silently allowed.
        if action.is_sensitive() && stored == Permission::Allow {
            Permission::Ask
        } else {
            stored
        }
    }

    pub fn evaluate(&self, action: AgentAction, actions_used: u32) -> Decision {
        if !self.enabled {
            return Decision::Deny("agent access to power settings is off");
        }
        if self.max_actions_per_session > 0 && actions_used >= self.max_actions_per_session {
            return Decision::Deny("agent action limit for this session reached");
        }
        if action.is_mutation() && self.audit.require_audit_for_mutations && !self.audit.enabled {
            return Decision::Deny("audit logging is off and mutations require it");
        }
        match self.permission(action) {
            Permission::Deny => Decision::Deny("denied by power agent permissions"),
            Permission::Ask => Decision::Ask,
            Permission::Allow => {
                if action.is_sensitive() && self.require_confirmation_for_sensitive {
                    Decision::Ask
                } else {
                    Decision::Allow
                }
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    pub unix_secs: i64,
    pub action: AgentAction,
    pub decision: Decision,
    pub detail: String,
}

/// In-memory audit ring buffer; persistence/retention enforcement
/// belongs to a future backend honoring this contract.
#[derive(Clone, Debug)]
pub struct AuditLog {
    entries: Vec<AuditEntry>,
    pub max_entries: usize,
    pub redact_paths: bool,
}

impl AuditLog {
    pub fn from_config(cfg: &AuditConfig) -> Self {
        Self {
            entries: Vec::new(),
            max_entries: cfg.max_entries.clamp(1, 10_000) as usize,
            redact_paths: cfg.redact_paths,
        }
    }
    pub fn record(
        &mut self,
        unix_secs: i64,
        action: AgentAction,
        decision: Decision,
        detail: &str,
    ) {
        let detail: String = detail
            .split_whitespace()
            .map(|tok| {
                if self.redact_paths && (tok.contains('/') || tok.contains('\\')) {
                    "[path]"
                } else {
                    tok
                }
            })
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .take(200)
            .collect();
        self.entries.push(AuditEntry {
            unix_secs,
            action,
            decision,
            detail,
        });
        while self.entries.len() > self.max_entries.max(1) {
            self.entries.remove(0);
        }
    }
    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }
}

/// Typed agent mutation. Values are range-checked again on apply, so
/// constructing one directly cannot bypass validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentMutation {
    SetProfile {
        source: PowerSource,
        profile: PowerProfile,
    },
    SetTimeout {
        source: PowerSource,
        field: &'static str,
        minutes: Option<u32>,
    },
    SetSaverThreshold {
        pct: u8,
    },
    SetSaverOverride {
        value: SaverOverride,
    },
    SetChargeLimit {
        enabled: bool,
        limit_pct: u8,
    },
    SetLidAction {
        source: PowerSource,
        action: ButtonAction,
    },
    SetPowerButtonAction {
        action: ButtonAction,
    },
    SetAppPolicy {
        app_id: String,
        background: BackgroundPolicy,
    },
    AddWakeTimer {
        timer: WakeTimer,
    },
    RemoveWakeTimer {
        id: String,
    },
    RequestSession {
        action: SessionAction,
        delay_secs: u32,
    },
}

impl AgentMutation {
    pub fn action(&self) -> AgentAction {
        match self {
            Self::SetProfile { .. } => AgentAction::SetProfile,
            Self::SetTimeout { .. } => AgentAction::SetTimeouts,
            Self::SetSaverThreshold { .. } | Self::SetSaverOverride { .. } => {
                AgentAction::SetBatterySaver
            }
            Self::SetChargeLimit { .. } => AgentAction::SetChargeLimit,
            Self::SetLidAction { .. } | Self::SetPowerButtonAction { .. } => {
                AgentAction::SetButtonActions
            }
            Self::SetAppPolicy { .. } => AgentAction::SetAppBatteryPolicy,
            Self::AddWakeTimer { .. } | Self::RemoveWakeTimer { .. } => {
                AgentAction::ManageWakeTimers
            }
            Self::RequestSession { action, .. } => match action {
                SessionAction::Sleep => AgentAction::RequestSleep,
                SessionAction::Hibernate => AgentAction::RequestHibernate,
                SessionAction::Restart => AgentAction::RequestRestart,
                SessionAction::Shutdown => AgentAction::RequestShutdown,
                // Lock/sign-out are not agent power actions.
                SessionAction::Lock | SessionAction::LogOut => AgentAction::RequestSleep,
            },
        }
    }
    pub fn describe(&self) -> String {
        match self {
            Self::SetProfile { source, profile } => {
                format!("profile {}={}", source.name(), profile.name())
            }
            Self::SetTimeout {
                source,
                field,
                minutes,
            } => format!(
                "timeout {}.{}={}",
                source.name(),
                field,
                fmt_timeout(*minutes)
            ),
            Self::SetSaverThreshold { pct } => format!("saver threshold={pct}%"),
            Self::SetSaverOverride { value } => format!("saver override={}", value.name()),
            Self::SetChargeLimit { enabled, limit_pct } => {
                format!("charge limit enabled={enabled} limit={limit_pct}%")
            }
            Self::SetLidAction { source, action } => {
                format!("lid {}={}", source.name(), action.name())
            }
            Self::SetPowerButtonAction { action } => {
                format!("power button={}", action.name())
            }
            Self::SetAppPolicy { app_id, background } => {
                format!("app policy {app_id}={}", background.name())
            }
            Self::AddWakeTimer { timer } => format!("add wake timer {}", timer.id),
            Self::RemoveWakeTimer { id } => format!("remove wake timer {id}"),
            Self::RequestSession { action, delay_secs } => {
                format!("request {} delay={}s", action.name(), delay_secs)
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentError {
    Denied(String),
    /// Permission is `Ask` and the user has not confirmed yet.
    NeedsConfirmation(AgentAction),
    /// Destructive session action without the typed phrase.
    NeedsTypedConfirmation(&'static str),
    InvalidValue(String),
    UnknownKey(String),
}

impl AgentError {
    pub fn message(&self) -> String {
        match self {
            Self::Denied(why) => why.clone(),
            Self::NeedsConfirmation(action) => {
                format!("confirmation required: {}", action.label())
            }
            Self::NeedsTypedConfirmation(phrase) => {
                format!("type {phrase} exactly to confirm")
            }
            Self::InvalidValue(why) => why.clone(),
            Self::UnknownKey(key) => format!("unknown power key: {key}"),
        }
    }
}

/// Per-request agent context supplied by the shell.
#[derive(Clone, Debug, Default)]
pub struct AgentContext {
    pub actions_used: u32,
    /// User approved an `Ask` prompt for this request.
    pub confirmed: bool,
    /// Typed phrase for restart/shutdown, when provided.
    pub typed_confirmation: Option<String>,
    pub unix_secs: i64,
}

/// Semantic get keys an agent may read (subject to ViewPower).
pub const AGENT_GET_KEYS: &[&str] = &[
    "battery.summary",
    "battery.capacity_pct",
    "battery.status",
    "battery.health_pct",
    "battery.cycle_count",
    "battery.voltage_mv",
    "ac.online",
    "profile.ac",
    "profile.battery",
    "profile.effective",
    "saver.threshold_pct",
    "saver.active",
    "charge_limit.enabled",
    "charge_limit.limit_pct",
    "timeouts.ac.screen_min",
    "timeouts.battery.screen_min",
    "timeouts.ac.sleep_min",
    "timeouts.battery.sleep_min",
    "lid.ac",
    "lid.battery",
    "wake_timers.count",
];

/// Read one semantic key. Battery keys answer honestly
/// (`"unavailable: no battery detected"`) instead of erroring, so an
/// agent on a desktop/VM gets a truthful value, not a failure loop.
pub fn agent_get(
    settings: &PowerSettings,
    snapshot: &PowerSnapshot,
    key: &str,
    ctx: &AgentContext,
    audit: &mut AuditLog,
) -> Result<String, AgentError> {
    let decision = settings
        .agent
        .evaluate(AgentAction::ViewPower, ctx.actions_used);
    audit.record(
        ctx.unix_secs,
        AgentAction::ViewPower,
        decision,
        &format!("get {key}"),
    );
    match decision {
        Decision::Deny(why) => return Err(AgentError::Denied(why.into())),
        Decision::Ask if !ctx.confirmed => {
            return Err(AgentError::NeedsConfirmation(AgentAction::ViewPower))
        }
        _ => {}
    }
    let battery = snapshot.primary_battery();
    let no_battery = || "unavailable: no battery detected".to_string();
    let opt = |v: Option<String>| v.unwrap_or_else(no_battery);
    let value = match key {
        "battery.summary" => snapshot.summary(),
        "battery.capacity_pct" => opt(battery.and_then(|b| b.capacity_pct).map(|v| v.to_string())),
        "battery.status" => opt(battery.map(|b| b.status.name().to_string())),
        "battery.health_pct" => opt(battery.and_then(|b| b.health_pct()).map(|v| v.to_string())),
        "battery.cycle_count" => opt(battery.and_then(|b| b.cycle_count).map(|v| v.to_string())),
        "battery.voltage_mv" => opt(battery.and_then(|b| b.voltage_mv).map(|v| v.to_string())),
        "ac.online" => match snapshot.on_ac() {
            Some(v) => v.to_string(),
            None => "unavailable: no AC adapter reported".into(),
        },
        "profile.ac" => settings.profile.on_ac.name().into(),
        "profile.battery" => settings.profile.on_battery.name().into(),
        "profile.effective" => settings
            .profile
            .effective(snapshot.on_ac(), settings.saver_active(snapshot))
            .name()
            .into(),
        "saver.threshold_pct" => settings.saver.threshold_pct.to_string(),
        "saver.active" => settings.saver_active(snapshot).to_string(),
        "charge_limit.enabled" => settings.charge_limit.enabled.to_string(),
        "charge_limit.limit_pct" => settings.charge_limit.limit_pct.to_string(),
        "timeouts.ac.screen_min" => fmt_timeout(settings.timeouts.on_ac.screen_off_min),
        "timeouts.battery.screen_min" => fmt_timeout(settings.timeouts.on_battery.screen_off_min),
        "timeouts.ac.sleep_min" => fmt_timeout(settings.timeouts.on_ac.sleep_min),
        "timeouts.battery.sleep_min" => fmt_timeout(settings.timeouts.on_battery.sleep_min),
        "lid.ac" => settings.buttons.lid_close_ac.name().into(),
        "lid.battery" => settings.buttons.lid_close_battery.name().into(),
        "wake_timers.count" => settings.wake_timers.len().to_string(),
        other => return Err(AgentError::UnknownKey(other.to_string())),
    };
    Ok(value)
}

/// Outcome of an accepted agent mutation. Session requests return a
/// confirmed-but-inert plan; they are never executed here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentOutcome {
    Stored(String),
    SessionPlan(ConfirmedPlan),
}

/// Apply one agent mutation under permissions + confirmation + audit.
/// Every attempt (allow, ask, deny, invalid) is audited.
pub fn agent_apply(
    settings: &mut PowerSettings,
    mutation: AgentMutation,
    ctx: &AgentContext,
    audit: &mut AuditLog,
) -> Result<AgentOutcome, AgentError> {
    let action = mutation.action();
    let decision = settings.agent.evaluate(action, ctx.actions_used);
    audit.record(ctx.unix_secs, action, decision, &mutation.describe());
    match decision {
        Decision::Deny(why) => return Err(AgentError::Denied(why.into())),
        Decision::Ask if !ctx.confirmed => return Err(AgentError::NeedsConfirmation(action)),
        _ => {}
    }
    // Destructive session actions need the typed phrase on top of
    // permission + confirmation, unconditionally.
    if let AgentMutation::RequestSession {
        action: session, ..
    } = &mutation
    {
        if let ConfirmationRequirement::TypedPhrase(phrase) = session.confirmation() {
            if ctx.typed_confirmation.as_deref().map(str::trim) != Some(phrase) {
                return Err(AgentError::NeedsTypedConfirmation(phrase));
            }
        }
    }
    let invalid = |why: &str| AgentError::InvalidValue(why.to_string());
    match mutation {
        AgentMutation::SetProfile { source, profile } => {
            match source {
                PowerSource::Ac => settings.profile.on_ac = profile,
                PowerSource::Battery => settings.profile.on_battery = profile,
            }
            Ok(AgentOutcome::Stored(format!(
                "profile {}={} (stored; backend applies via plan)",
                source.name(),
                profile.name()
            )))
        }
        AgentMutation::SetTimeout {
            source,
            field,
            minutes,
        } => {
            if let Some(m) = minutes {
                if !(MIN_TIMEOUT_MIN..=MAX_TIMEOUT_MIN).contains(&m) {
                    return Err(invalid("timeout must be 1..=1440 minutes or never"));
                }
            }
            if !settings.timeouts.for_source_mut(source).set(field, minutes) {
                return Err(invalid("unknown timeout field"));
            }
            Ok(AgentOutcome::Stored(format!(
                "timeout {}.{}={}",
                source.name(),
                field,
                fmt_timeout(minutes)
            )))
        }
        AgentMutation::SetSaverThreshold { pct } => {
            if !(MIN_SAVER_THRESHOLD_PCT..=MAX_SAVER_THRESHOLD_PCT).contains(&pct) {
                return Err(invalid("saver threshold must be 5..=95%"));
            }
            settings.saver.threshold_pct = pct;
            Ok(AgentOutcome::Stored(format!("saver threshold={pct}%")))
        }
        AgentMutation::SetSaverOverride { value } => {
            settings.saver.manual_override = value;
            Ok(AgentOutcome::Stored(format!(
                "saver override={}",
                value.name()
            )))
        }
        AgentMutation::SetChargeLimit { enabled, limit_pct } => {
            if !(MIN_CHARGE_LIMIT_PCT..=MAX_CHARGE_LIMIT_PCT).contains(&limit_pct) {
                return Err(invalid("charge limit must be 50..=100%"));
            }
            settings.charge_limit.enabled = enabled;
            settings.charge_limit.limit_pct = limit_pct;
            Ok(AgentOutcome::Stored(format!(
                "charge limit enabled={enabled} limit={limit_pct}% (stored; root plan required to apply)"
            )))
        }
        AgentMutation::SetLidAction { source, action } => {
            match source {
                PowerSource::Ac => settings.buttons.lid_close_ac = action,
                PowerSource::Battery => settings.buttons.lid_close_battery = action,
            }
            Ok(AgentOutcome::Stored(format!(
                "lid {}={}",
                source.name(),
                action.name()
            )))
        }
        AgentMutation::SetPowerButtonAction { action } => {
            settings.buttons.power_button = action;
            Ok(AgentOutcome::Stored(format!(
                "power button={}",
                action.name()
            )))
        }
        AgentMutation::SetAppPolicy { app_id, background } => {
            if !valid_app_id(&app_id) {
                return Err(invalid("invalid app id"));
            }
            settings.set_app_policy(&app_id, background);
            Ok(AgentOutcome::Stored(format!(
                "app policy {app_id}={}",
                background.name()
            )))
        }
        AgentMutation::AddWakeTimer { timer } => {
            settings.add_wake_timer(timer).map_err(|e| invalid(&e))?;
            Ok(AgentOutcome::Stored("wake timer added".into()))
        }
        AgentMutation::RemoveWakeTimer { id } => {
            if settings.remove_wake_timer(&id) {
                Ok(AgentOutcome::Stored(format!("wake timer {id} removed")))
            } else {
                Err(invalid("no such wake timer"))
            }
        }
        AgentMutation::RequestSession { action, delay_secs } => {
            if matches!(action, SessionAction::Lock | SessionAction::LogOut) {
                return Err(invalid("lock/sign-out are not agent power actions"));
            }
            let plan = plan_session_action(action, delay_secs, true, Vec::new(), false);
            let confirmed = confirm_session_action(
                plan,
                ctx.typed_confirmation.as_deref(),
                ctx.confirmed,
                Some(ctx.unix_secs),
            )
            .map_err(|e| AgentError::Denied(e.message()))?;
            Ok(AgentOutcome::SessionPlan(confirmed))
        }
    }
}

// ------------------------------------------------------------------
// Root settings, validation, sanitizing
// ------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub struct PowerSettings {
    pub profile: ProfileSettings,
    pub timeouts: TimeoutSettings,
    pub buttons: ButtonSettings,
    pub saver: BatterySaverSettings,
    pub critical: CriticalBatterySettings,
    pub charge_limit: ChargeLimitSettings,
    pub wake_timers: Vec<WakeTimer>,
    pub app_policies: Vec<AppBatteryPolicy>,
    pub indicator: IndicatorSettings,
    pub agent: AgentSettings,
}

impl Default for PowerSettings {
    fn default() -> Self {
        Self {
            profile: ProfileSettings::default(),
            timeouts: TimeoutSettings::default(),
            buttons: ButtonSettings::default(),
            saver: BatterySaverSettings::default(),
            critical: CriticalBatterySettings::default(),
            charge_limit: ChargeLimitSettings::default(),
            wake_timers: Vec::new(),
            app_policies: Vec::new(),
            indicator: IndicatorSettings::default(),
            agent: AgentSettings::default(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IssueSeverity {
    Error,
    Warning,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigIssue {
    pub field: &'static str,
    pub severity: IssueSeverity,
    pub message: String,
}

impl ConfigIssue {
    fn error(field: &'static str, message: &str) -> Self {
        Self {
            field,
            severity: IssueSeverity::Error,
            message: message.into(),
        }
    }
    fn warning(field: &'static str, message: &str) -> Self {
        Self {
            field,
            severity: IssueSeverity::Warning,
            message: message.into(),
        }
    }
}

impl PowerSettings {
    pub fn saver_active(&self, snapshot: &PowerSnapshot) -> bool {
        self.saver.is_active(
            snapshot.primary_battery().and_then(|b| b.capacity_pct),
            snapshot.is_charging(),
        )
    }

    pub fn app_policy(&self, app_id: &str) -> BackgroundPolicy {
        self.app_policies
            .iter()
            .find(|p| p.app_id == app_id)
            .map(|p| p.background)
            .unwrap_or(BackgroundPolicy::Optimized)
    }

    pub fn set_app_policy(&mut self, app_id: &str, background: BackgroundPolicy) {
        if let Some(existing) = self.app_policies.iter_mut().find(|p| p.app_id == app_id) {
            existing.background = background;
        } else if self.app_policies.len() < MAX_APP_POLICIES {
            self.app_policies.push(AppBatteryPolicy {
                app_id: app_id.to_string(),
                background,
            });
        }
    }

    pub fn add_wake_timer(&mut self, timer: WakeTimer) -> Result<(), String> {
        if self.wake_timers.len() >= MAX_WAKE_TIMERS {
            return Err(format!("at most {MAX_WAKE_TIMERS} wake timers"));
        }
        if self.wake_timers.iter().any(|t| t.id == timer.id) {
            return Err(format!("duplicate wake timer id: {}", timer.id));
        }
        let issues = validate_wake_timer(&timer);
        if let Some(first) = issues.first() {
            return Err(first.message.clone());
        }
        self.wake_timers.push(timer);
        Ok(())
    }

    pub fn remove_wake_timer(&mut self, id: &str) -> bool {
        let before = self.wake_timers.len();
        self.wake_timers.retain(|t| t.id != id);
        self.wake_timers.len() != before
    }

    /// Every problem with the current values, in field order.
    pub fn validate(&self) -> Vec<ConfigIssue> {
        let mut issues = Vec::new();
        for (source, timeouts) in [
            (PowerSource::Ac, &self.timeouts.on_ac),
            (PowerSource::Battery, &self.timeouts.on_battery),
        ] {
            let prefix = match source {
                PowerSource::Ac => "timeouts.ac",
                PowerSource::Battery => "timeouts.battery",
            };
            for (field, value) in [
                ("dim", timeouts.dim_screen_min),
                ("screen", timeouts.screen_off_min),
                ("lock", timeouts.lock_min),
                ("sleep", timeouts.sleep_min),
                ("hibernate", timeouts.hibernate_min),
            ] {
                if let Some(m) = value {
                    if !(MIN_TIMEOUT_MIN..=MAX_TIMEOUT_MIN).contains(&m) {
                        issues.push(ConfigIssue::error(
                            prefix,
                            &format!("{field} timeout must be 1..=1440 minutes or never"),
                        ));
                    }
                }
            }
            // Ordering: dim <= screen <= sleep <= hibernate when set.
            let chain = [
                ("dim", timeouts.dim_screen_min),
                ("screen", timeouts.screen_off_min),
                ("sleep", timeouts.sleep_min),
                ("hibernate", timeouts.hibernate_min),
            ];
            let mut prev: Option<(&str, u32)> = None;
            for (field, value) in chain {
                if let Some(m) = value {
                    if let Some((prev_field, prev_m)) = prev {
                        if m < prev_m {
                            issues.push(ConfigIssue::warning(
                                prefix,
                                &format!("{field} timeout is shorter than {prev_field} timeout"),
                            ));
                        }
                    }
                    prev = Some((field, m));
                }
            }
            if timeouts.sleep_min.is_none() && timeouts.hibernate_min.is_some() {
                issues.push(ConfigIssue::warning(
                    prefix,
                    "hibernate is set but sleep is never; hibernate may never be reached",
                ));
            }
        }
        if !(MIN_SAVER_THRESHOLD_PCT..=MAX_SAVER_THRESHOLD_PCT).contains(&self.saver.threshold_pct)
        {
            issues.push(ConfigIssue::error("saver.threshold_pct", "must be 5..=95"));
        }
        if !(10..=100).contains(&self.saver.brightness_cap_pct) {
            issues.push(ConfigIssue::error(
                "saver.brightness_cap_pct",
                "must be 10..=100",
            ));
        }
        if !(MIN_LOW_PCT..=MAX_LOW_PCT).contains(&self.critical.low_pct) {
            issues.push(ConfigIssue::error("critical.low_pct", "must be 5..=50"));
        }
        if !(MIN_CRITICAL_PCT..=MAX_CRITICAL_PCT).contains(&self.critical.critical_pct) {
            issues.push(ConfigIssue::error(
                "critical.critical_pct",
                "must be 2..=20",
            ));
        }
        if self.critical.critical_pct >= self.critical.low_pct {
            issues.push(ConfigIssue::error(
                "critical.critical_pct",
                "must be below the low-battery percentage",
            ));
        }
        if !(MIN_CHARGE_LIMIT_PCT..=MAX_CHARGE_LIMIT_PCT).contains(&self.charge_limit.limit_pct) {
            issues.push(ConfigIssue::error(
                "charge_limit.limit_pct",
                "must be 50..=100",
            ));
        }
        if let Some(start) = self.charge_limit.start_threshold_pct {
            if start >= self.charge_limit.limit_pct {
                issues.push(ConfigIssue::error(
                    "charge_limit.start_threshold_pct",
                    "must be below the charge limit",
                ));
            } else if self.charge_limit.limit_pct - start < 3 {
                issues.push(ConfigIssue::warning(
                    "charge_limit.start_threshold_pct",
                    "start/limit gap under 3% can cause rapid charge cycling",
                ));
            }
        }
        if self.wake_timers.len() > MAX_WAKE_TIMERS {
            issues.push(ConfigIssue::error(
                "wake_timers",
                "too many wake timers (max 32)",
            ));
        }
        for timer in &self.wake_timers {
            issues.extend(validate_wake_timer(timer));
        }
        if self.app_policies.len() > MAX_APP_POLICIES {
            issues.push(ConfigIssue::error(
                "app_policies",
                "too many per-app policies (max 128)",
            ));
        }
        for policy in &self.app_policies {
            if !valid_app_id(&policy.app_id) {
                issues.push(ConfigIssue::error(
                    "app_policies",
                    &format!("invalid app id: {}", policy.app_id),
                ));
            }
        }
        if self.agent.audit.max_entries == 0 || self.agent.audit.max_entries > 10_000 {
            issues.push(ConfigIssue::error(
                "agent.audit.max_entries",
                "must be 1..=10000",
            ));
        }
        issues
    }

    pub fn has_errors(&self) -> bool {
        self.validate()
            .iter()
            .any(|i| i.severity == IssueSeverity::Error)
    }

    /// Clamp/cap everything into a safe configuration. Sensitive
    /// agent permissions are capped at `Ask`; audit is forced on
    /// while any mutation is `Allow`.
    pub fn sanitized(mut self) -> Self {
        let clamp_timeout = |v: &mut Option<u32>| {
            if let Some(m) = v {
                *m = (*m).clamp(MIN_TIMEOUT_MIN, MAX_TIMEOUT_MIN);
            }
        };
        for timeouts in [&mut self.timeouts.on_ac, &mut self.timeouts.on_battery] {
            clamp_timeout(&mut timeouts.dim_screen_min);
            clamp_timeout(&mut timeouts.screen_off_min);
            clamp_timeout(&mut timeouts.lock_min);
            clamp_timeout(&mut timeouts.sleep_min);
            clamp_timeout(&mut timeouts.hibernate_min);
        }
        self.saver.threshold_pct = self
            .saver
            .threshold_pct
            .clamp(MIN_SAVER_THRESHOLD_PCT, MAX_SAVER_THRESHOLD_PCT);
        self.saver.brightness_cap_pct = self.saver.brightness_cap_pct.clamp(10, 100);
        self.critical.low_pct = self.critical.low_pct.clamp(MIN_LOW_PCT, MAX_LOW_PCT);
        self.critical.critical_pct = self
            .critical
            .critical_pct
            .clamp(MIN_CRITICAL_PCT, MAX_CRITICAL_PCT)
            .min(
                self.critical
                    .low_pct
                    .saturating_sub(1)
                    .max(MIN_CRITICAL_PCT),
            );
        self.charge_limit.limit_pct = self
            .charge_limit
            .limit_pct
            .clamp(MIN_CHARGE_LIMIT_PCT, MAX_CHARGE_LIMIT_PCT);
        if let Some(start) = self.charge_limit.start_threshold_pct {
            self.charge_limit.start_threshold_pct =
                Some(start.min(self.charge_limit.limit_pct.saturating_sub(1)));
        }
        self.wake_timers.truncate(MAX_WAKE_TIMERS);
        self.app_policies.retain(|p| valid_app_id(&p.app_id));
        self.app_policies.truncate(MAX_APP_POLICIES);
        for action in AgentAction::ALL {
            if action.is_sensitive()
                && self.agent.permissions.get(&action) == Some(&Permission::Allow)
            {
                self.agent.permissions.insert(action, Permission::Ask);
            }
        }
        let any_allow_mutation = AgentAction::ALL
            .iter()
            .any(|a| a.is_mutation() && self.agent.permissions.get(a) == Some(&Permission::Allow));
        if any_allow_mutation {
            self.agent.audit.enabled = true;
        }
        self.agent.audit.max_entries = self.agent.audit.max_entries.clamp(1, 10_000);
        self
    }
}

pub fn validate_wake_timer(timer: &WakeTimer) -> Vec<ConfigIssue> {
    let mut issues = Vec::new();
    if !valid_app_id(&timer.id) {
        issues.push(ConfigIssue::error(
            "wake_timers.id",
            "id must be 1..=128 chars of [A-Za-z0-9._-]",
        ));
    }
    if timer.label.trim().is_empty() || timer.label.len() > 80 {
        issues.push(ConfigIssue::error(
            "wake_timers.label",
            "label must be 1..=80 chars",
        ));
    }
    match timer.schedule {
        WakeSchedule::Once { unix_secs } => {
            if unix_secs <= 0 {
                issues.push(ConfigIssue::error(
                    "wake_timers.schedule",
                    "one-shot wake time must be a positive unix timestamp",
                ));
            }
        }
        WakeSchedule::Daily { minute_of_day } => {
            if minute_of_day >= 1440 {
                issues.push(ConfigIssue::error(
                    "wake_timers.schedule",
                    "minute_of_day must be 0..=1439",
                ));
            }
        }
        WakeSchedule::Weekly {
            weekday_mask,
            minute_of_day,
        } => {
            if weekday_mask == 0 || weekday_mask & !0x7f != 0 {
                issues.push(ConfigIssue::error(
                    "wake_timers.schedule",
                    "weekday_mask must select 1..=7 days (bits Mon..Sun)",
                ));
            }
            if minute_of_day >= 1440 {
                issues.push(ConfigIssue::error(
                    "wake_timers.schedule",
                    "minute_of_day must be 0..=1439",
                ));
            }
        }
    }
    issues
}

// ------------------------------------------------------------------
// Persistence: key=value text
// ------------------------------------------------------------------

fn clean_field(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '|' | '\n' | '\r' => ' ',
            other => other,
        })
        .collect::<String>()
        .trim()
        .to_string()
}

fn fmt_opt_timeout(v: Option<u32>) -> String {
    match v {
        Some(m) => m.to_string(),
        None => "never".into(),
    }
}

fn parse_opt_timeout(text: &str) -> Option<Option<u32>> {
    match text.trim() {
        "never" => Some(None),
        other => other.parse::<u32>().ok().map(Some),
    }
}

impl PowerSettings {
    pub fn to_text(&self) -> String {
        let mut out = String::from("# Crabby Settings: power\n");
        let mut kv = |k: &str, v: String| out.push_str(&format!("{k}={v}\n"));
        kv("profile.ac", self.profile.on_ac.name().into());
        kv("profile.battery", self.profile.on_battery.name().into());
        kv(
            "profile.auto_switch",
            self.profile.auto_switch_on_ac_change.to_string(),
        );
        kv(
            "profile.saver_overrides",
            self.profile.saver_overrides_profile.to_string(),
        );
        for (source, t) in [
            ("ac", &self.timeouts.on_ac),
            ("battery", &self.timeouts.on_battery),
        ] {
            kv(
                &format!("timeouts.{source}.dim"),
                fmt_opt_timeout(t.dim_screen_min),
            );
            kv(
                &format!("timeouts.{source}.screen"),
                fmt_opt_timeout(t.screen_off_min),
            );
            kv(
                &format!("timeouts.{source}.lock"),
                fmt_opt_timeout(t.lock_min),
            );
            kv(
                &format!("timeouts.{source}.sleep"),
                fmt_opt_timeout(t.sleep_min),
            );
            kv(
                &format!("timeouts.{source}.hibernate"),
                fmt_opt_timeout(t.hibernate_min),
            );
        }
        kv(
            "timeouts.require_sign_in_on_wake",
            self.timeouts.require_sign_in_on_wake.to_string(),
        );
        kv(
            "timeouts.dynamic_lock",
            self.timeouts.dynamic_lock.to_string(),
        );
        kv("buttons.lid_ac", self.buttons.lid_close_ac.name().into());
        kv(
            "buttons.lid_battery",
            self.buttons.lid_close_battery.name().into(),
        );
        kv(
            "buttons.ignore_lid_when_docked",
            self.buttons.ignore_lid_when_docked.to_string(),
        );
        kv("buttons.power", self.buttons.power_button.name().into());
        kv("buttons.sleep", self.buttons.sleep_button.name().into());
        kv("saver.auto_enable", self.saver.auto_enable.to_string());
        kv("saver.threshold_pct", self.saver.threshold_pct.to_string());
        kv(
            "saver.disable_when_charging",
            self.saver.disable_when_charging.to_string(),
        );
        kv("saver.override", self.saver.manual_override.name().into());
        kv(
            "saver.reduce_brightness",
            self.saver.reduce_brightness.to_string(),
        );
        kv(
            "saver.brightness_cap_pct",
            self.saver.brightness_cap_pct.to_string(),
        );
        kv(
            "saver.limit_background",
            self.saver.limit_background_apps.to_string(),
        );
        kv("saver.defer_updates", self.saver.defer_updates.to_string());
        kv(
            "saver.reduce_visual_effects",
            self.saver.reduce_visual_effects.to_string(),
        );
        kv("critical.low_pct", self.critical.low_pct.to_string());
        kv(
            "critical.critical_pct",
            self.critical.critical_pct.to_string(),
        );
        kv(
            "critical.action",
            self.critical.critical_action.name().into(),
        );
        kv(
            "critical.low_notification",
            self.critical.low_battery_notification.to_string(),
        );
        kv(
            "critical.charging_notification",
            self.critical.charging_notification.to_string(),
        );
        kv(
            "critical.full_notification",
            self.critical.full_charge_notification.to_string(),
        );
        kv(
            "charge_limit.enabled",
            self.charge_limit.enabled.to_string(),
        );
        kv(
            "charge_limit.limit_pct",
            self.charge_limit.limit_pct.to_string(),
        );
        kv(
            "charge_limit.start_pct",
            match self.charge_limit.start_threshold_pct {
                Some(v) => v.to_string(),
                None => "none".into(),
            },
        );
        kv(
            "charge_limit.full_once",
            self.charge_limit.charge_to_full_once.to_string(),
        );
        kv(
            "indicator.show_in_tray",
            self.indicator.show_in_tray.to_string(),
        );
        kv("indicator.style", self.indicator.style.name().into());
        kv(
            "indicator.show_on_lock_screen",
            self.indicator.show_on_lock_screen.to_string(),
        );
        for timer in &self.wake_timers {
            kv(
                "wake_timer",
                format!(
                    "{}|{}|{}|{}|{}|{}",
                    clean_field(&timer.id),
                    clean_field(&timer.label),
                    timer.schedule.encode(),
                    timer.enabled,
                    timer.wake_from.name(),
                    clean_field(&timer.action_label),
                ),
            );
        }
        for policy in &self.app_policies {
            kv(
                "app_policy",
                format!("{}|{}", policy.app_id, policy.background.name()),
            );
        }
        kv("agent.enabled", self.agent.enabled.to_string());
        kv(
            "agent.require_confirmation_for_sensitive",
            self.agent.require_confirmation_for_sensitive.to_string(),
        );
        kv(
            "agent.max_actions_per_session",
            self.agent.max_actions_per_session.to_string(),
        );
        kv("agent.audit.enabled", self.agent.audit.enabled.to_string());
        kv(
            "agent.audit.max_entries",
            self.agent.audit.max_entries.to_string(),
        );
        kv(
            "agent.audit.retention_days",
            self.agent.audit.retention_days.to_string(),
        );
        kv(
            "agent.audit.redact_paths",
            self.agent.audit.redact_paths.to_string(),
        );
        kv(
            "agent.audit.require_for_mutations",
            self.agent.audit.require_audit_for_mutations.to_string(),
        );
        for action in AgentAction::ALL {
            kv(
                &format!("agent.permission.{}", action.as_str()),
                self.agent.permission(action).as_str().into(),
            );
        }
        out
    }

    /// Parse the text form. Unknown keys ignored; invalid values
    /// keep defaults; the result is sanitized, so a hand-edited file
    /// cannot widen agent permissions past the sensitive cap.
    pub fn parse(text: &str) -> Self {
        let mut s = Self::default();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let (key, value) = (key.trim(), value.trim());
            let bool_of = |v: &str| match v {
                "true" => Some(true),
                "false" => Some(false),
                _ => None,
            };
            match key {
                "profile.ac" => {
                    if let Some(v) = PowerProfile::from_name(value) {
                        s.profile.on_ac = v;
                    }
                }
                "profile.battery" => {
                    if let Some(v) = PowerProfile::from_name(value) {
                        s.profile.on_battery = v;
                    }
                }
                "profile.auto_switch" => {
                    if let Some(v) = bool_of(value) {
                        s.profile.auto_switch_on_ac_change = v;
                    }
                }
                "profile.saver_overrides" => {
                    if let Some(v) = bool_of(value) {
                        s.profile.saver_overrides_profile = v;
                    }
                }
                "timeouts.require_sign_in_on_wake" => {
                    if let Some(v) = bool_of(value) {
                        s.timeouts.require_sign_in_on_wake = v;
                    }
                }
                "timeouts.dynamic_lock" => {
                    if let Some(v) = bool_of(value) {
                        s.timeouts.dynamic_lock = v;
                    }
                }
                "buttons.lid_ac" => {
                    if let Some(v) = ButtonAction::from_name(value) {
                        s.buttons.lid_close_ac = v;
                    }
                }
                "buttons.lid_battery" => {
                    if let Some(v) = ButtonAction::from_name(value) {
                        s.buttons.lid_close_battery = v;
                    }
                }
                "buttons.ignore_lid_when_docked" => {
                    if let Some(v) = bool_of(value) {
                        s.buttons.ignore_lid_when_docked = v;
                    }
                }
                "buttons.power" => {
                    if let Some(v) = ButtonAction::from_name(value) {
                        s.buttons.power_button = v;
                    }
                }
                "buttons.sleep" => {
                    if let Some(v) = ButtonAction::from_name(value) {
                        s.buttons.sleep_button = v;
                    }
                }
                "saver.auto_enable" => {
                    if let Some(v) = bool_of(value) {
                        s.saver.auto_enable = v;
                    }
                }
                "saver.threshold_pct" => {
                    if let Ok(v) = value.parse() {
                        s.saver.threshold_pct = v;
                    }
                }
                "saver.disable_when_charging" => {
                    if let Some(v) = bool_of(value) {
                        s.saver.disable_when_charging = v;
                    }
                }
                "saver.override" => {
                    if let Some(v) = SaverOverride::from_name(value) {
                        s.saver.manual_override = v;
                    }
                }
                "saver.reduce_brightness" => {
                    if let Some(v) = bool_of(value) {
                        s.saver.reduce_brightness = v;
                    }
                }
                "saver.brightness_cap_pct" => {
                    if let Ok(v) = value.parse() {
                        s.saver.brightness_cap_pct = v;
                    }
                }
                "saver.limit_background" => {
                    if let Some(v) = bool_of(value) {
                        s.saver.limit_background_apps = v;
                    }
                }
                "saver.defer_updates" => {
                    if let Some(v) = bool_of(value) {
                        s.saver.defer_updates = v;
                    }
                }
                "saver.reduce_visual_effects" => {
                    if let Some(v) = bool_of(value) {
                        s.saver.reduce_visual_effects = v;
                    }
                }
                "critical.low_pct" => {
                    if let Ok(v) = value.parse() {
                        s.critical.low_pct = v;
                    }
                }
                "critical.critical_pct" => {
                    if let Ok(v) = value.parse() {
                        s.critical.critical_pct = v;
                    }
                }
                "critical.action" => {
                    if let Some(v) = CriticalAction::from_name(value) {
                        s.critical.critical_action = v;
                    }
                }
                "critical.low_notification" => {
                    if let Some(v) = bool_of(value) {
                        s.critical.low_battery_notification = v;
                    }
                }
                "critical.charging_notification" => {
                    if let Some(v) = bool_of(value) {
                        s.critical.charging_notification = v;
                    }
                }
                "critical.full_notification" => {
                    if let Some(v) = bool_of(value) {
                        s.critical.full_charge_notification = v;
                    }
                }
                "charge_limit.enabled" => {
                    if let Some(v) = bool_of(value) {
                        s.charge_limit.enabled = v;
                    }
                }
                "charge_limit.limit_pct" => {
                    if let Ok(v) = value.parse() {
                        s.charge_limit.limit_pct = v;
                    }
                }
                "charge_limit.start_pct" => {
                    s.charge_limit.start_threshold_pct = value.parse().ok();
                }
                "charge_limit.full_once" => {
                    if let Some(v) = bool_of(value) {
                        s.charge_limit.charge_to_full_once = v;
                    }
                }
                "indicator.show_in_tray" => {
                    if let Some(v) = bool_of(value) {
                        s.indicator.show_in_tray = v;
                    }
                }
                "indicator.style" => {
                    if let Some(v) = BatteryIndicatorStyle::from_name(value) {
                        s.indicator.style = v;
                    }
                }
                "indicator.show_on_lock_screen" => {
                    if let Some(v) = bool_of(value) {
                        s.indicator.show_on_lock_screen = v;
                    }
                }
                "wake_timer" => {
                    let parts: Vec<&str> = value.split('|').collect();
                    if parts.len() == 6 {
                        if let (Some(schedule), Some(wake_from)) = (
                            WakeSchedule::decode(parts[2]),
                            WakeFrom::from_name(parts[4]),
                        ) {
                            let timer = WakeTimer {
                                id: parts[0].to_string(),
                                label: parts[1].to_string(),
                                schedule,
                                enabled: parts[3] == "true",
                                wake_from,
                                action_label: parts[5].to_string(),
                            };
                            let _ = s.add_wake_timer(timer);
                        }
                    }
                }
                "app_policy" => {
                    if let Some((app_id, policy)) = value.split_once('|') {
                        if valid_app_id(app_id) {
                            if let Some(background) = BackgroundPolicy::from_name(policy) {
                                s.set_app_policy(app_id, background);
                            }
                        }
                    }
                }
                "agent.enabled" => {
                    if let Some(v) = bool_of(value) {
                        s.agent.enabled = v;
                    }
                }
                "agent.require_confirmation_for_sensitive" => {
                    if let Some(v) = bool_of(value) {
                        s.agent.require_confirmation_for_sensitive = v;
                    }
                }
                "agent.max_actions_per_session" => {
                    if let Ok(v) = value.parse() {
                        s.agent.max_actions_per_session = v;
                    }
                }
                "agent.audit.enabled" => {
                    if let Some(v) = bool_of(value) {
                        s.agent.audit.enabled = v;
                    }
                }
                "agent.audit.max_entries" => {
                    if let Ok(v) = value.parse() {
                        s.agent.audit.max_entries = v;
                    }
                }
                "agent.audit.retention_days" => {
                    if let Ok(v) = value.parse() {
                        s.agent.audit.retention_days = v;
                    }
                }
                "agent.audit.redact_paths" => {
                    if let Some(v) = bool_of(value) {
                        s.agent.audit.redact_paths = v;
                    }
                }
                "agent.audit.require_for_mutations" => {
                    if let Some(v) = bool_of(value) {
                        s.agent.audit.require_audit_for_mutations = v;
                    }
                }
                other => {
                    if let Some(rest) = other.strip_prefix("timeouts.") {
                        if let Some((source, field)) = rest.split_once('.') {
                            if let (Some(source), Some(minutes)) =
                                (PowerSource::from_name(source), parse_opt_timeout(value))
                            {
                                s.timeouts.for_source_mut(source).set(field, minutes);
                            }
                        }
                    } else if let Some(action_name) = other.strip_prefix("agent.permission.") {
                        if let (Some(action), Some(perm)) = (
                            AgentAction::from_str(action_name),
                            Permission::from_str(value),
                        ) {
                            s.agent.permissions.insert(action, perm);
                        }
                    }
                    // Unknown keys ignored for forward compatibility.
                }
            }
        }
        s.sanitized()
    }
}

// ------------------------------------------------------------------
// Settings rows + apply (generic shell rendering contract)
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Section {
    Battery,
    Profiles,
    ScreenSleep,
    Buttons,
    BatterySaver,
    ChargeLimit,
    WakeTimers,
    Energy,
    Session,
    Agent,
}

impl Section {
    pub const ALL: [Self; 10] = [
        Self::Battery,
        Self::Profiles,
        Self::ScreenSleep,
        Self::Buttons,
        Self::BatterySaver,
        Self::ChargeLimit,
        Self::WakeTimers,
        Self::Energy,
        Self::Session,
        Self::Agent,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Self::Battery => "Battery",
            Self::Profiles => "Power mode",
            Self::ScreenSleep => "Screen & sleep",
            Self::Buttons => "Lid & buttons",
            Self::BatterySaver => "Battery saver",
            Self::ChargeLimit => "Charge limit",
            Self::WakeTimers => "Wake timers",
            Self::Energy => "Energy report",
            Self::Session => "Sleep, restart & shut down",
            Self::Agent => "Agent access",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum RowKind {
    Info(String),
    Toggle {
        on: bool,
    },
    Choice {
        options: Vec<String>,
        selected: usize,
    },
    Stepper {
        label: String,
        frac: f32,
    },
    /// Destructive/session row; activating it must open the typed
    /// confirmation flow, never act directly.
    SessionAction(SessionAction),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub id: &'static str,
    pub label: String,
    /// Says whether the row is live, stored-only, or plan-only.
    pub desc: String,
    pub kind: RowKind,
}

fn info(id: &'static str, label: &str, desc: &str, value: String) -> Row {
    Row {
        id,
        label: label.into(),
        desc: desc.into(),
        kind: RowKind::Info(value),
    }
}
fn toggle(id: &'static str, label: &str, desc: &str, on: bool) -> Row {
    Row {
        id,
        label: label.into(),
        desc: desc.into(),
        kind: RowKind::Toggle { on },
    }
}
fn choice<T: Copy + PartialEq>(
    id: &'static str,
    label: &str,
    desc: &str,
    all: &[T],
    current: T,
    label_of: fn(T) -> &'static str,
) -> Row {
    Row {
        id,
        label: label.into(),
        desc: desc.into(),
        kind: RowKind::Choice {
            options: all.iter().map(|v| label_of(*v).to_string()).collect(),
            selected: all.iter().position(|v| *v == current).unwrap_or(0),
        },
    }
}
fn stepper(id: &'static str, label: &str, desc: &str, text: String, frac: f32) -> Row {
    Row {
        id,
        label: label.into(),
        desc: desc.into(),
        kind: RowKind::Stepper {
            label: text,
            frac: frac.clamp(0.0, 1.0),
        },
    }
}

const LIVE: &str = "Live readout from /sys/class/power_supply";
const STORED: &str = "Stored preference; no power backend applies it yet";
const PLAN: &str = "Stored preference; applying needs a reviewed privileged backend (plan only)";

pub fn rows(section: Section, s: &PowerSettings, snapshot: &PowerSnapshot) -> Vec<Row> {
    match section {
        Section::Battery => battery_rows(s, snapshot),
        Section::Profiles => vec![
            choice(
                "power.profile.ac",
                "Power mode when plugged in",
                PLAN,
                &PowerProfile::ALL,
                s.profile.on_ac,
                PowerProfile::label,
            ),
            choice(
                "power.profile.battery",
                "Power mode on battery",
                PLAN,
                &PowerProfile::ALL,
                s.profile.on_battery,
                PowerProfile::label,
            ),
            toggle(
                "power.profile.auto_switch",
                "Switch automatically on AC change",
                STORED,
                s.profile.auto_switch_on_ac_change,
            ),
            info(
                "power.profile.effective",
                "Effective power mode",
                "Derived from AC state and battery saver",
                s.profile
                    .effective(snapshot.on_ac(), s.saver_active(snapshot))
                    .label()
                    .into(),
            ),
        ],
        Section::ScreenSleep => {
            let mut rows = Vec::new();
            for (source, t) in [
                (PowerSource::Ac, &s.timeouts.on_ac),
                (PowerSource::Battery, &s.timeouts.on_battery),
            ] {
                let (dim_id, screen_id, sleep_id, hibernate_id) = match source {
                    PowerSource::Ac => (
                        "power.timeouts.ac.dim",
                        "power.timeouts.ac.screen",
                        "power.timeouts.ac.sleep",
                        "power.timeouts.ac.hibernate",
                    ),
                    PowerSource::Battery => (
                        "power.timeouts.battery.dim",
                        "power.timeouts.battery.screen",
                        "power.timeouts.battery.sleep",
                        "power.timeouts.battery.hibernate",
                    ),
                };
                rows.push(info(
                    dim_id,
                    &format!("Dim screen ({})", source.label()),
                    STORED,
                    fmt_timeout(t.dim_screen_min),
                ));
                rows.push(info(
                    screen_id,
                    &format!("Turn off screen ({})", source.label()),
                    STORED,
                    fmt_timeout(t.screen_off_min),
                ));
                rows.push(info(
                    sleep_id,
                    &format!("Sleep ({})", source.label()),
                    STORED,
                    fmt_timeout(t.sleep_min),
                ));
                rows.push(info(
                    hibernate_id,
                    &format!("Hibernate ({})", source.label()),
                    STORED,
                    fmt_timeout(t.hibernate_min),
                ));
            }
            rows.push(toggle(
                "power.timeouts.require_sign_in_on_wake",
                "Require sign-in on wake",
                STORED,
                s.timeouts.require_sign_in_on_wake,
            ));
            rows.push(toggle(
                "power.timeouts.dynamic_lock",
                "Dynamic lock",
                STORED,
                s.timeouts.dynamic_lock,
            ));
            rows
        }
        Section::Buttons => vec![
            choice(
                "power.buttons.lid_ac",
                "Closing the lid (plugged in)",
                PLAN,
                &ButtonAction::ALL,
                s.buttons.lid_close_ac,
                ButtonAction::label,
            ),
            choice(
                "power.buttons.lid_battery",
                "Closing the lid (on battery)",
                PLAN,
                &ButtonAction::ALL,
                s.buttons.lid_close_battery,
                ButtonAction::label,
            ),
            toggle(
                "power.buttons.ignore_lid_when_docked",
                "Ignore lid close when docked",
                STORED,
                s.buttons.ignore_lid_when_docked,
            ),
            choice(
                "power.buttons.power",
                "Pressing the power button",
                PLAN,
                &ButtonAction::ALL,
                s.buttons.power_button,
                ButtonAction::label,
            ),
            choice(
                "power.buttons.sleep",
                "Pressing the sleep button",
                PLAN,
                &ButtonAction::ALL,
                s.buttons.sleep_button,
                ButtonAction::label,
            ),
        ],
        Section::BatterySaver => vec![
            toggle(
                "power.saver.auto_enable",
                "Turn on battery saver automatically",
                STORED,
                s.saver.auto_enable,
            ),
            stepper(
                "power.saver.threshold",
                "Turn on at or below",
                STORED,
                format!("{}%", s.saver.threshold_pct),
                s.saver.threshold_pct as f32 / 100.0,
            ),
            choice(
                "power.saver.override",
                "Battery saver override",
                STORED,
                &SaverOverride::ALL,
                s.saver.manual_override,
                SaverOverride::label,
            ),
            info(
                "power.saver.active",
                "Battery saver now",
                "Derived from charge and charging state",
                if s.saver_active(snapshot) {
                    "On".into()
                } else {
                    "Off".into()
                },
            ),
            toggle(
                "power.saver.reduce_brightness",
                "Reduce brightness in saver",
                STORED,
                s.saver.reduce_brightness,
            ),
            stepper(
                "power.saver.brightness_cap",
                "Brightness cap in saver",
                STORED,
                format!("{}%", s.saver.brightness_cap_pct),
                s.saver.brightness_cap_pct as f32 / 100.0,
            ),
            toggle(
                "power.saver.limit_background",
                "Limit background apps in saver",
                STORED,
                s.saver.limit_background_apps,
            ),
            toggle(
                "power.saver.defer_updates",
                "Defer updates in saver",
                STORED,
                s.saver.defer_updates,
            ),
            stepper(
                "power.critical.low",
                "Low battery warning at",
                STORED,
                format!("{}%", s.critical.low_pct),
                s.critical.low_pct as f32 / 100.0,
            ),
            stepper(
                "power.critical.critical",
                "Critical battery at",
                STORED,
                format!("{}%", s.critical.critical_pct),
                s.critical.critical_pct as f32 / 100.0,
            ),
            choice(
                "power.critical.action",
                "At critical battery",
                PLAN,
                &CriticalAction::ALL,
                s.critical.critical_action,
                CriticalAction::label,
            ),
        ],
        Section::ChargeLimit => vec![
            toggle(
                "power.charge_limit.enabled",
                "Limit charging",
                PLAN,
                s.charge_limit.enabled,
            ),
            stepper(
                "power.charge_limit.limit",
                "Charge limit",
                PLAN,
                format!("{}%", s.charge_limit.limit_pct),
                s.charge_limit.limit_pct as f32 / 100.0,
            ),
            info(
                "power.charge_limit.firmware",
                "Firmware threshold now",
                LIVE,
                match snapshot.primary_battery() {
                    Some(b) => match b.charge_end_threshold_pct {
                        Some(pct) => format!("{pct}%"),
                        None => "Not reported by firmware".into(),
                    },
                    None => "No battery detected".into(),
                },
            ),
            toggle(
                "power.charge_limit.full_once",
                "Charge to full once",
                PLAN,
                s.charge_limit.charge_to_full_once,
            ),
        ],
        Section::WakeTimers => {
            if s.wake_timers.is_empty() {
                vec![info(
                    "power.wake_timers.empty",
                    "Wake timers",
                    "Stored preferences; arming needs an RTC/scheduler backend (plan only)",
                    "None".into(),
                )]
            } else {
                s.wake_timers
                    .iter()
                    .map(|t| {
                        info(
                            "power.wake_timers.item",
                            &t.label,
                            PLAN,
                            format!(
                                "{} · {} · {}",
                                t.schedule.label(),
                                t.wake_from.label(),
                                if t.enabled { "enabled" } else { "disabled" }
                            ),
                        )
                    })
                    .collect()
            }
        }
        Section::Energy => vec![
            info(
                "power.energy.summary",
                "Energy report",
                "Estimate from sampled power draw; no accounting backend yet",
                "No data collected yet".into(),
            ),
            toggle(
                "power.indicator.show_in_tray",
                "Show battery in tray",
                STORED,
                s.indicator.show_in_tray,
            ),
            choice(
                "power.indicator.style",
                "Battery indicator",
                STORED,
                &BatteryIndicatorStyle::ALL,
                s.indicator.style,
                BatteryIndicatorStyle::label,
            ),
        ],
        Section::Session => SessionAction::ALL
            .iter()
            .map(|action| Row {
                id: match action {
                    SessionAction::Sleep => "power.session.sleep",
                    SessionAction::Hibernate => "power.session.hibernate",
                    SessionAction::Restart => "power.session.restart",
                    SessionAction::Shutdown => "power.session.shutdown",
                    SessionAction::Lock => "power.session.lock",
                    SessionAction::LogOut => "power.session.logout",
                },
                label: action.label().into(),
                desc: match action.confirmation() {
                    ConfirmationRequirement::TypedPhrase(phrase) => {
                        format!("Plan only; requires typing {phrase} to confirm")
                    }
                    ConfirmationRequirement::ClickConfirm => {
                        "Plan only; requires confirmation".into()
                    }
                    ConfirmationRequirement::None => "Plan only".into(),
                },
                kind: RowKind::SessionAction(*action),
            })
            .collect(),
        Section::Agent => {
            let mut rows = vec![
                toggle(
                    "power.agent.enabled",
                    "Allow agents to use power settings",
                    STORED,
                    s.agent.enabled,
                ),
                toggle(
                    "power.agent.audit",
                    "Audit agent power actions",
                    STORED,
                    s.agent.audit.enabled,
                ),
            ];
            for action in AgentAction::ALL {
                rows.push(info(
                    "power.agent.permission",
                    action.label(),
                    if action.is_sensitive() {
                        "Stored preference; capped at Ask first, typed confirmation still required"
                    } else {
                        STORED
                    },
                    s.agent.permission(action).label().into(),
                ));
            }
            rows
        }
    }
}

fn battery_rows(s: &PowerSettings, snapshot: &PowerSnapshot) -> Vec<Row> {
    let _ = s;
    let mut rows = vec![info(
        "power.battery.summary",
        "Power status",
        LIVE,
        snapshot.summary(),
    )];
    match snapshot.primary_battery() {
        None => {
            rows.push(info(
                "power.battery.none",
                "Battery",
                LIVE,
                "No battery detected (desktop or virtual machine)".into(),
            ));
        }
        Some(b) => {
            let opt = |v: Option<String>| v.unwrap_or_else(|| "Not reported".into());
            rows.push(info(
                "power.battery.capacity",
                "Charge",
                LIVE,
                opt(b.capacity_pct.map(|v| format!("{v}%"))),
            ));
            rows.push(info(
                "power.battery.status",
                "Status",
                LIVE,
                b.status.label().into(),
            ));
            rows.push(info(
                "power.battery.health",
                "Health",
                LIVE,
                match b.health_pct() {
                    Some(pct) => format!("{} ({}% of design capacity)", b.health.label(), pct),
                    None => b.health.label().into(),
                },
            ));
            rows.push(info(
                "power.battery.cycles",
                "Cycle count",
                LIVE,
                opt(b.cycle_count.map(|v| v.to_string())),
            ));
            rows.push(info(
                "power.battery.voltage",
                "Voltage",
                LIVE,
                opt(b.voltage_mv.map(|v| format!("{:.2} V", v as f64 / 1000.0))),
            ));
            rows.push(info(
                "power.battery.technology",
                "Technology",
                LIVE,
                b.technology.label().into(),
            ));
            if let Some(min) = b.time_remaining_min() {
                rows.push(info(
                    "power.battery.time_remaining",
                    "Time remaining",
                    "Estimate from current power draw",
                    fmt_minutes(min),
                ));
            }
        }
    }
    rows.push(info(
        "power.ac.online",
        "AC adapter",
        LIVE,
        match snapshot.on_ac() {
            Some(true) => "Plugged in".into(),
            Some(false) => "Unplugged".into(),
            None => "Not reported".into(),
        },
    ));
    rows
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowAction {
    Toggle,
    Cycle { dir: i32 },
    Step { dir: i32 },
    Activate,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    None,
    /// Model changed; caller persists `to_text()`.
    StoredOnly,
    /// Caller must show the confirmation flow for this plan.
    NeedsConfirmation(SessionActionPlan),
    /// Caller may show these planned commands; never run them here.
    PlanOnly(Vec<PlannedCommand>),
}

fn cycle<T: Copy + PartialEq>(all: &[T], current: T, dir: i32) -> T {
    let idx = all.iter().position(|v| *v == current).unwrap_or(0) as i32;
    all[(idx + dir).rem_euclid(all.len() as i32) as usize]
}

/// Apply a row interaction to the model. Session rows only ever
/// return a plan needing confirmation; nothing executes.
pub fn apply(s: &mut PowerSettings, id: &str, action: RowAction) -> (Effect, String) {
    let dir = match action {
        RowAction::Cycle { dir } | RowAction::Step { dir } => dir,
        _ => 1,
    };
    let stored = |msg: String| (Effect::StoredOnly, msg);
    match id {
        "power.profile.ac" => {
            s.profile.on_ac = cycle(&PowerProfile::ALL, s.profile.on_ac, dir);
            (
                Effect::PlanOnly(plan_profile_commands(s.profile.on_ac)),
                format!("Power mode (plugged in): {}", s.profile.on_ac.label()),
            )
        }
        "power.profile.battery" => {
            s.profile.on_battery = cycle(&PowerProfile::ALL, s.profile.on_battery, dir);
            stored(format!(
                "Power mode (battery): {}",
                s.profile.on_battery.label()
            ))
        }
        "power.profile.auto_switch" => {
            s.profile.auto_switch_on_ac_change = !s.profile.auto_switch_on_ac_change;
            stored(format!(
                "Auto-switch: {}",
                s.profile.auto_switch_on_ac_change
            ))
        }
        "power.timeouts.ac.dim" => timeout_apply(s, PowerSource::Ac, "dim", dir),
        "power.timeouts.ac.screen" => timeout_apply(s, PowerSource::Ac, "screen", dir),
        "power.timeouts.ac.sleep" => timeout_apply(s, PowerSource::Ac, "sleep", dir),
        "power.timeouts.ac.hibernate" => timeout_apply(s, PowerSource::Ac, "hibernate", dir),
        "power.timeouts.battery.dim" => timeout_apply(s, PowerSource::Battery, "dim", dir),
        "power.timeouts.battery.screen" => timeout_apply(s, PowerSource::Battery, "screen", dir),
        "power.timeouts.battery.sleep" => timeout_apply(s, PowerSource::Battery, "sleep", dir),
        "power.timeouts.battery.hibernate" => {
            timeout_apply(s, PowerSource::Battery, "hibernate", dir)
        }
        "power.timeouts.require_sign_in_on_wake" => {
            s.timeouts.require_sign_in_on_wake = !s.timeouts.require_sign_in_on_wake;
            stored(format!(
                "Require sign-in on wake: {}",
                s.timeouts.require_sign_in_on_wake
            ))
        }
        "power.timeouts.dynamic_lock" => {
            s.timeouts.dynamic_lock = !s.timeouts.dynamic_lock;
            stored(format!("Dynamic lock: {}", s.timeouts.dynamic_lock))
        }
        "power.buttons.lid_ac" => {
            s.buttons.lid_close_ac = cycle(&ButtonAction::ALL, s.buttons.lid_close_ac, dir);
            stored(format!(
                "Lid (plugged in): {}",
                s.buttons.lid_close_ac.label()
            ))
        }
        "power.buttons.lid_battery" => {
            s.buttons.lid_close_battery =
                cycle(&ButtonAction::ALL, s.buttons.lid_close_battery, dir);
            stored(format!(
                "Lid (battery): {}",
                s.buttons.lid_close_battery.label()
            ))
        }
        "power.buttons.ignore_lid_when_docked" => {
            s.buttons.ignore_lid_when_docked = !s.buttons.ignore_lid_when_docked;
            stored(format!(
                "Ignore lid when docked: {}",
                s.buttons.ignore_lid_when_docked
            ))
        }
        "power.buttons.power" => {
            s.buttons.power_button = cycle(&ButtonAction::ALL, s.buttons.power_button, dir);
            stored(format!("Power button: {}", s.buttons.power_button.label()))
        }
        "power.buttons.sleep" => {
            s.buttons.sleep_button = cycle(&ButtonAction::ALL, s.buttons.sleep_button, dir);
            stored(format!("Sleep button: {}", s.buttons.sleep_button.label()))
        }
        "power.saver.auto_enable" => {
            s.saver.auto_enable = !s.saver.auto_enable;
            stored(format!("Battery saver auto: {}", s.saver.auto_enable))
        }
        "power.saver.threshold" => {
            s.saver.threshold_pct = (s.saver.threshold_pct as i32 + dir * 5).clamp(
                MIN_SAVER_THRESHOLD_PCT as i32,
                MAX_SAVER_THRESHOLD_PCT as i32,
            ) as u8;
            stored(format!("Saver threshold: {}%", s.saver.threshold_pct))
        }
        "power.saver.override" => {
            s.saver.manual_override = cycle(&SaverOverride::ALL, s.saver.manual_override, dir);
            stored(format!(
                "Saver override: {}",
                s.saver.manual_override.label()
            ))
        }
        "power.saver.reduce_brightness" => {
            s.saver.reduce_brightness = !s.saver.reduce_brightness;
            stored(format!("Reduce brightness: {}", s.saver.reduce_brightness))
        }
        "power.saver.brightness_cap" => {
            s.saver.brightness_cap_pct =
                (s.saver.brightness_cap_pct as i32 + dir * 5).clamp(10, 100) as u8;
            stored(format!("Brightness cap: {}%", s.saver.brightness_cap_pct))
        }
        "power.saver.limit_background" => {
            s.saver.limit_background_apps = !s.saver.limit_background_apps;
            stored(format!(
                "Limit background: {}",
                s.saver.limit_background_apps
            ))
        }
        "power.saver.defer_updates" => {
            s.saver.defer_updates = !s.saver.defer_updates;
            stored(format!("Defer updates: {}", s.saver.defer_updates))
        }
        "power.critical.low" => {
            s.critical.low_pct = (s.critical.low_pct as i32 + dir * 5)
                .clamp(MIN_LOW_PCT as i32, MAX_LOW_PCT as i32)
                as u8;
            stored(format!("Low battery at: {}%", s.critical.low_pct))
        }
        "power.critical.critical" => {
            s.critical.critical_pct = (s.critical.critical_pct as i32 + dir)
                .clamp(MIN_CRITICAL_PCT as i32, MAX_CRITICAL_PCT as i32)
                as u8;
            stored(format!("Critical battery at: {}%", s.critical.critical_pct))
        }
        "power.critical.action" => {
            s.critical.critical_action =
                cycle(&CriticalAction::ALL, s.critical.critical_action, dir);
            stored(format!(
                "Critical action: {}",
                s.critical.critical_action.label()
            ))
        }
        "power.charge_limit.enabled" => {
            s.charge_limit.enabled = !s.charge_limit.enabled;
            stored(format!("Charge limit: {}", s.charge_limit.enabled))
        }
        "power.charge_limit.limit" => {
            s.charge_limit.limit_pct = (s.charge_limit.limit_pct as i32 + dir * 5)
                .clamp(MIN_CHARGE_LIMIT_PCT as i32, MAX_CHARGE_LIMIT_PCT as i32)
                as u8;
            stored(format!("Charge limit: {}%", s.charge_limit.limit_pct))
        }
        "power.charge_limit.full_once" => {
            s.charge_limit.charge_to_full_once = !s.charge_limit.charge_to_full_once;
            stored(format!(
                "Charge to full once: {}",
                s.charge_limit.charge_to_full_once
            ))
        }
        "power.indicator.show_in_tray" => {
            s.indicator.show_in_tray = !s.indicator.show_in_tray;
            stored(format!("Show in tray: {}", s.indicator.show_in_tray))
        }
        "power.indicator.style" => {
            s.indicator.style = cycle(&BatteryIndicatorStyle::ALL, s.indicator.style, dir);
            stored(format!("Indicator: {}", s.indicator.style.label()))
        }
        "power.agent.enabled" => {
            s.agent.enabled = !s.agent.enabled;
            stored(format!("Agent power access: {}", s.agent.enabled))
        }
        "power.agent.audit" => {
            s.agent.audit.enabled = !s.agent.audit.enabled;
            stored(format!("Agent audit: {}", s.agent.audit.enabled))
        }
        "power.session.sleep" => session_effect(SessionAction::Sleep),
        "power.session.hibernate" => session_effect(SessionAction::Hibernate),
        "power.session.restart" => session_effect(SessionAction::Restart),
        "power.session.shutdown" => session_effect(SessionAction::Shutdown),
        "power.session.lock" => session_effect(SessionAction::Lock),
        "power.session.logout" => session_effect(SessionAction::LogOut),
        _ => (Effect::None, format!("unknown power row: {id}")),
    }
}

fn timeout_apply(
    s: &mut PowerSettings,
    source: PowerSource,
    field: &'static str,
    dir: i32,
) -> (Effect, String) {
    let timeouts = s.timeouts.for_source_mut(source);
    let current = timeouts.get(field).flatten();
    let next = cycle_timeout(current, dir);
    timeouts.set(field, next);
    (
        Effect::StoredOnly,
        format!(
            "{} {} timeout: {}",
            source.label(),
            field,
            fmt_timeout(next)
        ),
    )
}

fn session_effect(action: SessionAction) -> (Effect, String) {
    (
        Effect::NeedsConfirmation(plan_session_action(action, 0, true, Vec::new(), false)),
        format!("{} requires confirmation (plan only)", action.label()),
    )
}

// ------------------------------------------------------------------
// Tests (self-contained: rustc --test settings_power.rs)
// ------------------------------------------------------------------

// ---------------------------------------------------------------------
// Real backend executor. The model above never spawns anything
// (`execute_plan` / `ConfirmedPlan::execute` still refuse); this
// section is the reviewed backend that consumes plans after the
// confirmation gates. Safety: allowlisted argv only (a hand-built
// plan naming `sh`, `sudo`, `cpupower`, `rtcwake`, or any other
// program/verb is refused before anything runs), Root-privilege
// steps refuse outright, Polkit steps run unprivileged and let
// the daemon prompt, destructive session actions need the typed
// phrase the model already required, and profile changes are
// read back. Nothing here ever escalates silently.
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecStatus {
    Applied,
    Unavailable,
    Failed,
    Refused,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecOutcome {
    pub status: ExecStatus,
    pub message: String,
    pub attempted: Vec<Vec<String>>,
}

impl ExecOutcome {
    fn new(status: ExecStatus, message: String, attempted: Vec<Vec<String>>) -> Self {
        Self {
            status,
            message,
            attempted,
        }
    }
    pub fn applied(&self) -> bool {
        self.status == ExecStatus::Applied
    }
}

pub const POWER_BACKEND_PROGRAMS: &[&str] = &[
    "powerprofilesctl",
    "systemctl",
    "loginctl",
    "systemd-inhibit",
    "brightnessctl",
];

/// Validate one planned argv against the allowlist. Returns the
/// refusal reason. This is the gate that keeps a crafted plan
/// (shell strings, governor writes, RTC alarms, arbitrary
/// systemctl units) from ever reaching a runner.
pub fn validate_power_argv(argv: &[String]) -> Result<(), String> {
    let Some((program, args)) = argv.split_first() else {
        return Err("empty argv".into());
    };
    if !POWER_BACKEND_PROGRAMS.contains(&program.as_str()) {
        return Err(format!(
            "{program} is not an allowlisted power backend (no shell, no sudo, no direct sysfs/governor writes)"
        ));
    }
    let args: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let ok = match (program.as_str(), args.as_slice()) {
        ("powerprofilesctl", ["set", profile]) => {
            matches!(*profile, "power-saver" | "balanced" | "performance")
        }
        ("powerprofilesctl", ["get"]) => true,
        ("systemctl", [verb]) => matches!(
            *verb,
            "suspend"
                | "hibernate"
                | "hybrid-sleep"
                | "suspend-then-hibernate"
                | "reboot"
                | "poweroff"
                | "lock-session"
        ),
        ("systemctl", [verb, "--force"]) => matches!(*verb, "reboot" | "poweroff"),
        ("systemctl", ["terminate-session", "self"]) => true,
        ("systemctl", ["terminate-session", "self", "--force"]) => true,
        ("loginctl", ["lock-session"]) => true,
        ("loginctl", ["terminate-session", "self"]) => true,
        ("systemd-inhibit", ["--list"]) => true,
        ("brightnessctl", ["set", pct]) => pct
            .strip_suffix('%')
            .and_then(|n| n.parse::<u32>().ok())
            .is_some_and(|n| n <= 100),
        ("brightnessctl", ["get"]) | ("brightnessctl", ["max"]) => true,
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err(format!(
            "argv {:?} is not an allowlisted power command",
            argv.join(" ")
        ))
    }
}

type Runner<'a> = &'a dyn crate::settings_backends::CommandRunner;

fn run_argv(
    runner: Runner<'_>,
    attempted: &mut Vec<Vec<String>>,
    argv: &[String],
) -> Result<crate::settings_backends::CommandOutput, String> {
    validate_power_argv(argv)?;
    attempted.push(argv.to_vec());
    runner.run(argv)
}

/// Execute a confirmed plan. `confirmed` must be true (the UI /
/// agent confirmation gate); unconfirmed, Root, or non-allowlisted
/// steps refuse before anything runs. Steps run in order and stop
/// at the first failure; a profile set is read back and a
/// disagreement is a failure, not a claimed success.
pub fn execute_plan_with(
    plan: &[PlannedCommand],
    runner: Runner<'_>,
    confirmed: bool,
) -> ExecOutcome {
    let mut attempted: Vec<Vec<String>> = Vec::new();
    if plan.is_empty() {
        return ExecOutcome::new(
            ExecStatus::Refused,
            "empty power plan; nothing to execute".into(),
            attempted,
        );
    }
    if !confirmed {
        return ExecOutcome::new(
            ExecStatus::Refused,
            "power plan needs explicit confirmation before execution; nothing ran".into(),
            attempted,
        );
    }
    // Validate the whole plan first: a bad step anywhere means
    // nothing runs at all (no half-applied session actions).
    for step in plan {
        if step.privilege == Privilege::Root {
            return ExecOutcome::new(
                ExecStatus::Refused,
                format!(
                    "{} needs root; Crabby never escalates from Settings (stored plan only)",
                    step.display()
                ),
                attempted,
            );
        }
        if let Err(reason) = validate_power_argv(&step.argv) {
            return ExecOutcome::new(ExecStatus::Refused, reason, attempted);
        }
    }
    let mut messages: Vec<String> = Vec::new();
    for step in plan {
        match run_argv(runner, &mut attempted, &step.argv) {
            Ok(out) if out.success => {
                messages.push(step.description.clone());
                // Read back a profile set.
                if step.argv.first().map(|s| s.as_str()) == Some("powerprofilesctl")
                    && step.argv.get(1).map(|s| s.as_str()) == Some("set")
                {
                    let want = step.argv.get(2).cloned().unwrap_or_default();
                    let get = vec!["powerprofilesctl".to_string(), "get".to_string()];
                    if let Ok(rb) = run_argv(runner, &mut attempted, &get) {
                        if rb.success && rb.stdout.trim() != want {
                            return ExecOutcome::new(
                                ExecStatus::Failed,
                                format!(
                                    "power profile set to {want} but read back as {:?}; not claiming success",
                                    rb.stdout.trim()
                                ),
                                attempted,
                            );
                        }
                        if rb.success {
                            messages.push(format!("profile read back: {want}"));
                        }
                    }
                }
            }
            Ok(out) => {
                return ExecOutcome::new(
                    ExecStatus::Failed,
                    format!(
                        "{} failed: {}",
                        step.display(),
                        out.stderr
                            .trim()
                            .lines()
                            .last()
                            .filter(|l| !l.is_empty())
                            .or_else(|| out.stdout.trim().lines().last())
                            .unwrap_or("no output (polkit may have been declined)")
                    ),
                    attempted,
                )
            }
            Err(e) => {
                return ExecOutcome::new(
                    ExecStatus::Unavailable,
                    format!("{} unavailable: {e}; nothing changed", step.argv[0]),
                    attempted,
                )
            }
        }
    }
    ExecOutcome::new(
        ExecStatus::Applied,
        format!("applied: {}", messages.join("; ")),
        attempted,
    )
}

/// Apply a power profile through power-profiles-daemon with
/// read-back. The cpupower governor fallback in
/// `plan_profile_commands` is Root and is never run here.
pub fn apply_profile_with(profile: PowerProfile, runner: Runner<'_>) -> ExecOutcome {
    let plan = vec![PlannedCommand::new(
        &["powerprofilesctl", "set", profile.powerprofilesctl_name()],
        Privilege::Polkit,
        &format!("Set profile to {}", profile.label()),
    )];
    execute_plan_with(&plan, runner, true)
}

/// Current profile from power-profiles-daemon, if it answers.
pub fn read_profile_with(runner: Runner<'_>) -> Option<PowerProfile> {
    let argv = vec!["powerprofilesctl".to_string(), "get".to_string()];
    let mut attempted = Vec::new();
    let out = run_argv(runner, &mut attempted, &argv).ok()?;
    if !out.success {
        return None;
    }
    match out.stdout.trim() {
        "power-saver" => Some(PowerProfile::Saver),
        "balanced" => Some(PowerProfile::Balanced),
        "performance" => Some(PowerProfile::Performance),
        _ => None,
    }
}

/// Set backlight via brightnessctl (unprivileged, udev rules) and
/// read it back as a percentage of max.
pub fn set_brightness_with(pct: u8, runner: Runner<'_>) -> ExecOutcome {
    let plan = vec![PlannedCommand::new(
        &["brightnessctl", "set", &format!("{}%", pct.min(100))],
        Privilege::UserSession,
        &format!("Set brightness to {}%", pct.min(100)),
    )];
    let mut out = execute_plan_with(&plan, runner, true);
    if out.applied() {
        let get = vec!["brightnessctl".to_string(), "get".to_string()];
        let max = vec!["brightnessctl".to_string(), "max".to_string()];
        let mut attempted = out.attempted.clone();
        if let (Ok(g), Ok(m)) = (
            run_argv(runner, &mut attempted, &get),
            run_argv(runner, &mut attempted, &max),
        ) {
            if let (Ok(gv), Ok(mv)) = (
                g.stdout.trim().parse::<u64>(),
                m.stdout.trim().parse::<u64>(),
            ) {
                if mv > 0 {
                    let read_pct = (gv * 100 / mv) as i64;
                    if (read_pct - i64::from(pct.min(100))).abs() > 2 {
                        out.status = ExecStatus::Failed;
                        out.message = format!(
                            "brightness set to {}% but read back {read_pct}%; not claiming success",
                            pct.min(100)
                        );
                    } else {
                        out.message =
                            format!("brightness {}% (read back {read_pct}%)", pct.min(100));
                    }
                }
            }
        }
        out.attempted = attempted;
    }
    out
}

/// Parse `systemd-inhibit --list` (no --no-legend on older
/// systemd): WHO UID USER PID COMM WHAT WHY MODE columns. Returns
/// "who: why (what)" lines for inhibitors blocking sleep/shutdown.
pub fn parse_inhibitors(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with("WHO") && !l.contains("inhibitors listed"))
        .filter_map(|l| {
            // WHAT is a colon list like sleep:idle or shutdown.
            let what_at = ["sleep", "shutdown", "idle", "handle-lid-switch"]
                .iter()
                .filter_map(|w| l.find(w))
                .min()?;
            let who = l[..what_at].split_whitespace().next().unwrap_or("unknown");
            let rest = &l[what_at..];
            let mut parts = rest.splitn(2, char::is_whitespace);
            let what = parts.next().unwrap_or("");
            let why_mode = parts.next().unwrap_or("").trim();
            let why = why_mode
                .rsplit_once(char::is_whitespace)
                .map(|(why, _mode)| why.trim())
                .filter(|w| !w.is_empty())
                .unwrap_or(why_mode);
            Some(if why.is_empty() {
                format!("{who} ({what})")
            } else {
                format!("{who}: {why} ({what})")
            })
        })
        .take(16)
        .collect()
}

/// Live inhibitors blocking session actions, for the confirmation
/// dialog. Empty when systemd-inhibit is absent (labelled by the
/// caller as "not probed", never as "none" with certainty).
pub fn read_inhibitors_with(runner: Runner<'_>) -> Option<Vec<String>> {
    let argv = vec!["systemd-inhibit".to_string(), "--list".to_string()];
    let mut attempted = Vec::new();
    let out = run_argv(runner, &mut attempted, &argv).ok()?;
    out.success.then(|| parse_inhibitors(&out.stdout))
}

impl ConfirmedPlan {
    /// Execute through the real backend. The confirmation that
    /// produced this plan (typed phrase / click / inhibitor
    /// acknowledgement) is the gate; delay handling stays with
    /// the UI countdown, which calls this when it reaches zero.
    pub fn execute_with(&self, runner: Runner<'_>) -> ExecOutcome {
        execute_plan_with(&self.plan.commands, runner, true)
    }
}

/// One-shot session action for the Settings button rows: builds
/// the model plan, applies its confirmation rule (typed phrase
/// for restart/shutdown — a bare click is refused with guidance),
/// checks live inhibitors for destructive actions, then executes.
pub fn execute_session_action_with(
    action: SessionAction,
    typed: Option<&str>,
    clicked: bool,
    runner: Runner<'_>,
) -> ExecOutcome {
    let inhibitors = if action.is_destructive() {
        read_inhibitors_with(runner).unwrap_or_default()
    } else {
        Vec::new()
    };
    let plan = plan_session_action(action, 0, false, inhibitors, false);
    match confirm_session_action(plan, typed, clicked, None) {
        Ok(confirmed) => confirmed.execute_with(runner),
        Err(e) => ExecOutcome::new(
            ExecStatus::Refused,
            format!("{} not run: {}", action.label(), e.message()),
            Vec::new(),
        ),
    }
}

// ---------------------------------------------------------------------
// Host executor round 2: whole Power settings -> host
// ---------------------------------------------------------------------
// Distinct from `apply_profile_with` / session actions: this
// applies timeouts, button/lid actions, battery-saver and
// critical-battery preferences. Linux: GNOME settings-daemon power
// + session/screensaver schemas (read back) and powerprofilesctl
// for a forced saver. Windows: `powercfg /change` on the active
// scheme (unprivileged; hibernate enable/disable is admin and is
// refused, as are lid/button actions which need scheme GUIDs this
// layer does not guess). macOS: screensaver idle/lock via
// defaults; sleep/button/charge settings need admin (`pmset`
// writes system prefs) and are refused by name. Charge limits,
// wake timers and per-app background policy have no stock
// unprivileged writer on any OS and are refused.

use crate::settings_backends::{CommandRunner, HostApply, HostOutcome};
use crate::settings_personalization::OsKind;

fn gnome_button_action(action: ButtonAction) -> Option<&'static str> {
    Some(match action {
        ButtonAction::DoNothing => "nothing",
        ButtonAction::Sleep => "suspend",
        ButtonAction::Hibernate => "hibernate",
        ButtonAction::Shutdown => "shutdown",
        ButtonAction::Lock => "blank",
        ButtonAction::TurnOffDisplay => "blank",
        ButtonAction::Ask => return None,
    })
}

fn gnome_critical_action(action: CriticalAction) -> &'static str {
    match action {
        CriticalAction::Sleep => "suspend",
        CriticalAction::Hibernate => "hibernate",
        CriticalAction::Shutdown => "poweroff",
        CriticalAction::DoNothing => "nothing",
    }
}

/// Minutes -> powercfg minutes (0 = never), capped to a sane day.
pub fn powercfg_minutes(minutes: Option<u32>) -> u32 {
    minutes.map_or(0, |m| m.min(24 * 60))
}

pub fn apply_power_host_with(
    runner: &dyn CommandRunner,
    os: OsKind,
    s: &PowerSettings,
) -> HostOutcome {
    let mut a = HostApply::new();
    match os {
        OsKind::Linux => {
            let p = "org.gnome.settings-daemon.plugins.power";
            // Idle delay is session-wide (no AC/battery split in
            // GNOME): apply the stricter (smaller, never = large)
            // screen-off so neither source stays lit past its setting.
            let screen_off = [
                s.timeouts.on_ac.screen_off_min,
                s.timeouts.on_battery.screen_off_min,
            ]
            .into_iter()
            .flatten()
            .min();
            a.gsettings(
                runner,
                "screen blank delay",
                "org.gnome.desktop.session",
                "idle-delay",
                &format!("uint32 {}", screen_off.map_or(0, |m| m.saturating_mul(60))),
            );
            for (label, timeouts, suffix) in [
                ("AC", &s.timeouts.on_ac, "ac"),
                ("battery", &s.timeouts.on_battery, "battery"),
            ] {
                a.gsettings(
                    runner,
                    &format!("sleep timeout ({label})"),
                    p,
                    &format!("sleep-inactive-{suffix}-timeout"),
                    &timeouts
                        .sleep_min
                        .map_or(0, |m| m.saturating_mul(60))
                        .to_string(),
                );
                a.gsettings(
                    runner,
                    &format!("sleep action ({label})"),
                    p,
                    &format!("sleep-inactive-{suffix}-type"),
                    if timeouts.sleep_min.is_some() {
                        "suspend"
                    } else {
                        "nothing"
                    },
                );
            }
            a.gsettings_bool(
                runner,
                "idle dim",
                p,
                "idle-dim",
                s.timeouts.on_battery.dim_screen_min.is_some(),
            );
            for (label, key, action) in [
                ("power button", "button-power", s.buttons.power_button),
                ("sleep button", "button-sleep", s.buttons.sleep_button),
                (
                    "lid close (AC)",
                    "lid-close-ac-action",
                    s.buttons.lid_close_ac,
                ),
                (
                    "lid close (battery)",
                    "lid-close-battery-action",
                    s.buttons.lid_close_battery,
                ),
            ] {
                match gnome_button_action(action) {
                    Some(value) => a.gsettings(runner, label, p, key, value),
                    None => a.leg_refused(
                        label,
                        "GNOME has no ask-on-button action; Crabby shell prompts",
                    ),
                }
            }
            a.gsettings_bool(
                runner,
                "lock on suspend",
                "org.gnome.desktop.screensaver",
                "ubuntu-lock-on-suspend",
                s.timeouts.require_sign_in_on_wake,
            );
            a.gsettings_bool(
                runner,
                "screensaver lock",
                "org.gnome.desktop.screensaver",
                "lock-enabled",
                s.timeouts.require_sign_in_on_wake,
            );
            a.gsettings(
                runner,
                "low battery percent",
                p,
                "percentage-low",
                &s.critical.low_pct.to_string(),
            );
            a.gsettings(
                runner,
                "critical battery percent",
                p,
                "percentage-critical",
                &s.critical.critical_pct.to_string(),
            );
            a.gsettings(
                runner,
                "critical battery action",
                p,
                "critical-battery-action",
                gnome_critical_action(s.critical.critical_action),
            );
            a.gsettings_bool(
                runner,
                "battery percentage in tray",
                "org.gnome.desktop.interface",
                "show-battery-percentage",
                s.indicator.show_in_tray,
            );
            match s.saver.manual_override {
                SaverOverride::ForceOn => a.command(
                    runner,
                    "battery saver forced on",
                    &["powerprofilesctl", "set", "power-saver"],
                ),
                SaverOverride::ForceOff => a.command(
                    runner,
                    "battery saver forced off",
                    &["powerprofilesctl", "set", "balanced"],
                ),
                SaverOverride::Auto => a.leg_refused(
                    "automatic battery saver threshold",
                    "GNOME/power-profiles-daemon has no stock auto-threshold setting; Crabby session services enforce it",
                ),
            }
            a.leg_refused("hibernate timeout",
                "GNOME power settings have no hibernate idle timeout; Crabby session services enforce it");
        }
        OsKind::Windows => {
            for (label, key, minutes) in [
                (
                    "monitor timeout (AC)",
                    "monitor-timeout-ac",
                    s.timeouts.on_ac.screen_off_min,
                ),
                (
                    "monitor timeout (battery)",
                    "monitor-timeout-dc",
                    s.timeouts.on_battery.screen_off_min,
                ),
                (
                    "standby timeout (AC)",
                    "standby-timeout-ac",
                    s.timeouts.on_ac.sleep_min,
                ),
                (
                    "standby timeout (battery)",
                    "standby-timeout-dc",
                    s.timeouts.on_battery.sleep_min,
                ),
                (
                    "hibernate timeout (AC)",
                    "hibernate-timeout-ac",
                    s.timeouts.on_ac.hibernate_min,
                ),
                (
                    "hibernate timeout (battery)",
                    "hibernate-timeout-dc",
                    s.timeouts.on_battery.hibernate_min,
                ),
                (
                    "disk timeout (AC)",
                    "disk-timeout-ac",
                    s.timeouts.on_ac.sleep_min,
                ),
                (
                    "disk timeout (battery)",
                    "disk-timeout-dc",
                    s.timeouts.on_battery.sleep_min,
                ),
            ] {
                let value = powercfg_minutes(minutes).to_string();
                a.command(runner, label, &["powercfg", "/change", key, &value]);
            }
            a.reg_dword(
                runner,
                "require sign-in on wake",
                r"HKCU\Control Panel\Desktop",
                "DelayLockInterval",
                if s.timeouts.require_sign_in_on_wake {
                    0
                } else {
                    0xffff_ffff
                },
            );
            a.leg_refused("lid/power/sleep button actions",
                "Windows button actions are per-scheme GUID values; not guessing GUIDs from a settings write");
            a.leg_refused("battery saver threshold",
                "Windows battery-saver threshold has no documented stock command; Crabby session services enforce it");
            a.leg_refused(
                "critical battery action",
                "Windows critical-battery action is a per-scheme GUID value; not guessing GUIDs",
            );
        }
        OsKind::MacOs => {
            let idle = [
                s.timeouts.on_ac.screen_off_min,
                s.timeouts.on_battery.screen_off_min,
            ]
            .into_iter()
            .flatten()
            .min()
            .map_or(0, |m| m.saturating_mul(60));
            a.defaults(
                runner,
                "screensaver idle time",
                "com.apple.screensaver",
                "idleTime",
                "-int",
                &idle.to_string(),
            );
            a.defaults_bool(
                runner,
                "require password after sleep/screensaver",
                "com.apple.screensaver",
                "askForPassword",
                s.timeouts.require_sign_in_on_wake,
            );
            a.leg_refused("sleep/display/button timeouts",
                "macOS pmset writes system power prefs and needs administrator; refused, not sudo'd");
            a.leg_refused("battery saver and critical action",
                "no stock unprivileged macOS command; Crabby session services enforce what they can");
        }
        OsKind::Other => {
            a.leg_refused("power settings", "no host power backend known for this OS");
        }
    }
    if os != OsKind::Other {
        if s.charge_limit.enabled {
            a.leg_refused("charge limit",
                "charge thresholds are firmware/sysfs writes needing privilege or vendor tools; no stock unprivileged writer");
        }
        if !s.wake_timers.is_empty() {
            a.leg_refused("wake timers",
                "RTC wake programming needs privilege (rtcwake/admin); Crabby session services plan them only");
        }
        if !s.app_policies.is_empty() {
            a.leg_refused("per-app background policy",
                "no stock host per-app background-power setting; Crabby session services enforce it");
        }
        if s.timeouts.dynamic_lock {
            a.leg_refused(
                "dynamic lock",
                "proximity lock is Crabby-shell behaviour with no host setting",
            );
        }
    }
    a.finish("Power")
}

#[cfg(test)]
mod host_round2_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, HostStatus, MockRunner};

    #[test]
    fn linux_power_gsettings_and_windows_powercfg() {
        let s = PowerSettings::default();
        let probe = apply_power_host_with(&MockRunner::new(), OsKind::Linux, &s);
        let mut mock = MockRunner::new();
        for argv in &probe.attempted {
            if argv.len() == 5 && argv[1] == "set" {
                mock = mock
                    .on(
                        &[&argv[0], &argv[1], &argv[2], &argv[3], &argv[4]],
                        CommandOutput::ok(""),
                    )
                    .on(
                        &["gsettings", "get", &argv[2], &argv[3]],
                        CommandOutput::ok(format!("{}\n", argv[4])),
                    );
            }
        }
        let out = apply_power_host_with(&mock, OsKind::Linux, &s);
        assert!(out.applied_legs >= 12, "{}", out.message);
        assert!(out.message.contains("hibernate timeout"), "{}", out.message);

        let out = apply_power_host_with(&MockRunner::new(), OsKind::Windows, &s);
        assert!(out.attempted.iter().filter(|a| a[0] == "powercfg").count() >= 8);
        assert!(out
            .attempted
            .iter()
            .all(|a| a[0] != "powercfg" || a[1] == "/change"));
        assert_eq!(powercfg_minutes(None), 0);
        assert_eq!(powercfg_minutes(Some(99999)), 1440);
    }

    #[test]
    fn mac_and_other_power_honesty() {
        let mut s = PowerSettings::default();
        s.charge_limit.enabled = true;
        let out = apply_power_host_with(&MockRunner::new(), OsKind::MacOs, &s);
        assert!(
            out.attempted.iter().all(|a| a[0] == "defaults"),
            "{:?}",
            out.attempted
        );
        assert!(out.message.contains("charge limit"), "{}", out.message);
        assert!(out.message.contains("pmset"), "{}", out.message);
        let out = apply_power_host_with(&MockRunner::new(), OsKind::Other, &s);
        assert_eq!(out.status, HostStatus::Refused);
        assert!(out.attempted.is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BAT_FILES: &[(&str, &str)] = &[
        ("type", "Battery"),
        ("present", "1"),
        ("status", "Discharging"),
        ("health", "Good"),
        ("capacity", "73"),
        ("capacity_level", "Normal"),
        ("cycle_count", "412"),
        ("technology", "Li-ion"),
        ("manufacturer", "ExampleCells"),
        ("model_name", "EX-50Wh"),
        ("serial_number", "SECRET-SERIAL"),
        ("voltage_now", "11480000"),
        ("voltage_min_design", "10800000"),
        ("energy_now", "36500000"),
        ("energy_full", "47800000"),
        ("energy_full_design", "50000000"),
        ("power_now", "12300000"),
        ("temp", "315"),
        ("charge_control_end_threshold", "80"),
    ];

    fn fixture_snapshot() -> PowerSnapshot {
        let (_, battery, _) = parse_supply_files("BAT0", BAT_FILES).unwrap();
        PowerSnapshot {
            batteries: vec![battery.unwrap()],
            ac_adapters: vec![AcAdapter {
                name: "AC".into(),
                online: Some(false),
            }],
            source: SnapshotSource::Fixture,
            read_at_unix: Some(1_700_000_000),
        }
    }

    #[test]
    fn parses_battery_fixture_fields() {
        let (_, battery, adapter) = parse_supply_files("BAT0", BAT_FILES).unwrap();
        let b = battery.unwrap();
        assert!(adapter.is_none());
        assert_eq!(b.capacity_pct, Some(73));
        assert_eq!(b.status, BatteryStatus::Discharging);
        assert_eq!(b.health, BatteryHealth::Good);
        assert_eq!(b.cycle_count, Some(412));
        assert_eq!(b.voltage_mv, Some(11_480));
        assert_eq!(b.energy_now_mwh, Some(36_500));
        assert_eq!(b.power_now_mw, Some(12_300));
        assert_eq!(b.temp_deci_c, Some(315));
        assert_eq!(b.charge_end_threshold_pct, Some(80));
        assert!(b.has_serial);
        // Serial value is never retained in the model.
        assert!(!format!("{b:?}").contains("SECRET-SERIAL"));
    }

    #[test]
    fn health_and_time_remaining_estimates() {
        let snap = fixture_snapshot();
        let b = snap.primary_battery().unwrap();
        assert_eq!(b.health_pct(), Some(95)); // 47.8 / 50 Wh
                                              // 36.5 Wh at 12.3 W = 178 min.
        assert_eq!(b.time_remaining_min(), Some(178));
        assert!(snap.summary().contains("73%"));
        assert!(snap.summary().contains("estimate"));
    }

    #[test]
    fn missing_fields_are_none_not_zero() {
        let files = [("type", "Battery"), ("status", "Unknown")];
        let (_, battery, _) = parse_supply_files("BAT1", &files).unwrap();
        let b = battery.unwrap();
        assert_eq!(b.capacity_pct, None);
        assert_eq!(b.cycle_count, None);
        assert_eq!(b.voltage_mv, None);
        assert_eq!(b.health_pct(), None);
        assert_eq!(b.time_remaining_min(), None);
        assert!(b.summary().contains("not reported"));
    }

    #[test]
    fn invalid_capacity_clamps_and_garbage_is_none() {
        // Proof11: over-range capacity is refused, not clamped.
        let files = [("type", "Battery"), ("capacity", "250")];
        let (_, battery, _) = parse_supply_files("BAT0", &files).unwrap();
        assert_eq!(battery.unwrap().capacity_pct, None);
        let files = [("type", "Battery"), ("capacity", "full-ish")];
        let (_, battery, _) = parse_supply_files("BAT0", &files).unwrap();
        assert_eq!(battery.unwrap().capacity_pct, None);
    }

    #[test]
    fn ac_adapter_and_on_ac_logic() {
        let files = [("type", "Mains"), ("online", "1")];
        let (kind, battery, adapter) = parse_supply_files("AC", &files).unwrap();
        assert_eq!(kind, SupplyKind::Mains);
        assert!(battery.is_none());
        assert_eq!(adapter.unwrap().online, Some(true));

        let mut snap = fixture_snapshot();
        assert_eq!(snap.on_ac(), Some(false));
        snap.ac_adapters[0].online = Some(true);
        assert_eq!(snap.on_ac(), Some(true));
        snap.ac_adapters.clear();
        assert_eq!(snap.on_ac(), None);
    }

    #[test]
    fn no_battery_is_honest() {
        let snap = PowerSnapshot {
            batteries: Vec::new(),
            ac_adapters: vec![AcAdapter {
                name: "AC".into(),
                online: Some(true),
            }],
            source: SnapshotSource::LinuxSysfs,
            read_at_unix: None,
        };
        assert!(!snap.has_battery());
        assert!(snap.summary().contains("No battery detected"));
        assert!(snap.summary().contains("AC power"));
        let rows = rows(Section::Battery, &PowerSettings::default(), &snap);
        assert!(rows
            .iter()
            .any(|r| matches!(&r.kind, RowKind::Info(v) if v.contains("No battery"))));
    }

    #[test]
    fn unavailable_snapshot_summary() {
        let snap = PowerSnapshot::unavailable("not readable");
        assert!(snap.summary().contains("unavailable"));
    }

    #[test]
    fn rejects_path_like_supply_names() {
        assert!(!valid_supply_name("../BAT0"));
        assert!(!valid_supply_name("BAT/0"));
        assert!(!valid_supply_name(""));
        assert!(valid_supply_name("BAT0"));
        assert!(valid_supply_name(
            "ucsi-source-psy-USBC000:001".replace(':', "-").as_str()
        ));
        assert!(parse_supply_files("../x", BAT_FILES).is_none());
    }

    #[test]
    fn parses_uevent_fixture() {
        let text = "POWER_SUPPLY_NAME=BAT0\nPOWER_SUPPLY_TYPE=Battery\n\
                    POWER_SUPPLY_STATUS=Charging\nPOWER_SUPPLY_CAPACITY=41\n\
                    POWER_SUPPLY_VOLTAGE_NOW=12000000\nPOWER_SUPPLY_CYCLE_COUNT=9\n";
        let (_, battery, _) = parse_uevent("BAT0", text).unwrap();
        let b = battery.unwrap();
        assert_eq!(b.status, BatteryStatus::Charging);
        assert_eq!(b.capacity_pct, Some(41));
        assert_eq!(b.voltage_mv, Some(12_000));
        assert_eq!(b.cycle_count, Some(9));
    }

    #[test]
    fn reads_fixture_directory_like_sysfs() {
        let root = std::env::temp_dir().join(format!("crabby-power-test-{}", std::process::id()));
        let bat = root.join("BAT0");
        let ac = root.join("AC");
        std::fs::create_dir_all(&bat).unwrap();
        std::fs::create_dir_all(&ac).unwrap();
        for (name, value) in BAT_FILES {
            std::fs::write(bat.join(name), format!("{value}\n")).unwrap();
        }
        std::fs::write(ac.join("type"), "Mains\n").unwrap();
        std::fs::write(ac.join("online"), "0\n").unwrap();
        let snap = read_power_supplies_from(&root, Some(42));
        assert_eq!(snap.batteries.len(), 1);
        assert_eq!(snap.batteries[0].capacity_pct, Some(73));
        assert_eq!(snap.on_ac(), Some(false));
        assert_eq!(snap.read_at_unix, Some(42));
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn missing_sysfs_root_is_unavailable_not_panic() {
        let snap = read_power_supplies_from(Path::new("/nonexistent-crabby-power"), None);
        assert!(matches!(snap.source, SnapshotSource::Unavailable(_)));
        assert!(snap.batteries.is_empty());
    }

    #[test]
    fn profile_effective_and_plans() {
        let profiles = ProfileSettings {
            on_ac: PowerProfile::Performance,
            on_battery: PowerProfile::Balanced,
            ..Default::default()
        };
        assert_eq!(
            profiles.effective(Some(true), false),
            PowerProfile::Performance
        );
        assert_eq!(
            profiles.effective(Some(false), false),
            PowerProfile::Balanced
        );
        assert_eq!(profiles.effective(None, false), PowerProfile::Performance);
        assert_eq!(profiles.effective(Some(true), true), PowerProfile::Saver);

        let plan = plan_profile_commands(PowerProfile::Saver);
        assert_eq!(plan[0].argv, vec!["powerprofilesctl", "set", "power-saver"]);
        assert_eq!(plan[0].privilege, Privilege::Polkit);
        assert_eq!(plan[1].privilege, Privilege::Root);
        assert!(!plan[0].is_executable_here());
        assert_eq!(execute_plan(&plan), Err(StubError::ExecutionDisabled));
        assert!(!EXECUTION_ENABLED);
    }

    #[test]
    fn timeout_validation_and_cycling() {
        let mut s = PowerSettings::default();
        assert!(!s.has_errors());
        s.timeouts.on_battery.sleep_min = Some(2); // before screen-off
        assert!(s
            .validate()
            .iter()
            .any(|i| i.severity == IssueSeverity::Warning));
        s.timeouts.on_ac.screen_off_min = Some(5000);
        assert!(s.has_errors());
        let fixed = s.sanitized();
        assert_eq!(fixed.timeouts.on_ac.screen_off_min, Some(MAX_TIMEOUT_MIN));

        assert_eq!(cycle_timeout(Some(5), 1), Some(10));
        assert_eq!(cycle_timeout(None, 1), Some(1));
        assert_eq!(cycle_timeout(Some(1), -1), None);
        assert_eq!(fmt_timeout(None), "Never");
    }

    #[test]
    fn lid_action_docked_and_logind_dropin() {
        let buttons = ButtonSettings::default();
        assert_eq!(
            buttons.lid_action(PowerSource::Battery, false),
            ButtonAction::Sleep
        );
        assert_eq!(
            buttons.lid_action(PowerSource::Battery, true),
            ButtonAction::DoNothing
        );
        let dropin = buttons.logind_dropin();
        assert!(dropin.contains("HandleLidSwitch=suspend"));
        assert!(dropin.contains("HandlePowerKey=ignore")); // Ask -> ignore
    }

    #[test]
    fn saver_active_logic() {
        let saver = BatterySaverSettings::default(); // threshold 20
        assert!(saver.is_active(Some(20), false));
        assert!(!saver.is_active(Some(21), false));
        assert!(!saver.is_active(Some(10), true)); // charging disables
        assert!(!saver.is_active(None, false)); // unknown never auto
        let forced = BatterySaverSettings {
            manual_override: SaverOverride::ForceOn,
            ..saver
        };
        assert!(forced.is_active(None, true));
    }

    #[test]
    fn charge_limit_validation_and_plan() {
        let mut s = PowerSettings::default();
        s.charge_limit.enabled = true;
        s.charge_limit.limit_pct = 80;
        s.charge_limit.start_threshold_pct = Some(85);
        assert!(s.has_errors());
        s.charge_limit.start_threshold_pct = Some(75);
        assert!(!s.has_errors());
        let plan = s.charge_limit.plan_commands("BAT0");
        assert_eq!(plan.len(), 2);
        assert!(plan.iter().all(|c| c.privilege == Privilege::Root));
        assert!(plan[1].display().contains("charge_control_end_threshold"));
        // Path injection via battery name yields no plan at all.
        assert!(s.charge_limit.plan_commands("../../etc").is_empty());
        assert_eq!(plan_clear_charge_limit("BAT0").len(), 1);
    }

    #[test]
    fn wake_timer_validation_and_plan() {
        let mut s = PowerSettings::default();
        let timer = WakeTimer {
            id: "backup".into(),
            label: "Nightly backup".into(),
            schedule: WakeSchedule::Daily { minute_of_day: 180 },
            enabled: true,
            wake_from: WakeFrom::Both,
            action_label: "Run backups".into(),
        };
        assert_eq!(timer.schedule.minutes_until_daily(60), Some(120));
        assert_eq!(timer.schedule.minutes_until_daily(180), Some(0));
        s.add_wake_timer(timer.clone()).unwrap();
        assert!(s.add_wake_timer(timer).is_err()); // duplicate id
        let bad = WakeTimer {
            id: "bad".into(),
            label: "Bad".into(),
            schedule: WakeSchedule::Weekly {
                weekday_mask: 0,
                minute_of_day: 2000,
            },
            enabled: true,
            wake_from: WakeFrom::Sleep,
            action_label: String::new(),
        };
        assert_eq!(validate_wake_timer(&bad).len(), 2);
        let once = WakeTimer {
            schedule: WakeSchedule::Once {
                unix_secs: 1_800_000_000,
            },
            ..bad.clone()
        };
        let plan = once.plan_commands();
        assert_eq!(plan[0].argv[0], "rtcwake");
        assert_eq!(plan[0].privilege, Privilege::Root);
    }

    #[test]
    fn session_plan_typed_confirmation() {
        let plan = plan_session_action(SessionAction::Shutdown, 30, true, Vec::new(), false);
        assert_eq!(
            plan.confirmation,
            ConfirmationRequirement::TypedPhrase("SHUTDOWN")
        );
        assert_eq!(plan.commands[0].argv, vec!["systemctl", "poweroff"]);
        // Wrong / lowercase / missing phrase all refuse.
        for typed in [None, Some("shutdown"), Some("SHUTDOW")] {
            assert!(matches!(
                confirm_session_action(plan.clone(), typed, true, None),
                Err(ConfirmError::PhraseMismatch { .. })
            ));
        }
        let confirmed = confirm_session_action(plan, Some(" SHUTDOWN "), true, Some(7)).unwrap();
        // Even confirmed, execution is disabled in this module.
        assert_eq!(confirmed.execute(), Err(StubError::ExecutionDisabled));
    }

    #[test]
    fn session_plan_inhibitors_block() {
        let plan = plan_session_action(
            SessionAction::Restart,
            0,
            true,
            vec!["Editor (unsaved)".into()],
            false,
        );
        assert!(matches!(
            confirm_session_action(plan, Some("RESTART"), true, None),
            Err(ConfirmError::Inhibited { .. })
        ));
        let forced = plan_session_action(
            SessionAction::Restart,
            0,
            true,
            vec!["Editor (unsaved)".into()],
            true,
        );
        assert!(forced.commands[0].argv.contains(&"--force".to_string()));
        assert!(confirm_session_action(forced, Some("RESTART"), true, None).is_ok());
    }

    #[test]
    fn energy_report_integration() {
        let samples = vec![
            EnergySample {
                unix_secs: 0,
                capacity_pct: Some(80),
                power_mw: Some(10_000),
                on_ac: false,
            },
            EnergySample {
                unix_secs: 3600,
                capacity_pct: Some(60),
                power_mw: Some(10_000),
                on_ac: false,
            },
            // Gap > 1 h: skipped, not extrapolated.
            EnergySample {
                unix_secs: 3600 + 7200,
                capacity_pct: Some(60),
                power_mw: Some(10_000),
                on_ac: false,
            },
            EnergySample {
                unix_secs: 3600 + 7200 + 1800,
                capacity_pct: Some(70),
                power_mw: Some(20_000),
                on_ac: true,
            },
            EnergySample {
                unix_secs: 3600 + 7200 + 3600,
                capacity_pct: Some(80),
                power_mw: Some(20_000),
                on_ac: true,
            },
        ];
        let report = build_energy_report(&samples, Vec::new(), 1, Some(50_000));
        assert_eq!(report.consumed_mwh, 10_000);
        assert_eq!(report.charged_mwh, 10_000); // 20 W for 30 min, rising
        assert_eq!(report.cycle_equivalents_x100(), Some(20));
        assert_eq!(report.estimated_co2_g(400), 4);
        assert!(report.summary().contains("estimate"));
    }

    #[test]
    fn per_app_ranking_and_share() {
        let usage = vec![
            AppBatteryUsage {
                app_id: "mail".into(),
                display_name: "Mail".into(),
                energy_mwh: 500,
                foreground_min: 10,
                background_min: 60,
            },
            AppBatteryUsage {
                app_id: "browser".into(),
                display_name: "Browser".into(),
                energy_mwh: 1500,
                foreground_min: 90,
                background_min: 5,
            },
        ];
        let ranked = rank_app_usage(&usage);
        assert_eq!(ranked[0].app_id, "browser");
        assert_eq!(ranked[0].share_pct(2000), 75);
        assert_eq!(ranked[0].share_pct(0), 0);
    }

    fn agent_settings_on() -> PowerSettings {
        let mut s = PowerSettings::default();
        s.agent.enabled = true;
        s
    }

    #[test]
    fn agent_defaults_and_sensitive_cap() {
        let mut s = agent_settings_on();
        assert_eq!(
            s.agent.permission(AgentAction::ViewPower),
            Permission::Allow
        );
        assert_eq!(
            s.agent.permission(AgentAction::RequestShutdown),
            Permission::Deny
        );
        // Even if a config file says Allow, sensitive caps at Ask.
        s.agent
            .permissions
            .insert(AgentAction::RequestShutdown, Permission::Allow);
        assert_eq!(
            s.agent.permission(AgentAction::RequestShutdown),
            Permission::Ask
        );
        let parsed =
            PowerSettings::parse("agent.enabled=true\nagent.permission.request-shutdown=allow\n");
        assert_eq!(
            parsed.agent.permission(AgentAction::RequestShutdown),
            Permission::Ask
        );
    }

    #[test]
    fn agent_get_honest_without_battery() {
        let s = agent_settings_on();
        let snap = PowerSnapshot::unavailable("vm");
        let mut audit = AuditLog::from_config(&s.agent.audit);
        let ctx = AgentContext::default();
        assert_eq!(
            agent_get(&s, &snap, "battery.capacity_pct", &ctx, &mut audit).unwrap(),
            "unavailable: no battery detected"
        );
        assert_eq!(
            agent_get(&s, &snap, "profile.ac", &ctx, &mut audit).unwrap(),
            "balanced"
        );
        assert!(matches!(
            agent_get(&s, &snap, "battery.serial", &ctx, &mut audit),
            Err(AgentError::UnknownKey(_))
        ));
        assert_eq!(audit.entries().len(), 3);
    }

    #[test]
    fn agent_set_ask_then_confirmed() {
        let mut s = agent_settings_on();
        let mut audit = AuditLog::from_config(&s.agent.audit);
        let mutation = AgentMutation::SetSaverThreshold { pct: 30 };
        let ctx = AgentContext::default();
        assert!(matches!(
            agent_apply(&mut s, mutation.clone(), &ctx, &mut audit),
            Err(AgentError::NeedsConfirmation(_))
        ));
        assert_eq!(s.saver.threshold_pct, 20); // unchanged
        let ctx = AgentContext {
            confirmed: true,
            ..Default::default()
        };
        assert!(agent_apply(&mut s, mutation, &ctx, &mut audit).is_ok());
        assert_eq!(s.saver.threshold_pct, 30);
        // Out-of-range is refused even when confirmed.
        assert!(matches!(
            agent_apply(
                &mut s,
                AgentMutation::SetSaverThreshold { pct: 99 },
                &ctx,
                &mut audit
            ),
            Err(AgentError::InvalidValue(_))
        ));
        assert_eq!(audit.entries().len(), 3);
    }

    #[test]
    fn agent_shutdown_needs_permission_confirmation_and_phrase() {
        let mut s = agent_settings_on();
        let mut audit = AuditLog::from_config(&s.agent.audit);
        let mutation = AgentMutation::RequestSession {
            action: SessionAction::Shutdown,
            delay_secs: 0,
        };
        // Default permission is Deny.
        let ctx = AgentContext {
            confirmed: true,
            typed_confirmation: Some("SHUTDOWN".into()),
            ..Default::default()
        };
        assert!(matches!(
            agent_apply(&mut s, mutation.clone(), &ctx, &mut audit),
            Err(AgentError::Denied(_))
        ));
        // Raise to Ask: confirmation alone is not enough.
        s.agent
            .permissions
            .insert(AgentAction::RequestShutdown, Permission::Ask);
        let ctx = AgentContext {
            confirmed: true,
            ..Default::default()
        };
        assert!(matches!(
            agent_apply(&mut s, mutation.clone(), &ctx, &mut audit),
            Err(AgentError::NeedsTypedConfirmation("SHUTDOWN"))
        ));
        // Phrase + confirmation yields an inert plan.
        let ctx = AgentContext {
            confirmed: true,
            typed_confirmation: Some("SHUTDOWN".into()),
            ..Default::default()
        };
        match agent_apply(&mut s, mutation, &ctx, &mut audit).unwrap() {
            AgentOutcome::SessionPlan(confirmed) => {
                assert_eq!(confirmed.plan.action, SessionAction::Shutdown);
                assert_eq!(confirmed.execute(), Err(StubError::ExecutionDisabled));
            }
            other => panic!("expected session plan, got {other:?}"),
        }
        assert_eq!(audit.entries().len(), 3);
    }

    #[test]
    fn agent_disabled_and_audit_gate() {
        let mut s = PowerSettings::default(); // agent off
        let mut audit = AuditLog::from_config(&s.agent.audit);
        let ctx = AgentContext {
            confirmed: true,
            ..Default::default()
        };
        assert!(matches!(
            agent_apply(
                &mut s,
                AgentMutation::SetSaverThreshold { pct: 30 },
                &ctx,
                &mut audit
            ),
            Err(AgentError::Denied(_))
        ));
        s.agent.enabled = true;
        s.agent.audit.enabled = false; // mutations require audit
        assert!(matches!(
            agent_apply(
                &mut s,
                AgentMutation::SetSaverThreshold { pct: 30 },
                &ctx,
                &mut audit
            ),
            Err(AgentError::Denied(_))
        ));
    }

    #[test]
    fn audit_redacts_paths_and_caps() {
        let cfg = AuditConfig {
            max_entries: 2,
            ..Default::default()
        };
        let mut audit = AuditLog::from_config(&cfg);
        for i in 0..3 {
            audit.record(
                i,
                AgentAction::SetChargeLimit,
                Decision::Ask,
                "write /sys/class/power_supply/BAT0/charge_control_end_threshold now",
            );
        }
        assert_eq!(audit.entries().len(), 2);
        assert!(audit.entries()[0].detail.contains("[path]"));
        assert!(!audit.entries()[0].detail.contains("/sys/"));
    }

    #[test]
    fn persistence_roundtrip() {
        let mut s = PowerSettings::default();
        s.profile.on_ac = PowerProfile::Performance;
        s.timeouts.on_battery.hibernate_min = None;
        s.saver.threshold_pct = 35;
        s.charge_limit.enabled = true;
        s.charge_limit.limit_pct = 85;
        s.charge_limit.start_threshold_pct = Some(80);
        s.add_wake_timer(WakeTimer {
            id: "backup".into(),
            label: "Nightly | backup".into(),
            schedule: WakeSchedule::Weekly {
                weekday_mask: 0b001_1111,
                minute_of_day: 180,
            },
            enabled: true,
            wake_from: WakeFrom::Hibernate,
            action_label: "Run backups".into(),
        })
        .unwrap();
        s.set_app_policy("browser", BackgroundPolicy::Restricted);
        s.agent.enabled = true;
        let parsed = PowerSettings::parse(&s.to_text());
        assert_eq!(parsed.profile.on_ac, PowerProfile::Performance);
        assert_eq!(parsed.timeouts.on_battery.hibernate_min, None);
        assert_eq!(parsed.saver.threshold_pct, 35);
        assert_eq!(parsed.charge_limit.limit_pct, 85);
        assert_eq!(parsed.charge_limit.start_threshold_pct, Some(80));
        assert_eq!(parsed.wake_timers.len(), 1);
        assert_eq!(parsed.wake_timers[0].schedule, s.wake_timers[0].schedule);
        assert_eq!(parsed.app_policy("browser"), BackgroundPolicy::Restricted);
        assert!(parsed.agent.enabled);
        assert!(!parsed.has_errors());
    }

    #[test]
    fn parse_clamps_and_ignores_garbage() {
        let parsed = PowerSettings::parse(
            "saver.threshold_pct=250\ncharge_limit.limit_pct=10\n\
             timeouts.ac.screen=99999\nunknown.key=1\nnot a line\n\
             critical.low_pct=10\ncritical.critical_pct=10\n",
        );
        assert_eq!(parsed.saver.threshold_pct, MAX_SAVER_THRESHOLD_PCT);
        assert_eq!(parsed.charge_limit.limit_pct, MIN_CHARGE_LIMIT_PCT);
        assert_eq!(parsed.timeouts.on_ac.screen_off_min, Some(MAX_TIMEOUT_MIN));
        assert!(parsed.critical.critical_pct < parsed.critical.low_pct);
        assert!(!parsed.has_errors());
    }

    #[test]
    fn rows_and_apply_cover_sections() {
        let mut s = PowerSettings::default();
        let snap = fixture_snapshot();
        for section in Section::ALL {
            assert!(!rows(section, &s, &snap).is_empty(), "{section:?}");
        }
        let (effect, _) = apply(&mut s, "power.saver.threshold", RowAction::Step { dir: 1 });
        assert_eq!(effect, Effect::StoredOnly);
        assert_eq!(s.saver.threshold_pct, 25);
        let (effect, _) = apply(
            &mut s,
            "power.timeouts.battery.screen",
            RowAction::Cycle { dir: 1 },
        );
        assert_eq!(effect, Effect::StoredOnly);
        assert_eq!(s.timeouts.on_battery.screen_off_min, Some(10));
        let (effect, _) = apply(&mut s, "power.profile.ac", RowAction::Cycle { dir: 1 });
        assert!(matches!(effect, Effect::PlanOnly(_)));
        // Session rows never act; they return a confirmation plan.
        let (effect, msg) = apply(&mut s, "power.session.shutdown", RowAction::Activate);
        match effect {
            Effect::NeedsConfirmation(plan) => {
                assert_eq!(plan.action, SessionAction::Shutdown);
            }
            other => panic!("expected confirmation plan, got {other:?}"),
        }
        assert!(msg.contains("confirmation"));
        let (effect, _) = apply(&mut s, "power.nope", RowAction::Toggle);
        assert_eq!(effect, Effect::None);
    }

    #[test]
    fn default_settings_are_valid() {
        let s = PowerSettings::default();
        assert!(s.validate().is_empty(), "{:?}", s.validate());
        assert_eq!(s.clone().sanitized(), s);
    }
}

#[cfg(test)]
mod executor_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, MockRunner};

    #[test]
    fn allowlist_refuses_shell_root_and_crafted_argv() {
        for argv in [
            vec!["sh", "-c", "echo 80 > /sys/x"],
            vec!["sudo", "systemctl", "poweroff"],
            vec!["cpupower", "frequency-set", "-g", "performance"],
            vec!["rtcwake", "-m", "no", "-t", "123"],
            vec!["systemctl", "stop", "sshd"],
            vec!["systemctl", "poweroff", "--force", "--force"],
            vec!["powerprofilesctl", "set", "turbo"],
            vec!["brightnessctl", "set", "150%"],
            vec!["loginctl", "terminate-user", "root"],
        ] {
            let owned: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
            assert!(validate_power_argv(&owned).is_err(), "{argv:?}");
        }
        for argv in [
            vec!["systemctl", "suspend"],
            vec!["systemctl", "lock-session"],
            vec!["systemctl", "terminate-session", "self"],
            vec!["powerprofilesctl", "set", "balanced"],
            vec!["brightnessctl", "set", "50%"],
        ] {
            let owned: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
            assert!(validate_power_argv(&owned).is_ok(), "{argv:?}");
        }
        // A plan with one bad step runs nothing at all.
        let plan = vec![
            PlannedCommand::new(
                &["systemctl", "lock-session"],
                Privilege::UserSession,
                "lock",
            ),
            PlannedCommand::new(&["sh", "-c", "id"], Privilege::Root, "bad"),
        ];
        let runner = MockRunner::new().on(&["systemctl", "lock-session"], CommandOutput::ok(""));
        let out = execute_plan_with(&plan, &runner, true);
        assert_eq!(out.status, ExecStatus::Refused);
        assert!(runner.calls().is_empty());
        // Unconfirmed refuses.
        let out = execute_plan_with(&plan[..1], &runner, false);
        assert_eq!(out.status, ExecStatus::Refused);
        assert!(runner.calls().is_empty());
    }

    #[test]
    fn profile_apply_readback_and_mismatch() {
        let runner = MockRunner::new()
            .on(
                &["powerprofilesctl", "set", "performance"],
                CommandOutput::ok(""),
            )
            .on(
                &["powerprofilesctl", "get"],
                CommandOutput::ok("performance\n"),
            );
        let out = apply_profile_with(PowerProfile::Performance, &runner);
        assert!(out.applied(), "{}", out.message);
        assert_eq!(read_profile_with(&runner), Some(PowerProfile::Performance));

        let runner = MockRunner::new()
            .on(
                &["powerprofilesctl", "set", "power-saver"],
                CommandOutput::ok(""),
            )
            .on(
                &["powerprofilesctl", "get"],
                CommandOutput::ok("balanced\n"),
            );
        let out = apply_profile_with(PowerProfile::Saver, &runner);
        assert_eq!(out.status, ExecStatus::Failed);

        // Daemon absent -> unavailable, honest.
        let out = apply_profile_with(PowerProfile::Balanced, &MockRunner::new());
        assert_eq!(out.status, ExecStatus::Unavailable);
    }

    #[test]
    fn session_actions_typed_phrase_and_inhibitors() {
        // Click alone cannot shut down.
        let out =
            execute_session_action_with(SessionAction::Shutdown, None, true, &MockRunner::new());
        assert_eq!(out.status, ExecStatus::Refused);
        assert!(out.message.contains("SHUTDOWN"));
        // Typed phrase + no inhibitors -> executes.
        let runner = MockRunner::new()
            .on(
                &["systemd-inhibit", "--list"],
                CommandOutput::ok("WHO UID USER PID COMM WHAT WHY MODE\n\n0 inhibitors listed.\n"),
            )
            .on(&["systemctl", "poweroff"], CommandOutput::ok(""));
        let out =
            execute_session_action_with(SessionAction::Shutdown, Some("SHUTDOWN"), true, &runner);
        assert!(out.applied(), "{}", out.message);
        // Inhibitor blocks even with the phrase (no force here).
        let runner = MockRunner::new().on(
            &["systemd-inhibit", "--list"],
            CommandOutput::ok(
                "WHO UID USER PID COMM WHAT WHY MODE\n\
                 Editor 1000 u 42 code sleep:shutdown Unsaved work block\n\
                 1 inhibitors listed.\n",
            ),
        );
        let out =
            execute_session_action_with(SessionAction::Restart, Some("RESTART"), true, &runner);
        assert_eq!(out.status, ExecStatus::Refused);
        assert!(out.message.contains("Unsaved work"), "{}", out.message);
        // Lock needs no phrase.
        let runner = MockRunner::new().on(&["systemctl", "lock-session"], CommandOutput::ok(""));
        assert!(execute_session_action_with(SessionAction::Lock, None, true, &runner).applied());
    }

    #[test]
    fn brightness_and_inhibitor_parse() {
        let runner = MockRunner::new()
            .on(&["brightnessctl", "set", "50%"], CommandOutput::ok(""))
            .on(&["brightnessctl", "get"], CommandOutput::ok("500\n"))
            .on(&["brightnessctl", "max"], CommandOutput::ok("1000\n"));
        let out = set_brightness_with(50, &runner);
        assert!(out.applied(), "{}", out.message);
        assert!(out.message.contains("read back 50%"));
        assert_eq!(
            parse_inhibitors("WHO UID USER PID COMM WHAT WHY MODE\nCall 1000 u 7 zoom shutdown In a call block\n"),
            vec!["Call: In a call (shutdown)".to_string()]
        );
        assert!(parse_inhibitors("0 inhibitors listed.\n").is_empty());
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    fn bat(files: &[(&str, &str)]) -> BatteryInfo {
        parse_supply_files("BAT0", files).unwrap().1.unwrap()
    }
    #[test]
    fn proof11_supply_numbers_not_clamped_truncated_or_noncanonical() {
        assert_eq!(
            bat(&[("type", "Battery"), ("capacity", "101")]).capacity_pct,
            None
        );
        assert_eq!(
            bat(&[("type", "Battery"), ("capacity", "+73")]).capacity_pct,
            None
        );
        assert_eq!(
            bat(&[("type", "Battery"), ("capacity", "073")]).capacity_pct,
            None
        );
        assert_eq!(
            bat(&[("type", "Battery"), ("cycle_count", "4294967296")]).cycle_count,
            None
        );
        assert_eq!(
            bat(&[("type", "Battery"), ("voltage_now", "18446744073709551615")]).voltage_mv,
            None
        );
        assert_eq!(
            bat(&[("type", "Battery"), ("temp", "2147483648")]).temp_deci_c,
            None
        );
        assert_eq!(
            bat(&[("type", "Battery"), ("energy_now", "18446744073709551615")]).energy_now_mwh,
            None
        );
    }
    #[test]
    fn proof11_present_and_online_exact() {
        assert!(!bat(&[("type", "Battery"), ("present", "junk")]).present);
        assert!(!bat(&[("type", "Battery"), ("present", "2")]).present);
        assert!(bat(&[("type", "Battery"), ("present", "1")]).present);
        let (_, _, ac) =
            parse_supply_files("AC", &[("type", "Mains"), ("online", "junk")]).unwrap();
        assert_eq!(ac.unwrap().online, None, "junk online guessed offline");
        let (_, _, ac) = parse_supply_files("AC", &[("type", "Mains"), ("online", "2")]).unwrap();
        assert_eq!(ac.unwrap().online, None);
    }
    #[test]
    fn proof11_duplicate_supply_fields_ambiguous() {
        assert!(parse_supply_files("BAT0", &[("type", "Battery"), ("type", "Mains")]).is_none());
        assert_eq!(
            bat(&[("type", "Battery"), ("capacity", "73"), ("capacity", "10")]).capacity_pct,
            None
        );
        let (_, b, _) = parse_uevent(
            "BAT0",
            "POWER_SUPPLY_TYPE=Battery\nPOWER_SUPPLY_CAPACITY=73\nPOWER_SUPPLY_CAPACITY=10\n",
        )
        .unwrap();
        assert_eq!(b.unwrap().capacity_pct, None);
        assert!(
            parse_uevent(
                "BAT0",
                " POWER_SUPPLY_TYPE =Battery\nPOWER_SUPPLY_CAPACITY=73\n"
            )
            .is_none(),
            "padded uevent key accepted"
        );
    }
    #[test]
    fn proof11_charge_threshold_pair_coherent() {
        let b = bat(&[
            ("type", "Battery"),
            ("charge_control_start_threshold", "90"),
            ("charge_control_end_threshold", "80"),
        ]);
        assert_eq!(
            (b.charge_start_threshold_pct, b.charge_end_threshold_pct),
            (None, None)
        );
        let b = bat(&[
            ("type", "Battery"),
            ("charge_control_start_threshold", "101"),
        ]);
        assert_eq!(b.charge_start_threshold_pct, None);
    }
}
