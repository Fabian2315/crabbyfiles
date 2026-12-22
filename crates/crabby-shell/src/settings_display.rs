//! Crabby Settings: Display completeness model.
//!
//! Self-contained pure model (std only, no dependencies) covering
//! resolution, scale, orientation, multi-monitor arrangement, night
//! light, HDR, color, refresh rate, and advanced options. The shell
//! renders this generically; a compositor/platform backend applies it.
//!
//! Honesty rules:
//! - Linux readout helpers only *read* `/sys/class/drm` and
//!   `/sys/class/backlight`; they never write to sysfs (mode setting
//!   belongs to the compositor/DRM master, not a settings page).
//! - The executor at the bottom applies modes for real: Linux
//!   xrandr/wlr-randr, Windows ChangeDisplaySettingsEx (fixed
//!   PowerShell template, integer-only interpolation) + registry
//!   scale + WMI brightness, macOS displayplacer/`brightness`
//!   bridges when installed. What has no stock command (Night
//!   Light/HDR, macOS mode without displayplacer) refuses honestly.
//! - Applying an agent action mutates this model and produces an
//!   audit entry marked `ModelOnly` until a real backend confirms.
//!
//! Persistence is a small `key=value` text format (one key per line,
//! `#` comments, unknown keys ignored for forward compatibility) so
//! it can be embedded in, or sit beside, the shell's settings file.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// Basic value types
// ---------------------------------------------------------------------------

/// A pixel resolution. Both dimensions must be non-zero.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub struct Resolution {
    pub width: u32,
    pub height: u32,
}

impl Resolution {
    pub const fn new(width: u32, height: u32) -> Resolution {
        Resolution { width, height }
    }
    pub fn is_valid(self) -> bool {
        self.width >= 320 && self.height >= 200 && self.width <= 16384 && self.height <= 16384
    }
    /// "1920x1080" as found in `/sys/class/drm/*/modes`.
    pub fn parse(text: &str) -> Option<Resolution> {
        // Canonical "1920x1080" only, and in the valid range:
        // signed/leading-zero/padded/uppercase-separator or
        // absurd dimensions are not a mode.
        let text = text.trim();
        let (w, h) = text.split_once('x')?;
        let canonical = |v: &str| {
            !v.is_empty()
                && v.bytes().all(|b| b.is_ascii_digit())
                && !(v.len() > 1 && v.starts_with('0'))
        };
        if !canonical(w) || !canonical(h) {
            return None;
        }
        let res = Resolution::new(w.parse().ok()?, h.parse().ok()?);
        res.is_valid().then_some(res)
    }
    pub fn aspect_ratio(self) -> f64 {
        if self.height == 0 {
            0.0
        } else {
            f64::from(self.width) / f64::from(self.height)
        }
    }
    pub fn megapixels(self) -> f64 {
        f64::from(self.width) * f64::from(self.height) / 1_000_000.0
    }
    /// Common marketing name, when one exists.
    pub fn friendly_name(self) -> Option<&'static str> {
        Some(match (self.width, self.height) {
            (1280, 720) => "HD 720p",
            (1366, 768) => "HD",
            (1600, 900) => "HD+",
            (1920, 1080) => "Full HD 1080p",
            (1920, 1200) => "WUXGA",
            (2560, 1080) => "Ultrawide FHD",
            (2560, 1440) => "QHD 1440p",
            (3440, 1440) => "Ultrawide QHD",
            (3840, 2160) => "4K UHD",
            (5120, 2880) => "5K",
            (7680, 4320) => "8K UHD",
            _ => return None,
        })
    }
}

impl fmt::Display for Resolution {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}x{}", self.width, self.height)
    }
}

/// Refresh rate in millihertz, so 59.94 Hz is exact (59940).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub struct RefreshRate {
    pub millihz: u32,
}

impl RefreshRate {
    pub const fn from_hz(hz: u32) -> RefreshRate {
        // Saturating: a forged huge Hz must not panic (debug)
        // or wrap into a plausible rate (release).
        RefreshRate {
            millihz: hz.saturating_mul(1000),
        }
    }
    pub fn hz(self) -> f64 {
        f64::from(self.millihz) / 1000.0
    }
    pub fn is_valid(self) -> bool {
        (10_000..=1_000_000).contains(&self.millihz)
    }
    /// "59.94 Hz" / "60 Hz" (trailing zeros trimmed).
    pub fn label(self) -> String {
        let whole = self.millihz / 1000;
        let frac = self.millihz % 1000;
        if frac == 0 {
            format!("{whole} Hz")
        } else {
            let mut s = format!("{whole}.{frac:03}");
            while s.ends_with('0') {
                s.pop();
            }
            format!("{s} Hz")
        }
    }
}

/// One selectable mode of a monitor.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DisplayMode {
    pub resolution: Resolution,
    pub refresh: RefreshRate,
    /// The panel's native/preferred mode (first mode in DRM sysfs).
    pub preferred: bool,
    /// Interlaced modes are listed by some TVs; we keep the flag so
    /// the UI can de-prioritise them rather than hide them silently.
    pub interlaced: bool,
}

impl DisplayMode {
    pub fn new(resolution: Resolution, refresh: RefreshRate) -> DisplayMode {
        DisplayMode {
            resolution,
            refresh,
            preferred: false,
            interlaced: false,
        }
    }
    pub fn label(&self) -> String {
        match self.resolution.friendly_name() {
            Some(name) => format!("{} ({}) at {}", self.resolution, name, self.refresh.label()),
            None => format!("{} at {}", self.resolution, self.refresh.label()),
        }
    }
}

/// UI scale as a percentage (100 = 1.0x). Stored as an integer so
/// persistence and equality are exact; fractional steps such as
/// 125% / 150% are representable.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Scale {
    pub percent: u16,
}

impl Scale {
    pub const MIN_PERCENT: u16 = 50;
    pub const MAX_PERCENT: u16 = 300;
    /// Steps offered by the UI slider (25-point steps; no
    /// sentinel — every entry is a real, selectable scale).
    pub const STEPS: [u16; 11] = [50, 75, 100, 125, 150, 175, 200, 225, 250, 275, 300];
    /// The presets Windows/Ubuntu offer by name. Custom values
    /// between presets are legal in this model (KDE-style 5%
    /// steps, compositor fractional scale), but a Settings page
    /// should present these first.
    pub const PRESETS: [u16; 5] = [100, 125, 150, 175, 200];

    pub fn new(percent: u16) -> Scale {
        Scale {
            percent: percent.clamp(Scale::MIN_PERCENT, Scale::MAX_PERCENT),
        }
    }
    /// The percent actually used for geometry. `percent` is a
    /// public field (persistence and tests assign it directly),
    /// so a hostile/hand-edited 0 or 65535 must never reach a
    /// division: geometry always sees the clamped value, while
    /// `is_valid`/`validate` still report the stored value.
    pub fn effective_percent(self) -> u16 {
        self.percent.clamp(Scale::MIN_PERCENT, Scale::MAX_PERCENT)
    }
    pub fn factor(self) -> f64 {
        f64::from(self.effective_percent()) / 100.0
    }
    pub fn is_valid(self) -> bool {
        (Scale::MIN_PERCENT..=Scale::MAX_PERCENT).contains(&self.percent)
    }
    /// Logical DPI (96 at 100%): 125% = 120, 150% = 144,
    /// 175% = 168, 200% = 192 — exact for every preset.
    pub fn dpi(self) -> u32 {
        (96 * u32::from(self.effective_percent()) + 50) / 100
    }
    /// From a compositor/host scale factor (1.25, 1.5, ...).
    /// Non-finite or out-of-range factors are refused, never
    /// clamped into a plausible-looking scale.
    pub fn from_factor(factor: f64) -> Option<Scale> {
        if !factor.is_finite() || !(0.5..=3.0).contains(&factor) {
            return None;
        }
        Some(Scale::new((factor * 100.0).round() as u16))
    }
    /// Nearest slider step (ties round up, matching the density
    /// slider snap rule).
    pub fn snapped(self) -> Scale {
        Scale::new(nearest_in(&Scale::STEPS, self.effective_percent()))
    }
    /// Nearest named preset (100/125/150/175/200).
    pub fn nearest_preset(self) -> Scale {
        Scale::new(nearest_in(&Scale::PRESETS, self.effective_percent()))
    }
    pub fn is_preset(self) -> bool {
        Scale::PRESETS.contains(&self.percent)
    }
    /// Physical pixels -> logical pixels, rounded half away
    /// from zero in exact integer arithmetic. This is the one
    /// rounding rule for the whole model: converting the two
    /// *edges* of a rect (not origin + size) keeps adjacent
    /// windows gapless and makes the conversion its own
    /// inverse up to one physical pixel.
    pub fn logical_from_physical(self, physical: i64) -> i64 {
        div_round_half_away(
            physical.saturating_mul(100),
            i64::from(self.effective_percent()),
        )
    }
    /// Logical pixels -> physical pixels; same rounding rule.
    pub fn physical_from_logical(self, logical: i64) -> i64 {
        div_round_half_away(
            logical.saturating_mul(i64::from(self.effective_percent())),
            100,
        )
    }
    /// Size conversion: a non-zero physical size never collapses
    /// to zero logical pixels (a 1px sliver at 300% is still a
    /// visible, hit-testable sliver), and vice versa.
    pub fn logical_size_from_physical(self, physical: u32) -> u32 {
        if physical == 0 {
            return 0;
        }
        u32::try_from(self.logical_from_physical(i64::from(physical)))
            .unwrap_or(u32::MAX)
            .max(1)
    }
    pub fn physical_size_from_logical(self, logical: u32) -> u32 {
        if logical == 0 {
            return 0;
        }
        u32::try_from(self.physical_from_logical(i64::from(logical)))
            .unwrap_or(u32::MAX)
            .max(1)
    }
    /// Suggested scale for a panel: high-DPI panels get >100%.
    /// Heuristic only; the user choice always wins. A
    /// non-finite/absurd diagonal is treated as unknown rather
    /// than producing a confident wrong answer.
    pub fn recommended(resolution: Resolution, diagonal_inches: Option<f64>) -> Scale {
        let dpi = diagonal_inches
            .filter(|d| d.is_finite() && (5.0..=120.0).contains(d))
            .map(|d| {
                let diag_px = (f64::from(resolution.width).powi(2)
                    + f64::from(resolution.height).powi(2))
                .sqrt();
                diag_px / d
            });
        match dpi {
            Some(d) if d >= 220.0 => Scale::new(200),
            Some(d) if d >= 190.0 => Scale::new(175),
            Some(d) if d >= 165.0 => Scale::new(150),
            Some(d) if d >= 130.0 => Scale::new(125),
            _ => Scale::new(100),
        }
    }
}

/// Nearest entry in a sorted step table; ties round up.
fn nearest_in(steps: &[u16], value: u16) -> u16 {
    let mut best = steps[0];
    for &step in steps {
        let dist = (i32::from(step) - i32::from(value)).abs();
        let best_dist = (i32::from(best) - i32::from(value)).abs();
        if dist < best_dist || (dist == best_dist && step > best) {
            best = step;
        }
    }
    best
}

/// `numer / denom` (denom > 0) rounded half away from zero,
/// exact for the magnitudes display geometry produces.
fn div_round_half_away(numer: i64, denom: i64) -> i64 {
    debug_assert!(denom > 0);
    let q = numer / denom;
    let r = numer % denom;
    if 2 * r.abs() >= denom {
        q + numer.signum()
    } else {
        q
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Orientation {
    Landscape,
    Portrait,
    LandscapeFlipped,
    PortraitFlipped,
}

impl Orientation {
    pub const ALL: [Orientation; 4] = [
        Orientation::Landscape,
        Orientation::Portrait,
        Orientation::LandscapeFlipped,
        Orientation::PortraitFlipped,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Orientation::Landscape => "Landscape",
            Orientation::Portrait => "Portrait",
            Orientation::LandscapeFlipped => "Landscape (flipped)",
            Orientation::PortraitFlipped => "Portrait (flipped)",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Orientation::Landscape => "landscape",
            Orientation::Portrait => "portrait",
            Orientation::LandscapeFlipped => "landscape-flipped",
            Orientation::PortraitFlipped => "portrait-flipped",
        }
    }
    pub fn from_name(name: &str) -> Option<Orientation> {
        Orientation::ALL
            .iter()
            .copied()
            .find(|o| o.name() == name.trim().to_ascii_lowercase())
    }
    pub fn swaps_axes(self) -> bool {
        matches!(self, Orientation::Portrait | Orientation::PortraitFlipped)
    }
    pub fn degrees(self) -> u16 {
        match self {
            Orientation::Landscape => 0,
            Orientation::Portrait => 90,
            Orientation::LandscapeFlipped => 180,
            Orientation::PortraitFlipped => 270,
        }
    }
    /// Resolution as seen by the user after rotation.
    pub fn apply(self, r: Resolution) -> Resolution {
        if self.swaps_axes() {
            Resolution::new(r.height, r.width)
        } else {
            r
        }
    }
}

// ---------------------------------------------------------------------------
// Color, HDR, night light, advanced
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ColorSpace {
    Srgb,
    DisplayP3,
    AdobeRgb,
    Bt2020,
    /// A user-supplied ICC profile, named in `ColorSettings`.
    CustomIcc,
}

impl ColorSpace {
    pub fn label(self) -> &'static str {
        match self {
            ColorSpace::Srgb => "sRGB",
            ColorSpace::DisplayP3 => "Display P3",
            ColorSpace::AdobeRgb => "Adobe RGB",
            ColorSpace::Bt2020 => "BT.2020",
            ColorSpace::CustomIcc => "Custom ICC profile",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            ColorSpace::Srgb => "srgb",
            ColorSpace::DisplayP3 => "display-p3",
            ColorSpace::AdobeRgb => "adobe-rgb",
            ColorSpace::Bt2020 => "bt2020",
            ColorSpace::CustomIcc => "custom-icc",
        }
    }
    pub fn from_name(name: &str) -> Option<ColorSpace> {
        [
            ColorSpace::Srgb,
            ColorSpace::DisplayP3,
            ColorSpace::AdobeRgb,
            ColorSpace::Bt2020,
            ColorSpace::CustomIcc,
        ]
        .iter()
        .copied()
        .find(|c| c.name() == name.trim().to_ascii_lowercase())
    }
}

#[derive(Clone, PartialEq, Debug)]
pub struct ColorSettings {
    pub space: ColorSpace,
    /// ICC profile file name/path; required iff `space == CustomIcc`.
    pub icc_profile: Option<String>,
    /// Color temperature override in kelvin; `None` = profile default.
    pub temperature_k: Option<u16>,
    /// Gamma; `None` = profile default (typically 2.2).
    pub gamma: Option<f32>,
}

impl Default for ColorSettings {
    fn default() -> Self {
        ColorSettings {
            space: ColorSpace::Srgb,
            icc_profile: None,
            temperature_k: None,
            gamma: None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HdrMode {
    Off,
    /// HDR for HDR content only; desktop stays SDR.
    Auto,
    /// Always on (tone-mapped desktop). Can wash out SDR content.
    AlwaysOn,
}

impl HdrMode {
    pub fn label(self) -> &'static str {
        match self {
            HdrMode::Off => "Off",
            HdrMode::Auto => "Auto (HDR content only)",
            HdrMode::AlwaysOn => "Always on",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            HdrMode::Off => "off",
            HdrMode::Auto => "auto",
            HdrMode::AlwaysOn => "always",
        }
    }
    pub fn from_name(name: &str) -> Option<HdrMode> {
        match name.trim().to_ascii_lowercase().as_str() {
            "off" => Some(HdrMode::Off),
            "auto" => Some(HdrMode::Auto),
            "always" => Some(HdrMode::AlwaysOn),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub struct HdrSettings {
    pub mode: HdrMode,
    /// Whether the panel advertises HDR at all (from EDID/backend).
    /// Settings UI must disable HDR controls when this is false.
    pub panel_supports_hdr: bool,
    /// Peak brightness used for tone mapping, in nits.
    pub peak_nits: u32,
    /// SDR content brightness relative to HDR, percent (0-100).
    pub sdr_brightness_pct: u8,
}

impl Default for HdrSettings {
    fn default() -> Self {
        HdrSettings {
            mode: HdrMode::Off,
            panel_supports_hdr: false,
            peak_nits: 600,
            sdr_brightness_pct: 40,
        }
    }
}

/// Minutes since midnight, 0..=1439.
pub type MinuteOfDay = u16;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NightLightSchedule {
    /// Manual on/off only.
    Manual,
    /// Sunset to sunrise. Needs a location; the model only stores
    /// the choice, the backend resolves actual times.
    SunsetToSunrise,
    Custom {
        start: MinuteOfDay,
        end: MinuteOfDay,
    },
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub struct NightLight {
    pub enabled: bool,
    /// Warmth in kelvin: lower is warmer. 6500 K ≈ no change.
    pub temperature_k: u16,
    pub schedule: NightLightSchedule,
}

impl NightLight {
    pub const MIN_K: u16 = 1000;
    pub const MAX_K: u16 = 6500;
    /// Strength 0.0 (neutral) .. 1.0 (warmest), for slider UIs.
    pub fn strength(self) -> f64 {
        let t = f64::from(self.temperature_k.clamp(Self::MIN_K, Self::MAX_K));
        (f64::from(Self::MAX_K) - t) / f64::from(Self::MAX_K - Self::MIN_K)
    }
    pub fn from_strength(strength: f64) -> u16 {
        let s = strength.clamp(0.0, 1.0);
        (f64::from(Self::MAX_K) - s * f64::from(Self::MAX_K - Self::MIN_K)).round() as u16
    }
    /// Is night light active at `minute`, given sunset/sunrise
    /// minutes when the schedule needs them? Pure and testable.
    pub fn is_active_at(
        self,
        minute: MinuteOfDay,
        sunset: Option<MinuteOfDay>,
        sunrise: Option<MinuteOfDay>,
    ) -> bool {
        if !self.enabled {
            return false;
        }
        let in_window = |start: MinuteOfDay, end: MinuteOfDay| {
            if start <= end {
                minute >= start && minute < end
            } else {
                // Window wraps past midnight, e.g. 21:00 -> 07:00.
                minute >= start || minute < end
            }
        };
        match self.schedule {
            NightLightSchedule::Manual => true,
            NightLightSchedule::Custom { start, end } => in_window(start, end),
            NightLightSchedule::SunsetToSunrise => match (sunset, sunrise) {
                (Some(s), Some(r)) => in_window(s, r),
                // Without location data we cannot claim it is night.
                _ => false,
            },
        }
    }
}

impl Default for NightLight {
    fn default() -> Self {
        NightLight {
            enabled: false,
            temperature_k: 3500,
            schedule: NightLightSchedule::SunsetToSunrise,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum VrrMode {
    Off,
    /// Variable refresh for fullscreen apps/games only.
    FullscreenOnly,
    Always,
}

impl VrrMode {
    pub fn name(self) -> &'static str {
        match self {
            VrrMode::Off => "off",
            VrrMode::FullscreenOnly => "fullscreen",
            VrrMode::Always => "always",
        }
    }
    pub fn from_name(name: &str) -> Option<VrrMode> {
        match name.trim().to_ascii_lowercase().as_str() {
            "off" => Some(VrrMode::Off),
            "fullscreen" => Some(VrrMode::FullscreenOnly),
            "always" => Some(VrrMode::Always),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RgbRange {
    Full,
    Limited,
}

impl RgbRange {
    pub fn name(self) -> &'static str {
        match self {
            RgbRange::Full => "full",
            RgbRange::Limited => "limited",
        }
    }
    pub fn from_name(name: &str) -> Option<RgbRange> {
        match name.trim().to_ascii_lowercase().as_str() {
            "full" => Some(RgbRange::Full),
            "limited" => Some(RgbRange::Limited),
            _ => None,
        }
    }
}

/// Advanced per-monitor options. Defaults are the safe choices.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct AdvancedSettings {
    pub variable_refresh: VrrMode,
    /// Panel supports VRR (from EDID/backend); UI disables otherwise.
    pub panel_supports_vrr: bool,
    /// Allow non-integer scale factors (125%, 150%, ...).
    pub fractional_scaling: bool,
    /// Bits per color channel: 6, 8, 10, or 12.
    pub color_depth_bits: u8,
    pub rgb_range: RgbRange,
    /// Overscan compensation percent (TVs), 0 = none.
    pub overscan_pct: u8,
    /// Keep this display awake while others sleep.
    pub prevent_sleep: bool,
}

impl Default for AdvancedSettings {
    fn default() -> Self {
        AdvancedSettings {
            variable_refresh: VrrMode::Off,
            panel_supports_vrr: false,
            fractional_scaling: true,
            color_depth_bits: 8,
            rgb_range: RgbRange::Full,
            overscan_pct: 0,
            prevent_sleep: false,
        }
    }
}

// ---------------------------------------------------------------------------
// Monitors and arrangement
// ---------------------------------------------------------------------------

/// Stable monitor identifier: connector name on Linux ("HDMI-A-1",
/// "eDP-1"), or a backend-provided id elsewhere. Sanitised so it is
/// safe as a config key component.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub struct MonitorId(pub String);

impl MonitorId {
    pub fn new(raw: &str) -> MonitorId {
        let cleaned: String = raw
            .trim()
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '-'
                }
            })
            .collect();
        MonitorId(if cleaned.is_empty() {
            "display".to_string()
        } else {
            cleaned
        })
    }
}

impl fmt::Display for MonitorId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ConnectorKind {
    Internal,
    Hdmi,
    DisplayPort,
    UsbC,
    Dvi,
    Vga,
    Virtual,
    Unknown,
}

impl ConnectorKind {
    /// Classify from a DRM connector name like "HDMI-A-1" / "eDP-1".
    pub fn from_connector_name(name: &str) -> ConnectorKind {
        let upper = name.to_ascii_uppercase();
        if upper.starts_with("EDP") || upper.starts_with("LVDS") || upper.starts_with("DSI") {
            ConnectorKind::Internal
        } else if upper.starts_with("HDMI") {
            ConnectorKind::Hdmi
        } else if upper.starts_with("DP") {
            ConnectorKind::DisplayPort
        } else if upper.contains("USB") || upper.starts_with("TYPEC") {
            ConnectorKind::UsbC
        } else if upper.starts_with("DVI") {
            ConnectorKind::Dvi
        } else if upper.starts_with("VGA") {
            ConnectorKind::Vga
        } else if upper.starts_with("VIRTUAL") || upper.starts_with("HEADLESS") {
            ConnectorKind::Virtual
        } else {
            ConnectorKind::Unknown
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            ConnectorKind::Internal => "Built-in display",
            ConnectorKind::Hdmi => "HDMI",
            ConnectorKind::DisplayPort => "DisplayPort",
            ConnectorKind::UsbC => "USB-C",
            ConnectorKind::Dvi => "DVI",
            ConnectorKind::Vga => "VGA",
            ConnectorKind::Virtual => "Virtual display",
            ConnectorKind::Unknown => "Display",
        }
    }
}

/// What the hardware/backend reports about a monitor. Read-only facts,
/// kept separate from user choices in `MonitorSettings`.
#[derive(Clone, PartialEq, Debug)]
pub struct MonitorInfo {
    pub id: MonitorId,
    pub connector: ConnectorKind,
    pub connected: bool,
    /// Human name, e.g. "DELL U2723QE" when EDID provides one.
    pub display_name: Option<String>,
    /// Three-letter EDID manufacturer code, e.g. "DEL".
    pub manufacturer: Option<String>,
    pub modes: Vec<DisplayMode>,
    pub diagonal_inches: Option<f64>,
}

impl MonitorInfo {
    pub fn preferred_mode(&self) -> Option<DisplayMode> {
        self.modes
            .iter()
            .find(|m| m.preferred)
            .copied()
            .or_else(|| self.modes.first().copied())
    }
    /// Highest refresh available at a resolution, if any.
    pub fn best_refresh_at(&self, resolution: Resolution) -> Option<RefreshRate> {
        self.modes
            .iter()
            .filter(|m| m.resolution == resolution)
            .map(|m| m.refresh)
            .max()
    }
    pub fn supports_mode(&self, mode: DisplayMode) -> bool {
        // An empty mode list means "backend did not enumerate", not
        // "nothing is supported"; validation treats it as unknown.
        self.modes.is_empty()
            || self.modes.iter().any(|m| {
                m.resolution == mode.resolution && m.refresh.millihz == mode.refresh.millihz
            })
    }
    pub fn label(&self) -> String {
        match &self.display_name {
            Some(name) => format!("{name} ({})", self.id),
            None => format!("{} ({})", self.connector.label(), self.id),
        }
    }
}

/// User choices for one monitor.
#[derive(Clone, PartialEq, Debug)]
pub struct MonitorSettings {
    pub id: MonitorId,
    pub enabled: bool,
    pub primary: bool,
    pub mode: DisplayMode,
    pub scale: Scale,
    pub orientation: Orientation,
    /// Position of the top-left corner in the virtual desktop, in
    /// logical pixels. (0,0) is conventionally the primary display.
    pub position_x: i32,
    pub position_y: i32,
    /// Brightness percent; `None` = leave hardware brightness alone
    /// (typical for external monitors without DDC/CI control).
    pub brightness_pct: Option<u8>,
    pub color: ColorSettings,
    pub hdr: HdrSettings,
    pub advanced: AdvancedSettings,
}

impl MonitorSettings {
    pub fn new(id: MonitorId, mode: DisplayMode) -> MonitorSettings {
        MonitorSettings {
            id,
            enabled: true,
            primary: false,
            mode,
            scale: Scale::new(100),
            orientation: Orientation::Landscape,
            position_x: 0,
            position_y: 0,
            brightness_pct: None,
            color: ColorSettings::default(),
            hdr: HdrSettings::default(),
            advanced: AdvancedSettings::default(),
        }
    }
    /// Size in logical pixels after rotation and scaling.
    /// Integer edge rounding via [`Scale`]; a hostile stored
    /// scale (0%, 65535%) is clamped for geometry so this can
    /// never return an absurd size before `validate` runs.
    pub fn logical_size(&self) -> (u32, u32) {
        let r = self.orientation.apply(self.mode.resolution);
        (
            self.scale.logical_size_from_physical(r.width).max(1),
            self.scale.logical_size_from_physical(r.height).max(1),
        )
    }
    /// Size in physical (device) pixels after rotation.
    pub fn physical_size(&self) -> (u32, u32) {
        let r = self.orientation.apply(self.mode.resolution);
        (r.width.max(1), r.height.max(1))
    }
    /// Rectangle in the virtual desktop: (x, y, width, height).
    pub fn logical_rect(&self) -> (i32, i32, u32, u32) {
        let (w, h) = self.logical_size();
        (self.position_x, self.position_y, w, h)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ArrangementMode {
    /// One large desktop across displays.
    Extend,
    /// Same image on every display.
    Mirror,
    /// Only the primary display is on.
    PrimaryOnly,
}

impl ArrangementMode {
    pub fn label(self) -> &'static str {
        match self {
            ArrangementMode::Extend => "Extend these displays",
            ArrangementMode::Mirror => "Duplicate these displays",
            ArrangementMode::PrimaryOnly => "Show only on primary display",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            ArrangementMode::Extend => "extend",
            ArrangementMode::Mirror => "mirror",
            ArrangementMode::PrimaryOnly => "primary-only",
        }
    }
    pub fn from_name(name: &str) -> Option<ArrangementMode> {
        match name.trim().to_ascii_lowercase().as_str() {
            "extend" => Some(ArrangementMode::Extend),
            "mirror" => Some(ArrangementMode::Mirror),
            "primary-only" => Some(ArrangementMode::PrimaryOnly),
            _ => None,
        }
    }
}

/// The whole Display settings page state.
#[derive(Clone, PartialEq, Debug)]
pub struct DisplaySettings {
    pub monitors: Vec<MonitorSettings>,
    pub arrangement: ArrangementMode,
    pub night_light: NightLight,
    /// Dim/turn off displays after this many idle minutes; 0 = never.
    pub sleep_after_minutes: u16,
    /// Lock the session when displays sleep.
    pub lock_on_sleep: bool,
}

impl Default for DisplaySettings {
    fn default() -> Self {
        DisplaySettings {
            monitors: Vec::new(),
            arrangement: ArrangementMode::Extend,
            night_light: NightLight::default(),
            sleep_after_minutes: 15,
            lock_on_sleep: true,
        }
    }
}

impl DisplaySettings {
    /// Build sensible defaults from detected hardware: preferred
    /// mode, recommended scale, first connected display primary,
    /// others placed to its right.
    pub fn from_detected(infos: &[MonitorInfo]) -> DisplaySettings {
        let mut settings = DisplaySettings::default();
        let mut next_x: i32 = 0;
        for info in infos.iter().filter(|i| i.connected) {
            let mut mode = info.preferred_mode().unwrap_or_else(|| {
                DisplayMode::new(Resolution::new(1920, 1080), RefreshRate::from_hz(60))
            });
            // `preferred` is a hardware fact, not a user choice; do
            // not persist it inside settings.
            mode.preferred = false;
            let mut mon = MonitorSettings::new(info.id.clone(), mode);
            mon.scale = Scale::recommended(mode.resolution, info.diagonal_inches);
            mon.primary = settings.monitors.is_empty();
            mon.position_x = next_x;
            next_x = next_x.saturating_add(mon.logical_size().0 as i32);
            settings.monitors.push(mon);
        }
        settings
    }

    pub fn monitor(&self, id: &MonitorId) -> Option<&MonitorSettings> {
        self.monitors.iter().find(|m| &m.id == id)
    }
    pub fn monitor_mut(&mut self, id: &MonitorId) -> Option<&mut MonitorSettings> {
        self.monitors.iter_mut().find(|m| &m.id == id)
    }
    pub fn primary(&self) -> Option<&MonitorSettings> {
        self.monitors.iter().find(|m| m.primary)
    }
    /// Bounding box of the virtual desktop in logical pixels.
    pub fn desktop_bounds(&self) -> Option<(i32, i32, u32, u32)> {
        let mut bounds: Option<(i64, i64, i64, i64)> = None; // min_x,min_y,max_x,max_y
        for m in self.monitors.iter().filter(|m| m.enabled) {
            let (x, y, w, h) = m.logical_rect();
            // i64 edges: a hostile position near i32::MAX must
            // not overflow-panic (debug) or wrap (release).
            let (x, y) = (i64::from(x), i64::from(y));
            let (x2, y2) = (x + i64::from(w), y + i64::from(h));
            bounds = Some(match bounds {
                None => (x, y, x2, y2),
                Some((a, b, c, d)) => (a.min(x), b.min(y), c.max(x2), d.max(y2)),
            });
        }
        bounds.map(|(a, b, c, d)| {
            (
                a.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32,
                b.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32,
                u32::try_from(c - a).unwrap_or(u32::MAX),
                u32::try_from(d - b).unwrap_or(u32::MAX),
            )
        })
    }
}

/// Largest absolute virtual-desktop coordinate (logical px)
/// this model accepts. Real desktops are a few 10k px across;
/// beyond this a persisted position is corruption, and letting
/// it through risks overflow in every rect computation.
pub const MAX_DESKTOP_COORD: i32 = 65_536;
/// Most monitors one persisted config may declare. Bounds the
/// O(n^2) overlap validation against a hostile file.
pub const MAX_MONITORS: usize = 32;

// ---------------------------------------------------------------------------
// Mixed-DPI window placement
// ---------------------------------------------------------------------------
//
// Per-monitor scaling means one window has three rects: logical
// (virtual-desktop, scale-independent), monitor-local logical,
// and monitor-local physical (what the framebuffer is). The
// rules below are the Windows per-monitor-v2 / Wayland
// fractional-scale semantics Crabby chrome follows:
//
// * A window keeps its *logical* size when it crosses to a
//   monitor with a different scale; its physical size changes
//   by the scale ratio (that is the whole point of DIP).
// * The monitor a window "belongs" to is the enabled monitor
//   with the largest overlap area; ties go to the primary,
//   then to declaration order. A window overlapping nothing
//   (monitor unplugged, stale restore) belongs to the nearest
//   monitor by centre distance, so it can be pulled back.
// * Clamping keeps the whole window inside when it fits; a
//   window larger than the monitor pins its top-left to the
//   monitor origin so the title bar stays reachable.
// * Edge-based rounding (convert left and right separately)
//   so two windows sharing a logical edge share the physical
//   edge exactly — no 1px gaps or overlaps at 125/150/175%.

/// A window rectangle in virtual-desktop logical pixels.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct WindowRect {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

impl WindowRect {
    pub fn new(x: i32, y: i32, width: u32, height: u32) -> WindowRect {
        WindowRect {
            x: x.clamp(-MAX_DESKTOP_COORD, MAX_DESKTOP_COORD),
            y: y.clamp(-MAX_DESKTOP_COORD, MAX_DESKTOP_COORD),
            width: width.clamp(1, 65_536),
            height: height.clamp(1, 65_536),
        }
    }
    pub fn right(self) -> i64 {
        i64::from(self.x) + i64::from(self.width)
    }
    pub fn bottom(self) -> i64 {
        i64::from(self.y) + i64::from(self.height)
    }
    pub fn center(self) -> (i64, i64) {
        (
            i64::from(self.x) + i64::from(self.width) / 2,
            i64::from(self.y) + i64::from(self.height) / 2,
        )
    }
    /// Overlap area with a monitor's logical rect (0 = none).
    pub fn overlap_area(self, monitor: &MonitorSettings) -> i64 {
        let (mx, my, mw, mh) = monitor.logical_rect();
        let w = (self.right().min(i64::from(mx) + i64::from(mw))
            - i64::from(self.x).max(i64::from(mx)))
        .max(0);
        let h = (self.bottom().min(i64::from(my) + i64::from(mh))
            - i64::from(self.y).max(i64::from(my)))
        .max(0);
        w.saturating_mul(h)
    }
}

impl DisplaySettings {
    /// The enabled monitor a window belongs to (largest
    /// overlap; primary wins ties; nearest centre when it
    /// overlaps nothing). `None` only when no monitor is
    /// enabled.
    pub fn monitor_for_window(&self, rect: WindowRect) -> Option<&MonitorSettings> {
        let enabled: Vec<&MonitorSettings> = self.monitors.iter().filter(|m| m.enabled).collect();
        let mut best: Option<(&MonitorSettings, i64)> = None;
        for m in &enabled {
            let area = rect.overlap_area(m);
            let better = match best {
                None => true,
                Some((b, best_area)) => {
                    area > best_area || (area == best_area && m.primary && !b.primary)
                }
            };
            if better {
                best = Some((m, area));
            }
        }
        match best {
            Some((m, area)) if area > 0 => Some(m),
            _ => {
                // Stranded window: nearest monitor centre.
                let (cx, cy) = rect.center();
                enabled.into_iter().min_by_key(|m| {
                    let (mx, my, mw, mh) = m.logical_rect();
                    let dx = cx - (i64::from(mx) + i64::from(mw) / 2);
                    let dy = cy - (i64::from(my) + i64::from(mh) / 2);
                    // Primary breaks exact ties via a 1-unit bias
                    // far below any real distance difference.
                    dx.saturating_mul(dx)
                        .saturating_add(dy.saturating_mul(dy))
                        .saturating_sub(i64::from(m.primary))
                })
            }
        }
    }

    /// Clamp a window fully inside `monitor` when it fits; pin
    /// top-left to the monitor origin when it does not.
    pub fn clamp_window_to_monitor(rect: WindowRect, monitor: &MonitorSettings) -> WindowRect {
        let (mx, my, mw, mh) = monitor.logical_rect();
        let clamp_axis = |pos: i32, size: u32, origin: i32, span: u32| -> i32 {
            if size >= span {
                origin
            } else {
                // i64 bounds: a hostile origin near i32::MAX
                // must not overflow the upper bound.
                let hi = i64::from(origin) + i64::from(span - size);
                i64::from(pos).clamp(i64::from(origin), hi) as i32
            }
        };
        WindowRect {
            x: clamp_axis(rect.x, rect.width, mx, mw),
            y: clamp_axis(rect.y, rect.height, my, mh),
            width: rect.width,
            height: rect.height,
        }
    }

    /// Move a window from one monitor to another, preserving
    /// its logical size and its relative position (fraction of
    /// the free space on each axis), then clamping inside the
    /// target. This is what a drag across a mixed-DPI boundary
    /// or a "move to display 2" command should land on.
    pub fn move_window_between(
        rect: WindowRect,
        from: &MonitorSettings,
        to: &MonitorSettings,
    ) -> WindowRect {
        let axis = |pos: i32,
                    size: u32,
                    from_origin: i32,
                    from_span: u32,
                    to_origin: i32,
                    to_span: u32|
         -> i32 {
            let free_from = i64::from(from_span) - i64::from(size);
            let free_to = i64::from(to_span) - i64::from(size);
            if free_from <= 0 || free_to <= 0 {
                return to_origin;
            }
            let offset = (i64::from(pos) - i64::from(from_origin)).clamp(0, free_from);
            // Round half up in exact integer arithmetic.
            let moved = (offset * free_to + free_from / 2) / free_from;
            to_origin + moved as i32
        };
        let (fx, fy, fw, fh) = from.logical_rect();
        let (tx, ty, tw, th) = to.logical_rect();
        let moved = WindowRect {
            x: axis(rect.x, rect.width, fx, fw, tx, tw),
            y: axis(rect.y, rect.height, fy, fh, ty, th),
            width: rect.width,
            height: rect.height,
        };
        Self::clamp_window_to_monitor(moved, to)
    }

    /// Monitor-local physical rect for a logical desktop rect:
    /// the framebuffer size/offset a backend must allocate.
    /// Edge-based conversion (see module rules above).
    pub fn window_physical_rect(rect: WindowRect, monitor: &MonitorSettings) -> WindowRect {
        let scale = monitor.scale;
        let left = scale.physical_from_logical(i64::from(rect.x) - i64::from(monitor.position_x));
        let right = scale.physical_from_logical(rect.right() - i64::from(monitor.position_x));
        let top = scale.physical_from_logical(i64::from(rect.y) - i64::from(monitor.position_y));
        let bottom = scale.physical_from_logical(rect.bottom() - i64::from(monitor.position_y));
        WindowRect {
            x: i32::try_from(left).unwrap_or(i32::MAX),
            y: i32::try_from(top).unwrap_or(i32::MAX),
            width: u32::try_from((right - left).max(1)).unwrap_or(u32::MAX),
            height: u32::try_from((bottom - top).max(1)).unwrap_or(u32::MAX),
        }
    }

    /// Inverse of [`Self::window_physical_rect`].
    pub fn window_logical_rect(physical: WindowRect, monitor: &MonitorSettings) -> WindowRect {
        let scale = monitor.scale;
        let left =
            i64::from(monitor.position_x) + scale.logical_from_physical(i64::from(physical.x));
        let right = i64::from(monitor.position_x) + scale.logical_from_physical(physical.right());
        let top =
            i64::from(monitor.position_y) + scale.logical_from_physical(i64::from(physical.y));
        let bottom = i64::from(monitor.position_y) + scale.logical_from_physical(physical.bottom());
        WindowRect {
            x: i32::try_from(left).unwrap_or(i32::MAX),
            y: i32::try_from(top).unwrap_or(i32::MAX),
            width: u32::try_from((right - left).max(1)).unwrap_or(u32::MAX),
            height: u32::try_from((bottom - top).max(1)).unwrap_or(u32::MAX),
        }
    }
}

/// Physical rect after the window's monitor scale changes
/// (WM_DPICHANGED suggested-rect semantics): logical size is
/// preserved, physical size scales by the ratio, top-left
/// physical position is the caller's to place (the OS suggests
/// one; here it is preserved so the caller can diff).
pub fn rescale_physical_rect(rect: WindowRect, from: Scale, to: Scale) -> WindowRect {
    let logical_w = from.logical_from_physical(i64::from(rect.width));
    let logical_h = from.logical_from_physical(i64::from(rect.height));
    WindowRect {
        x: rect.x,
        y: rect.y,
        width: u32::try_from(to.physical_from_logical(logical_w).max(1)).unwrap_or(u32::MAX),
        height: u32::try_from(to.physical_from_logical(logical_h).max(1)).unwrap_or(u32::MAX),
    }
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum DisplayError {
    NoMonitors,
    DuplicateMonitor(MonitorId),
    UnknownMonitor(MonitorId),
    NoPrimary,
    MultiplePrimaries,
    PrimaryDisabled(MonitorId),
    AllMonitorsDisabled,
    InvalidResolution(MonitorId, Resolution),
    InvalidRefresh(MonitorId, RefreshRate),
    UnsupportedMode(MonitorId, DisplayMode),
    InvalidScale(MonitorId, u16),
    FractionalScaleNotAllowed(MonitorId, u16),
    InvalidBrightness(MonitorId, u8),
    InvalidNightLightTemperature(u16),
    InvalidScheduleMinute(u16),
    HdrNotSupported(MonitorId),
    InvalidHdrPeakNits(MonitorId, u32),
    VrrNotSupported(MonitorId),
    InvalidColorDepth(MonitorId, u8),
    InvalidOverscan(MonitorId, u8),
    InvalidColorTemperature(MonitorId, u16),
    InvalidGamma(MonitorId),
    MissingIccProfile(MonitorId),
    OverlappingDisplays(MonitorId, MonitorId),
    InvalidPosition(MonitorId, i32, i32),
    MirrorResolutionMismatch,
    InvalidSleepTimeout(u16),
    ParseError { line: usize, message: String },
    PermissionDenied(AgentPermission),
}

impl fmt::Display for DisplayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use DisplayError::*;
        match self {
            NoMonitors => write!(f, "no displays configured"),
            DuplicateMonitor(id) => write!(f, "duplicate display {id}"),
            UnknownMonitor(id) => write!(f, "unknown display {id}"),
            NoPrimary => write!(f, "no primary display selected"),
            MultiplePrimaries => write!(f, "more than one primary display"),
            PrimaryDisabled(id) => write!(f, "primary display {id} is disabled"),
            AllMonitorsDisabled => write!(f, "all displays are disabled"),
            InvalidResolution(id, r) => write!(f, "invalid resolution {r} for {id}"),
            InvalidRefresh(id, r) => write!(f, "invalid refresh rate {} for {id}", r.label()),
            UnsupportedMode(id, m) => write!(f, "mode {} not supported by {id}", m.label()),
            InvalidScale(id, p) => write!(f, "invalid scale {p}% for {id}"),
            FractionalScaleNotAllowed(id, p) => {
                write!(f, "scale {p}% for {id} needs fractional scaling enabled")
            }
            InvalidBrightness(id, p) => write!(f, "invalid brightness {p}% for {id}"),
            InvalidNightLightTemperature(k) => {
                write!(f, "night light temperature {k}K out of range")
            }
            InvalidScheduleMinute(m) => write!(f, "invalid schedule minute {m}"),
            HdrNotSupported(id) => write!(f, "HDR not supported by {id}"),
            InvalidHdrPeakNits(id, n) => write!(f, "invalid HDR peak {n} nits for {id}"),
            VrrNotSupported(id) => write!(f, "variable refresh not supported by {id}"),
            InvalidColorDepth(id, b) => write!(f, "invalid color depth {b} bits for {id}"),
            InvalidOverscan(id, p) => write!(f, "invalid overscan {p}% for {id}"),
            InvalidColorTemperature(id, k) => {
                write!(f, "invalid color temperature {k}K for {id}")
            }
            InvalidGamma(id) => write!(f, "invalid gamma for {id}"),
            MissingIccProfile(id) => write!(f, "custom ICC profile not set for {id}"),
            OverlappingDisplays(a, b) => write!(f, "displays {a} and {b} overlap"),
            InvalidPosition(id, x, y) => {
                write!(
                    f,
                    "display {id} position ({x}, {y}) is outside the virtual desktop"
                )
            }
            MirrorResolutionMismatch => {
                write!(f, "mirrored displays must share a resolution")
            }
            InvalidSleepTimeout(m) => write!(f, "invalid sleep timeout {m} minutes"),
            ParseError { line, message } => write!(f, "config line {line}: {message}"),
            PermissionDenied(p) => write!(f, "missing permission {}", p.label()),
        }
    }
}

impl std::error::Error for DisplayError {}

fn rects_overlap(a: (i32, i32, u32, u32), b: (i32, i32, u32, u32)) -> bool {
    let (ax, ay, aw, ah) = (
        i64::from(a.0),
        i64::from(a.1),
        i64::from(a.2),
        i64::from(a.3),
    );
    let (bx, by, bw, bh) = (
        i64::from(b.0),
        i64::from(b.1),
        i64::from(b.2),
        i64::from(b.3),
    );
    ax < bx + bw && bx < ax + aw && ay < by + bh && by < ay + ah
}

impl DisplaySettings {
    /// Validate internal consistency. `infos` (when supplied) also
    /// checks modes against what the hardware actually enumerated.
    pub fn validate(&self, infos: &[MonitorInfo]) -> Result<(), DisplayError> {
        if self.monitors.is_empty() {
            return Err(DisplayError::NoMonitors);
        }
        let mut seen: Vec<&MonitorId> = Vec::new();
        for m in &self.monitors {
            if seen.contains(&&m.id) {
                return Err(DisplayError::DuplicateMonitor(m.id.clone()));
            }
            seen.push(&m.id);
        }
        if !self.monitors.iter().any(|m| m.enabled) {
            return Err(DisplayError::AllMonitorsDisabled);
        }
        let primaries: Vec<&MonitorSettings> = self.monitors.iter().filter(|m| m.primary).collect();
        match primaries.len() {
            0 => return Err(DisplayError::NoPrimary),
            1 => {
                if !primaries[0].enabled {
                    return Err(DisplayError::PrimaryDisabled(primaries[0].id.clone()));
                }
            }
            _ => return Err(DisplayError::MultiplePrimaries),
        }
        if self.sleep_after_minutes > 24 * 60 {
            return Err(DisplayError::InvalidSleepTimeout(self.sleep_after_minutes));
        }
        let nl = self.night_light;
        if !(NightLight::MIN_K..=NightLight::MAX_K).contains(&nl.temperature_k) {
            return Err(DisplayError::InvalidNightLightTemperature(nl.temperature_k));
        }
        if let NightLightSchedule::Custom { start, end } = nl.schedule {
            for minute in [start, end] {
                if minute > 1439 {
                    return Err(DisplayError::InvalidScheduleMinute(minute));
                }
            }
        }
        for m in &self.monitors {
            if !m.mode.resolution.is_valid() {
                return Err(DisplayError::InvalidResolution(
                    m.id.clone(),
                    m.mode.resolution,
                ));
            }
            if !m.mode.refresh.is_valid() {
                return Err(DisplayError::InvalidRefresh(m.id.clone(), m.mode.refresh));
            }
            if let Some(info) = infos.iter().find(|i| i.id == m.id) {
                if !info.supports_mode(m.mode) {
                    return Err(DisplayError::UnsupportedMode(m.id.clone(), m.mode));
                }
            }
            if !m.scale.is_valid() {
                return Err(DisplayError::InvalidScale(m.id.clone(), m.scale.percent));
            }
            if !(-MAX_DESKTOP_COORD..=MAX_DESKTOP_COORD).contains(&m.position_x)
                || !(-MAX_DESKTOP_COORD..=MAX_DESKTOP_COORD).contains(&m.position_y)
            {
                return Err(DisplayError::InvalidPosition(
                    m.id.clone(),
                    m.position_x,
                    m.position_y,
                ));
            }
            if !m.advanced.fractional_scaling && m.scale.percent % 100 != 0 {
                return Err(DisplayError::FractionalScaleNotAllowed(
                    m.id.clone(),
                    m.scale.percent,
                ));
            }
            if let Some(b) = m.brightness_pct {
                if b > 100 {
                    return Err(DisplayError::InvalidBrightness(m.id.clone(), b));
                }
            }
            if m.hdr.mode != HdrMode::Off && !m.hdr.panel_supports_hdr {
                return Err(DisplayError::HdrNotSupported(m.id.clone()));
            }
            if !(100..=10_000).contains(&m.hdr.peak_nits) {
                return Err(DisplayError::InvalidHdrPeakNits(
                    m.id.clone(),
                    m.hdr.peak_nits,
                ));
            }
            if m.advanced.variable_refresh != VrrMode::Off && !m.advanced.panel_supports_vrr {
                return Err(DisplayError::VrrNotSupported(m.id.clone()));
            }
            if !matches!(m.advanced.color_depth_bits, 6 | 8 | 10 | 12) {
                return Err(DisplayError::InvalidColorDepth(
                    m.id.clone(),
                    m.advanced.color_depth_bits,
                ));
            }
            if m.advanced.overscan_pct > 25 {
                return Err(DisplayError::InvalidOverscan(
                    m.id.clone(),
                    m.advanced.overscan_pct,
                ));
            }
            if let Some(k) = m.color.temperature_k {
                if !(1000..=12000).contains(&k) {
                    return Err(DisplayError::InvalidColorTemperature(m.id.clone(), k));
                }
            }
            if let Some(g) = m.color.gamma {
                if !(0.5..=3.0).contains(&g) || !g.is_finite() {
                    return Err(DisplayError::InvalidGamma(m.id.clone()));
                }
            }
            if m.color.space == ColorSpace::CustomIcc
                && m.color.icc_profile.as_deref().unwrap_or("").is_empty()
            {
                return Err(DisplayError::MissingIccProfile(m.id.clone()));
            }
        }
        match self.arrangement {
            ArrangementMode::Extend => {
                let enabled: Vec<&MonitorSettings> =
                    self.monitors.iter().filter(|m| m.enabled).collect();
                for i in 0..enabled.len() {
                    for j in (i + 1)..enabled.len() {
                        if rects_overlap(enabled[i].logical_rect(), enabled[j].logical_rect()) {
                            return Err(DisplayError::OverlappingDisplays(
                                enabled[i].id.clone(),
                                enabled[j].id.clone(),
                            ));
                        }
                    }
                }
            }
            ArrangementMode::Mirror => {
                let mut resolutions = self
                    .monitors
                    .iter()
                    .filter(|m| m.enabled)
                    .map(|m| m.orientation.apply(m.mode.resolution));
                if let Some(first) = resolutions.next() {
                    if resolutions.any(|r| r != first) {
                        return Err(DisplayError::MirrorResolutionMismatch);
                    }
                }
            }
            ArrangementMode::PrimaryOnly => {}
        }
        Ok(())
    }

    /// Non-fatal advisories for the UI (e.g. "HDR always-on can wash
    /// out SDR content"). Never blocks applying settings.
    pub fn warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        for m in &self.monitors {
            if m.hdr.mode == HdrMode::AlwaysOn {
                out.push(format!(
                    "{}: HDR always-on can make SDR content look washed out",
                    m.id
                ));
            }
            if m.mode.interlaced {
                out.push(format!("{}: interlaced mode may flicker", m.id));
            }
            if m.scale.percent < 100 {
                out.push(format!("{}: scale below 100% may make text small", m.id));
            }
            if m.advanced.rgb_range == RgbRange::Limited {
                out.push(format!(
                    "{}: limited RGB range can make blacks look grey on PC monitors",
                    m.id
                ));
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Persistence: key=value text
// ---------------------------------------------------------------------------

fn bool_str(b: bool) -> &'static str {
    if b {
        "true"
    } else {
        "false"
    }
}

fn parse_bool(text: &str) -> Option<bool> {
    match text.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" | "1" => Some(true),
        "false" | "no" | "off" | "0" => Some(false),
        _ => None,
    }
}

impl DisplaySettings {
    /// Serialise deterministically (monitor order preserved).
    pub fn to_config_string(&self) -> String {
        let mut out = String::from("# Crabby display settings\n");
        out.push_str(&format!("arrangement={}\n", self.arrangement.name()));
        out.push_str(&format!(
            "sleep_after_minutes={}\n",
            self.sleep_after_minutes
        ));
        out.push_str(&format!("lock_on_sleep={}\n", bool_str(self.lock_on_sleep)));
        let nl = self.night_light;
        out.push_str(&format!("night_light.enabled={}\n", bool_str(nl.enabled)));
        out.push_str(&format!("night_light.temperature_k={}\n", nl.temperature_k));
        match nl.schedule {
            NightLightSchedule::Manual => out.push_str("night_light.schedule=manual\n"),
            NightLightSchedule::SunsetToSunrise => out.push_str("night_light.schedule=sunset\n"),
            NightLightSchedule::Custom { start, end } => {
                out.push_str("night_light.schedule=custom\n");
                out.push_str(&format!("night_light.start_minute={start}\n"));
                out.push_str(&format!("night_light.end_minute={end}\n"));
            }
        }
        for m in &self.monitors {
            let p = format!("monitor.{}", m.id.0);
            out.push_str(&format!("{p}.enabled={}\n", bool_str(m.enabled)));
            out.push_str(&format!("{p}.primary={}\n", bool_str(m.primary)));
            out.push_str(&format!("{p}.resolution={}\n", m.mode.resolution));
            out.push_str(&format!("{p}.refresh_millihz={}\n", m.mode.refresh.millihz));
            out.push_str(&format!("{p}.scale_percent={}\n", m.scale.percent));
            out.push_str(&format!("{p}.orientation={}\n", m.orientation.name()));
            out.push_str(&format!("{p}.position_x={}\n", m.position_x));
            out.push_str(&format!("{p}.position_y={}\n", m.position_y));
            if let Some(b) = m.brightness_pct {
                out.push_str(&format!("{p}.brightness_percent={b}\n"));
            }
            out.push_str(&format!("{p}.color_space={}\n", m.color.space.name()));
            if let Some(icc) = &m.color.icc_profile {
                out.push_str(&format!("{p}.icc_profile={icc}\n"));
            }
            if let Some(k) = m.color.temperature_k {
                out.push_str(&format!("{p}.color_temperature_k={k}\n"));
            }
            if let Some(g) = m.color.gamma {
                out.push_str(&format!("{p}.gamma={g}\n"));
            }
            out.push_str(&format!("{p}.hdr_mode={}\n", m.hdr.mode.name()));
            out.push_str(&format!(
                "{p}.hdr_panel_supports={}\n",
                bool_str(m.hdr.panel_supports_hdr)
            ));
            out.push_str(&format!("{p}.hdr_peak_nits={}\n", m.hdr.peak_nits));
            out.push_str(&format!(
                "{p}.hdr_sdr_brightness_percent={}\n",
                m.hdr.sdr_brightness_pct
            ));
            out.push_str(&format!("{p}.vrr={}\n", m.advanced.variable_refresh.name()));
            out.push_str(&format!(
                "{p}.vrr_panel_supports={}\n",
                bool_str(m.advanced.panel_supports_vrr)
            ));
            out.push_str(&format!(
                "{p}.fractional_scaling={}\n",
                bool_str(m.advanced.fractional_scaling)
            ));
            out.push_str(&format!(
                "{p}.color_depth_bits={}\n",
                m.advanced.color_depth_bits
            ));
            out.push_str(&format!("{p}.rgb_range={}\n", m.advanced.rgb_range.name()));
            out.push_str(&format!(
                "{p}.overscan_percent={}\n",
                m.advanced.overscan_pct
            ));
            out.push_str(&format!(
                "{p}.prevent_sleep={}\n",
                bool_str(m.advanced.prevent_sleep)
            ));
        }
        out
    }

    /// Parse the format written by `to_config_string`. Unknown keys
    /// are ignored (forward compatibility); malformed known values
    /// are errors with line numbers. Result is *not* auto-validated:
    /// call `validate` so the caller decides how to surface issues.
    pub fn from_config_str(text: &str) -> Result<DisplaySettings, DisplayError> {
        let mut settings = DisplaySettings::default();
        // Monitors in first-seen order.
        let mut order: Vec<String> = Vec::new();
        let mut monitors: BTreeMap<String, MonitorSettings> = BTreeMap::new();
        let mut nl_start: Option<MinuteOfDay> = None;
        let mut nl_end: Option<MinuteOfDay> = None;
        let mut nl_custom = false;

        let err = |line: usize, msg: &str| DisplayError::ParseError {
            line,
            message: msg.to_string(),
        };

        // First occurrence of a known key wins: appended
        // duplicate lines (a second writer, a hostile edit)
        // cannot rewrite earlier settings. Unknown keys stay
        // ignored for forward compatibility.
        let mut seen_keys: Vec<String> = Vec::new();
        for (idx, raw) in text.lines().enumerate() {
            let line = idx + 1;
            // Tolerate a UTF-8 BOM (Windows editors) on line 1.
            let trimmed = raw.trim().trim_start_matches('\u{feff}').trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let Some((key, value)) = trimmed.split_once('=') else {
                return Err(err(line, "expected key=value"));
            };
            let key = key.trim();
            let value = value.trim();
            const KNOWN_TOP: &[&str] = &[
                "arrangement",
                "sleep_after_minutes",
                "lock_on_sleep",
                "night_light.enabled",
                "night_light.temperature_k",
                "night_light.schedule",
                "night_light.start_minute",
                "night_light.end_minute",
            ];
            const KNOWN_MONITOR_FIELDS: &[&str] = &[
                "enabled",
                "primary",
                "resolution",
                "refresh_millihz",
                "scale_percent",
                "orientation",
                "position_x",
                "position_y",
                "brightness_percent",
                "color_space",
                "icc_profile",
                "color_temperature_k",
                "gamma",
                "hdr_mode",
                "hdr_panel_supports",
                "hdr_peak_nits",
                "hdr_sdr_brightness_percent",
                "vrr",
                "vrr_panel_supports",
                "fractional_scaling",
                "color_depth_bits",
                "rgb_range",
                "overscan_percent",
                "prevent_sleep",
            ];
            let known = KNOWN_TOP.contains(&key)
                || key
                    .strip_prefix("monitor.")
                    .and_then(|rest| rest.split_once('.'))
                    .is_some_and(|(_, field)| KNOWN_MONITOR_FIELDS.contains(&field));
            if known {
                if seen_keys.iter().any(|k| k == key) {
                    continue;
                }
                seen_keys.push(key.to_string());
            }
            let parse_num = |v: &str| -> Result<i64, DisplayError> {
                v.parse::<i64>().map_err(|_| err(line, "expected a number"))
            };
            match key {
                "arrangement" => {
                    settings.arrangement = ArrangementMode::from_name(value)
                        .ok_or_else(|| err(line, "unknown arrangement"))?;
                }
                "sleep_after_minutes" => {
                    settings.sleep_after_minutes =
                        parse_num(value)?.clamp(0, i64::from(u16::MAX)) as u16;
                }
                "lock_on_sleep" => {
                    settings.lock_on_sleep =
                        parse_bool(value).ok_or_else(|| err(line, "expected true/false"))?;
                }
                "night_light.enabled" => {
                    settings.night_light.enabled =
                        parse_bool(value).ok_or_else(|| err(line, "expected true/false"))?;
                }
                "night_light.temperature_k" => {
                    settings.night_light.temperature_k =
                        parse_num(value)?.clamp(0, i64::from(u16::MAX)) as u16;
                }
                "night_light.schedule" => match value.to_ascii_lowercase().as_str() {
                    "manual" => settings.night_light.schedule = NightLightSchedule::Manual,
                    "sunset" => settings.night_light.schedule = NightLightSchedule::SunsetToSunrise,
                    "custom" => nl_custom = true,
                    _ => return Err(err(line, "unknown night light schedule")),
                },
                "night_light.start_minute" => {
                    nl_start = Some(parse_num(value)?.clamp(0, 1439) as u16)
                }
                "night_light.end_minute" => nl_end = Some(parse_num(value)?.clamp(0, 1439) as u16),
                _ => {
                    if let Some(rest) = key.strip_prefix("monitor.") {
                        // monitor.<id>.<field>; ids contain no dots
                        // (MonitorId sanitises them to '-').
                        let Some((id, field)) = rest.split_once('.') else {
                            return Err(err(line, "expected monitor.<id>.<field>"));
                        };
                        // The writer only emits canonical ids
                        // (MonitorId-sanitised, bounded). A
                        // non-canonical id would sanitise into a
                        // *different* monitor's id and collide
                        // with it, so refuse it by name.
                        if id.is_empty() || id.len() > 64 || MonitorId::new(id).0 != id {
                            return Err(err(line, "non-canonical monitor id"));
                        }
                        if !monitors.contains_key(id) && monitors.len() >= MAX_MONITORS {
                            return Err(err(line, "too many displays"));
                        }
                        if !monitors.contains_key(id) {
                            order.push(id.to_string());
                            monitors.insert(
                                id.to_string(),
                                MonitorSettings::new(
                                    MonitorId::new(id),
                                    DisplayMode::new(
                                        Resolution::new(1920, 1080),
                                        RefreshRate::from_hz(60),
                                    ),
                                ),
                            );
                        }
                        let m = monitors.get_mut(id).expect("just inserted");
                        match field {
                            "enabled" => {
                                m.enabled = parse_bool(value)
                                    .ok_or_else(|| err(line, "expected true/false"))?
                            }
                            "primary" => {
                                m.primary = parse_bool(value)
                                    .ok_or_else(|| err(line, "expected true/false"))?
                            }
                            "resolution" => {
                                m.mode.resolution = Resolution::parse(value)
                                    .ok_or_else(|| err(line, "expected WxH resolution"))?
                            }
                            "refresh_millihz" => {
                                m.mode.refresh.millihz =
                                    parse_num(value)?.clamp(0, i64::from(u32::MAX)) as u32
                            }
                            "scale_percent" => {
                                m.scale.percent =
                                    parse_num(value)?.clamp(0, i64::from(u16::MAX)) as u16
                            }
                            "orientation" => {
                                m.orientation = Orientation::from_name(value)
                                    .ok_or_else(|| err(line, "unknown orientation"))?
                            }
                            "position_x" => {
                                m.position_x = parse_num(value)?
                                    .clamp(i64::from(i32::MIN), i64::from(i32::MAX))
                                    as i32
                            }
                            "position_y" => {
                                m.position_y = parse_num(value)?
                                    .clamp(i64::from(i32::MIN), i64::from(i32::MAX))
                                    as i32
                            }
                            "brightness_percent" => {
                                m.brightness_pct = Some(parse_num(value)?.clamp(0, 255) as u8)
                            }
                            "color_space" => {
                                m.color.space = ColorSpace::from_name(value)
                                    .ok_or_else(|| err(line, "unknown color space"))?
                            }
                            "icc_profile" => {
                                if value.chars().count() > 1024 {
                                    return Err(err(line, "icc profile path too long"));
                                }
                                m.color.icc_profile = Some(value.to_string())
                            }
                            "color_temperature_k" => {
                                m.color.temperature_k =
                                    Some(parse_num(value)?.clamp(0, i64::from(u16::MAX)) as u16)
                            }
                            "gamma" => {
                                // "NaN"/"inf" parse as f32; they
                                // are not gamma values.
                                let gamma = value
                                    .parse::<f32>()
                                    .ok()
                                    .filter(|g| g.is_finite())
                                    .ok_or_else(|| err(line, "expected gamma number"))?;
                                m.color.gamma = Some(gamma)
                            }
                            "hdr_mode" => {
                                m.hdr.mode = HdrMode::from_name(value)
                                    .ok_or_else(|| err(line, "unknown HDR mode"))?
                            }
                            "hdr_panel_supports" => {
                                m.hdr.panel_supports_hdr = parse_bool(value)
                                    .ok_or_else(|| err(line, "expected true/false"))?
                            }
                            "hdr_peak_nits" => {
                                m.hdr.peak_nits =
                                    parse_num(value)?.clamp(0, i64::from(u32::MAX)) as u32
                            }
                            "hdr_sdr_brightness_percent" => {
                                m.hdr.sdr_brightness_pct = parse_num(value)?.clamp(0, 255) as u8
                            }
                            "vrr" => {
                                m.advanced.variable_refresh = VrrMode::from_name(value)
                                    .ok_or_else(|| err(line, "unknown VRR mode"))?
                            }
                            "vrr_panel_supports" => {
                                m.advanced.panel_supports_vrr = parse_bool(value)
                                    .ok_or_else(|| err(line, "expected true/false"))?
                            }
                            "fractional_scaling" => {
                                m.advanced.fractional_scaling = parse_bool(value)
                                    .ok_or_else(|| err(line, "expected true/false"))?
                            }
                            "color_depth_bits" => {
                                m.advanced.color_depth_bits = parse_num(value)?.clamp(0, 255) as u8
                            }
                            "rgb_range" => {
                                m.advanced.rgb_range = RgbRange::from_name(value)
                                    .ok_or_else(|| err(line, "unknown RGB range"))?
                            }
                            "overscan_percent" => {
                                m.advanced.overscan_pct = parse_num(value)?.clamp(0, 255) as u8
                            }
                            "prevent_sleep" => {
                                m.advanced.prevent_sleep = parse_bool(value)
                                    .ok_or_else(|| err(line, "expected true/false"))?
                            }
                            _ => {} // unknown monitor field: ignore
                        }
                    }
                    // Unknown top-level keys: ignore.
                }
            }
        }
        if nl_custom {
            settings.night_light.schedule = NightLightSchedule::Custom {
                start: nl_start.unwrap_or(21 * 60),
                end: nl_end.unwrap_or(7 * 60),
            };
        }
        settings.monitors = order.iter().filter_map(|id| monitors.remove(id)).collect();
        Ok(settings)
    }
}

// ---------------------------------------------------------------------------
// Linux readout (read-only sysfs) + honest platform stubs
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Platform {
    Linux,
    Windows,
    MacOs,
    Other,
}

impl Platform {
    pub fn current() -> Platform {
        if cfg!(target_os = "linux") {
            Platform::Linux
        } else if cfg!(target_os = "windows") {
            Platform::Windows
        } else if cfg!(target_os = "macos") {
            Platform::MacOs
        } else {
            Platform::Other
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Support {
    /// Real implementation exists.
    Supported,
    /// Read-only: values can be shown, not changed from here.
    ReadOnly(&'static str),
    /// Honest stub: not implemented yet, with the reason.
    NotImplemented(&'static str),
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BackendCapabilities {
    pub enumerate_monitors: Support,
    pub read_modes: Support,
    pub apply_mode: Support,
    pub apply_scale_orientation: Support,
    pub night_light: Support,
    pub hdr: Support,
    pub color_profile: Support,
    pub brightness: Support,
}

/// What each platform backend can really do today. Mode setting
/// runs through the executor below (xrandr/wlr-randr,
/// ChangeDisplaySettingsEx, displayplacer bridge); Linux night
/// light runs through GNOME's gsettings color schema; HDR and
/// Windows/macOS night light have no stock command and stay
/// honestly refused.
pub fn backend_capabilities(platform: Platform) -> BackendCapabilities {
    match platform {
        Platform::Linux => BackendCapabilities {
            enumerate_monitors: Support::ReadOnly("reads /sys/class/drm"),
            read_modes: Support::ReadOnly("reads /sys/class/drm/*/modes"),
            apply_mode: Support::Supported,
            apply_scale_orientation: Support::NotImplemented(
                "pending compositor output-management protocol support",
            ),
            night_light: Support::Supported,
            hdr: Support::NotImplemented(
                "pending compositor HDR signalling support; preference is stored",
            ),
            color_profile: Support::NotImplemented("ICC loading pending; preference is stored"),
            brightness: Support::ReadOnly("reads /sys/class/backlight"),
        },
        Platform::Windows => BackendCapabilities {
            enumerate_monitors: Support::ReadOnly("reads Win32_VideoController via PowerShell CIM"),
            read_modes: Support::ReadOnly("current mode/refresh from Win32_VideoController"),
            apply_mode: Support::Supported,
            apply_scale_orientation: Support::Supported,
            night_light: Support::NotImplemented(
                "Night Light has no documented stock CLI; preference stored",
            ),
            hdr: Support::NotImplemented("HDR toggle has no stock CLI; preference stored"),
            color_profile: Support::NotImplemented(
                "ICC profile assignment not wired; preference stored",
            ),
            brightness: Support::Supported,
        },
        Platform::MacOs => BackendCapabilities {
            enumerate_monitors: Support::ReadOnly("reads system_profiler SPDisplaysDataType"),
            read_modes: Support::ReadOnly("current resolution from system_profiler"),
            apply_mode: Support::NotImplemented(
                "no stock macOS CLI sets an exact display mode; displayplacer bridge applies when installed",
            ),
            apply_scale_orientation: Support::NotImplemented(
                "no stock macOS CLI for scale/orientation; preference stored",
            ),
            night_light: Support::NotImplemented("Night Shift has no stock CLI; preference stored"),
            hdr: Support::NotImplemented("HDR toggle has no stock CLI; preference stored"),
            color_profile: Support::NotImplemented(
                "ColorSync profile assignment not wired; preference stored",
            ),
            brightness: Support::NotImplemented(
                "macOS has no stock CLI for exact brightness; preference stored",
            ),
        },
        Platform::Other => BackendCapabilities {
            enumerate_monitors: Support::NotImplemented("no display backend for this platform"),
            read_modes: Support::NotImplemented("no display backend for this platform"),
            apply_mode: Support::NotImplemented("no display backend for this platform"),
            apply_scale_orientation: Support::NotImplemented(
                "no display backend for this platform",
            ),
            night_light: Support::NotImplemented("no display backend for this platform"),
            hdr: Support::NotImplemented("no display backend for this platform"),
            color_profile: Support::NotImplemented("no display backend for this platform"),
            brightness: Support::NotImplemented("no display backend for this platform"),
        },
    }
}

/// Strip the `card<N>-` prefix from a DRM sysfs entry name:
/// "card0-HDMI-A-1" -> "HDMI-A-1". Returns `None` for non-connector
/// entries such as "card0" itself or "version".
pub fn connector_name_from_sysfs(entry: &str) -> Option<String> {
    let rest = entry.strip_prefix("card")?;
    let (num, name) = rest.split_once('-')?;
    if num.is_empty() || !num.chars().all(|c| c.is_ascii_digit()) || name.is_empty() {
        return None;
    }
    // Render nodes / writeback etc. are not user displays.
    if name.starts_with("Writeback") {
        return None;
    }
    Some(name.to_string())
}

/// Parse the contents of `/sys/class/drm/<conn>/modes`: one "WxH" per
/// line, preferred mode first, duplicates possible. Refresh rates are
/// not exposed by this file, so modes get `RefreshRate::from_hz(60)`
/// as a placeholder the compositor backend must replace with real
/// rates; callers must not present 60 Hz as measured fact.
pub fn parse_drm_modes(text: &str) -> Vec<DisplayMode> {
    // Bounded: a hostile modes file cannot grow the list (or
    // the dedupe scan) without limit.
    let mut modes: Vec<DisplayMode> = Vec::new();
    for line in text.lines().take(4096) {
        if modes.len() >= 256 {
            break;
        }
        let Some(res) = Resolution::parse(line) else {
            continue;
        };
        if modes.iter().any(|m| m.resolution == res) {
            continue;
        }
        let mut mode = DisplayMode::new(res, RefreshRate::from_hz(60));
        mode.preferred = modes.is_empty();
        modes.push(mode);
    }
    modes
}

/// Decode the three-letter manufacturer code from EDID bytes 8-9
/// (big-endian, 5 bits per letter, A=1). E.g. Dell = "DEL".
pub fn edid_manufacturer(edid: &[u8]) -> Option<String> {
    if edid.len() < 128 {
        return None;
    }
    // Verify the fixed EDID header so random data is not decoded.
    const HEADER: [u8; 8] = [0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00];
    if edid[..8] != HEADER {
        return None;
    }
    let bits = u16::from_be_bytes([edid[8], edid[9]]);
    let letter = |shift: u16| -> Option<char> {
        let v = ((bits >> shift) & 0x1F) as u8;
        if (1..=26).contains(&v) {
            Some((b'A' + v - 1) as char)
        } else {
            None
        }
    };
    Some([letter(10)?, letter(5)?, letter(0)?].iter().collect())
}

/// Extract the monitor name from an EDID descriptor block (tag 0xFC),
/// e.g. "DELL U2723QE". Returns `None` when absent.
pub fn edid_monitor_name(edid: &[u8]) -> Option<String> {
    if edid.len() < 128 {
        return None;
    }
    // Same fixed-header check as edid_manufacturer: random
    // bytes with an 0xFC tag are not a monitor name.
    const HEADER: [u8; 8] = [0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00];
    if edid[..8] != HEADER {
        return None;
    }
    // Four 18-byte descriptors start at offset 54. Conflicting
    // name descriptors are ambiguous; control/non-ASCII bytes
    // are not a display name.
    let mut found: Option<String> = None;
    for i in 0..4 {
        let start = 54 + i * 18;
        let block = &edid[start..start + 18];
        if block[0] == 0 && block[1] == 0 && block[2] == 0 && block[3] == 0xFC {
            if block[4] != 0 {
                return None;
            }
            let raw: Vec<u8> = block[5..]
                .iter()
                .take_while(|&&b| b != 0x0A && b != 0)
                .copied()
                .collect();
            if raw.iter().any(|&b| !(0x20..0x7F).contains(&b)) {
                return None;
            }
            let name = String::from_utf8_lossy(&raw).trim().to_string();
            if name.is_empty() {
                continue;
            }
            match &found {
                Some(prev) if *prev != name => return None,
                Some(_) => {}
                None => found = Some(name),
            }
        }
    }
    found
}

/// Read connected displays from a DRM sysfs root (normally
/// `/sys/class/drm`). Read-only and best-effort: unreadable entries
/// are skipped, never an error, so the settings page still opens on
/// odd hardware. Taking the root as a parameter keeps it testable.
pub fn read_drm_monitors(drm_root: &Path) -> Vec<MonitorInfo> {
    let mut monitors = Vec::new();
    let Ok(entries) = std::fs::read_dir(drm_root) else {
        return monitors;
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
    paths.sort();
    for path in paths {
        let Some(entry) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(connector) = connector_name_from_sysfs(entry) else {
            continue;
        };
        let status = std::fs::read_to_string(path.join("status")).unwrap_or_default();
        let connected = status.trim() == "connected";
        let modes = std::fs::read_to_string(path.join("modes"))
            .map(|t| parse_drm_modes(&t))
            .unwrap_or_default();
        let edid = std::fs::read(path.join("edid")).unwrap_or_default();
        monitors.push(MonitorInfo {
            id: MonitorId::new(&connector),
            connector: ConnectorKind::from_connector_name(&connector),
            connected,
            display_name: edid_monitor_name(&edid),
            manufacturer: edid_manufacturer(&edid),
            modes,
            diagonal_inches: None, // not in sysfs; EDID size parsing is future work
        });
    }
    monitors
}

/// Convenience wrapper for the real Linux location. On other
/// platforms this simply finds nothing (path does not exist).
pub fn read_system_monitors() -> Vec<MonitorInfo> {
    read_drm_monitors(Path::new("/sys/class/drm"))
}

/// One backlight device reading.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BacklightReading {
    pub device: String,
    pub brightness: u32,
    pub max_brightness: u32,
}

impl BacklightReading {
    pub fn percent(&self) -> u8 {
        if self.max_brightness == 0 {
            0
        } else {
            ((u64::from(self.brightness) * 100) / u64::from(self.max_brightness)).min(100) as u8
        }
    }
}

/// Read `/sys/class/backlight/*` (root parameterised for tests).
/// Read-only; writing brightness needs permissions and is a backend
/// job, not done here.
pub fn read_backlights(root: &Path) -> Vec<BacklightReading> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(root) else {
        return out;
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
    paths.sort();
    for path in paths {
        let read_num = |name: &str| -> Option<u32> {
            std::fs::read_to_string(path.join(name))
                .ok()?
                .trim()
                .parse()
                .ok()
        };
        if let (Some(brightness), Some(max_brightness)) =
            (read_num("brightness"), read_num("max_brightness"))
        {
            out.push(BacklightReading {
                device: path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("backlight")
                    .to_string(),
                brightness,
                max_brightness,
            });
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Semantic agent actions, permissions, audit
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AgentPermission {
    ReadDisplay,
    ModifyDisplay,
    ModifyArrangement,
    ModifyColor,
}

impl AgentPermission {
    pub fn label(self) -> &'static str {
        match self {
            AgentPermission::ReadDisplay => "read display settings",
            AgentPermission::ModifyDisplay => "change display settings",
            AgentPermission::ModifyArrangement => "change display arrangement",
            AgentPermission::ModifyColor => "change display color/HDR",
        }
    }
}

/// Typed, semantic actions an agent may request. Each maps to one
/// user-visible change; there is deliberately no "run shell command"
/// or raw-config escape hatch.
#[derive(Clone, PartialEq, Debug)]
pub enum DisplayAction {
    SetResolution {
        monitor: MonitorId,
        resolution: Resolution,
    },
    SetRefreshRate {
        monitor: MonitorId,
        refresh: RefreshRate,
    },
    SetScale {
        monitor: MonitorId,
        scale: Scale,
    },
    SetOrientation {
        monitor: MonitorId,
        orientation: Orientation,
    },
    SetEnabled {
        monitor: MonitorId,
        enabled: bool,
    },
    SetPrimary {
        monitor: MonitorId,
    },
    SetPosition {
        monitor: MonitorId,
        x: i32,
        y: i32,
    },
    SetArrangement {
        mode: ArrangementMode,
    },
    SetBrightness {
        monitor: MonitorId,
        percent: Option<u8>,
    },
    SetNightLight {
        night_light: NightLight,
    },
    SetHdrMode {
        monitor: MonitorId,
        mode: HdrMode,
    },
    SetColorSpace {
        monitor: MonitorId,
        space: ColorSpace,
        icc_profile: Option<String>,
    },
    SetVariableRefresh {
        monitor: MonitorId,
        mode: VrrMode,
    },
    SetSleepTimeout {
        minutes: u16,
    },
    /// Flash numbers on each display so the user can identify them.
    /// No model change; the backend performs it.
    IdentifyDisplays,
}

impl DisplayAction {
    pub fn required_permission(&self) -> AgentPermission {
        use DisplayAction::*;
        match self {
            IdentifyDisplays => AgentPermission::ReadDisplay,
            SetPrimary { .. } | SetPosition { .. } | SetArrangement { .. } => {
                AgentPermission::ModifyArrangement
            }
            SetHdrMode { .. } | SetColorSpace { .. } | SetNightLight { .. } => {
                AgentPermission::ModifyColor
            }
            _ => AgentPermission::ModifyDisplay,
        }
    }
    /// Changes that can leave the user staring at a blank/wrong
    /// screen deserve a confirmation + auto-revert timer in the UI.
    pub fn requires_confirmation(&self) -> bool {
        matches!(
            self,
            DisplayAction::SetResolution { .. }
                | DisplayAction::SetRefreshRate { .. }
                | DisplayAction::SetOrientation { .. }
                | DisplayAction::SetEnabled { enabled: false, .. }
                | DisplayAction::SetArrangement { .. }
        )
    }
    pub fn describe(&self) -> String {
        use DisplayAction::*;
        match self {
            SetResolution {
                monitor,
                resolution,
            } => format!("Set {monitor} resolution to {resolution}"),
            SetRefreshRate { monitor, refresh } => {
                format!("Set {monitor} refresh rate to {}", refresh.label())
            }
            SetScale { monitor, scale } => {
                format!("Set {monitor} scale to {}%", scale.percent)
            }
            SetOrientation {
                monitor,
                orientation,
            } => format!("Set {monitor} orientation to {}", orientation.label()),
            SetEnabled { monitor, enabled } => {
                format!(
                    "{} display {monitor}",
                    if *enabled { "Enable" } else { "Disable" }
                )
            }
            SetPrimary { monitor } => format!("Make {monitor} the primary display"),
            SetPosition { monitor, x, y } => format!("Move {monitor} to ({x}, {y})"),
            SetArrangement { mode } => format!("Set arrangement: {}", mode.label()),
            SetBrightness { monitor, percent } => match percent {
                Some(p) => format!("Set {monitor} brightness to {p}%"),
                None => format!("Stop controlling {monitor} brightness"),
            },
            SetNightLight { night_light } => {
                if night_light.enabled {
                    format!("Turn night light on ({}K)", night_light.temperature_k)
                } else {
                    "Turn night light off".to_string()
                }
            }
            SetHdrMode { monitor, mode } => {
                format!("Set {monitor} HDR to {}", mode.label())
            }
            SetColorSpace { monitor, space, .. } => {
                format!("Set {monitor} color space to {}", space.label())
            }
            SetVariableRefresh { monitor, mode } => {
                format!("Set {monitor} variable refresh to {}", mode.name())
            }
            SetSleepTimeout { minutes } => {
                if *minutes == 0 {
                    "Never turn displays off automatically".to_string()
                } else {
                    format!("Turn displays off after {minutes} idle minutes")
                }
            }
            IdentifyDisplays => "Identify displays".to_string(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AuditOutcome {
    /// Model updated; a backend still has to apply it for real.
    ModelOnly,
    /// Backend confirmed the change on hardware.
    AppliedByBackend,
    /// Rejected (validation or permission); nothing changed.
    Rejected,
}

/// One audit-log entry. The caller supplies the timestamp and actor
/// so this module stays pure and deterministic in tests.
#[derive(Clone, PartialEq, Debug)]
pub struct AuditEntry {
    pub timestamp_unix: u64,
    pub actor: String,
    pub action: String,
    pub permission: AgentPermission,
    pub outcome: AuditOutcome,
    pub detail: Option<String>,
}

impl AuditEntry {
    pub fn to_log_line(&self) -> String {
        format!(
            "{} actor={} permission={:?} outcome={:?} action={:?}{}",
            self.timestamp_unix,
            self.actor,
            self.permission,
            self.outcome,
            self.action,
            match &self.detail {
                Some(d) => format!(" detail={d:?}"),
                None => String::new(),
            }
        )
    }
}

/// Apply one agent action to the model: check permission, mutate a
/// copy, validate the result, and only then commit. On any error the
/// original settings are untouched. Returns the audit entry to log.
pub fn apply_action(
    settings: &mut DisplaySettings,
    infos: &[MonitorInfo],
    action: &DisplayAction,
    granted: &[AgentPermission],
    actor: &str,
    timestamp_unix: u64,
) -> Result<AuditEntry, DisplayError> {
    let permission = action.required_permission();
    if !granted.contains(&permission) {
        return Err(DisplayError::PermissionDenied(permission));
    }
    let mut next = settings.clone();
    use DisplayAction::*;
    fn need<'a>(
        next: &'a mut DisplaySettings,
        id: &MonitorId,
    ) -> Result<&'a mut MonitorSettings, DisplayError> {
        next.monitor_mut(id)
            .ok_or_else(|| DisplayError::UnknownMonitor(id.clone()))
    }
    match action {
        SetResolution {
            monitor,
            resolution,
        } => need(&mut next, monitor)?.mode.resolution = *resolution,
        SetRefreshRate { monitor, refresh } => need(&mut next, monitor)?.mode.refresh = *refresh,
        SetScale { monitor, scale } => need(&mut next, monitor)?.scale = *scale,
        SetOrientation {
            monitor,
            orientation,
        } => need(&mut next, monitor)?.orientation = *orientation,
        SetEnabled { monitor, enabled } => need(&mut next, monitor)?.enabled = *enabled,
        SetPrimary { monitor } => {
            if next.monitor(monitor).is_none() {
                return Err(DisplayError::UnknownMonitor(monitor.clone()));
            }
            for m in &mut next.monitors {
                m.primary = &m.id == monitor;
            }
        }
        SetPosition { monitor, x, y } => {
            let m = need(&mut next, monitor)?;
            m.position_x = *x;
            m.position_y = *y;
        }
        SetArrangement { mode } => next.arrangement = *mode,
        SetBrightness { monitor, percent } => need(&mut next, monitor)?.brightness_pct = *percent,
        SetNightLight { night_light } => next.night_light = *night_light,
        SetHdrMode { monitor, mode } => need(&mut next, monitor)?.hdr.mode = *mode,
        SetColorSpace {
            monitor,
            space,
            icc_profile,
        } => {
            let m = need(&mut next, monitor)?;
            m.color.space = *space;
            m.color.icc_profile = icc_profile.clone();
        }
        SetVariableRefresh { monitor, mode } => {
            need(&mut next, monitor)?.advanced.variable_refresh = *mode
        }
        SetSleepTimeout { minutes } => next.sleep_after_minutes = *minutes,
        IdentifyDisplays => {}
    }
    next.validate(infos)?;
    *settings = next;
    Ok(AuditEntry {
        timestamp_unix,
        actor: actor.to_string(),
        action: action.describe(),
        permission,
        outcome: AuditOutcome::ModelOnly,
        detail: Some("model updated; platform backend must apply and confirm".to_string()),
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------
// Backend executor: display apply (Linux xrandr/wlr-randr, Windows
// ChangeDisplaySettingsEx + registry scale + WMI brightness, macOS
// displayplacer/brightness bridges when installed)
// ---------------------------------------------------------------------
//
// Same contract as the other Settings executors: allowlisted argv,
// validated values only (the Windows PowerShell template is a
// compile-time constant; only clamped integers are interpolated),
// read-back where the tool reports state, honest refusal for what
// has no stock command (Windows/macOS Night Light/HDR, macOS mode
// without displayplacer). Nothing here needs admin.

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

pub const DISPLAY_BACKEND_PROGRAMS: &[&str] = &[
    "xrandr",
    "wlr-randr",
    "powershell",
    "reg",
    "displayplacer",
    "brightness",
    "gsettings",
];

type Runner<'a> = &'a dyn crate::settings_backends::CommandRunner;

fn run_argv(
    runner: Runner<'_>,
    attempted: &mut Vec<Vec<String>>,
    argv: &[&str],
) -> Result<crate::settings_backends::CommandOutput, String> {
    debug_assert!(DISPLAY_BACKEND_PROGRAMS.contains(&argv[0]));
    let owned: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
    attempted.push(owned.clone());
    runner.run(&owned)
}

fn last_line(text: &str) -> String {
    text.trim()
        .lines()
        .last()
        .unwrap_or("no output")
        .trim()
        .to_string()
}

fn valid_output_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Current mode for one output from `xrandr --query` text: the
/// mode line carrying `*`. Returns (resolution, refresh Hz).
pub fn parse_xrandr_current(text: &str, output: &str) -> Option<(Resolution, u32)> {
    // Exactly one section for the output and exactly one
    // current (`*`) rate in it, spelled as a plain decimal
    // in range: NaN/inf/signed/scientific rates and duplicate
    // sections are ambiguous, not a current mode.
    let mut in_output = false;
    let mut seen_output = false;
    let mut found: Option<(Resolution, u32)> = None;
    for line in text.lines().take(8192) {
        if !line.starts_with(char::is_whitespace) {
            let is_output = line.split_whitespace().next() == Some(output);
            if is_output {
                if seen_output {
                    return None;
                }
                seen_output = true;
            }
            in_output = is_output;
            continue;
        }
        if in_output && line.contains('*') {
            if found.is_some() {
                return None;
            }
            let mut parts = line.split_whitespace();
            let res = Resolution::parse(parts.next()?)?;
            let mut rates = parts.filter(|t| t.contains('*'));
            let rate = rates.next()?;
            if rates.next().is_some() {
                return None;
            }
            let rate = rate.strip_suffix('+').unwrap_or(rate);
            let num = rate.strip_suffix('*')?;
            let (whole, frac) = num.split_once('.')?;
            if whole.is_empty()
                || !whole.bytes().all(|b| b.is_ascii_digit())
                || (whole.len() > 1 && whole.starts_with('0'))
                || frac.len() != 2
                || !frac.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            let hz: f64 = num.parse().ok()?;
            if !(10.0..=1000.0).contains(&hz) {
                return None;
            }
            found = Some((res, hz.round() as u32));
        }
    }
    found
}

/// First persistent screen id + its resolution from
/// `displayplacer list` text.
pub fn parse_displayplacer_list(text: &str) -> Option<(String, Option<Resolution>)> {
    let mut id: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("Persistent screen id:") {
            if id.is_none() {
                id = Some(rest.trim().to_string());
            }
        } else if id.is_some() {
            if let Some(rest) = line.strip_prefix("Resolution:") {
                return Some((id?, Resolution::parse(rest.trim())));
            }
        }
    }
    id.map(|i| (i, None))
}

/// Fixed Windows mode-set template. Only validated integers are
/// interpolated (width, height, Hz, orientation 0-3); the script
/// prints `CRABBY_MODE <code> <w>x<h>@<hz> <orient>` after
/// re-reading the current mode with EnumDisplaySettings.
pub fn windows_mode_script(width: u32, height: u32, hz: u32, orientation: u32) -> String {
    format!(
        r#"Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class CrabbyDisplay {{
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Ansi)]
  public struct DEVMODE {{
    [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string dmDeviceName;
    public short dmSpecVersion; public short dmDriverVersion; public short dmSize;
    public short dmDriverExtra; public int dmFields;
    public int dmPositionX; public int dmPositionY; public int dmDisplayOrientation;
    public int dmDisplayFixedOutput; public short dmColor; public short dmDuplex;
    public short dmYResolution; public short dmTTOption; public short dmCollate;
    [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string dmFormName;
    public short dmLogPixels; public int dmBitsPerPel; public int dmPelsWidth;
    public int dmPelsHeight; public int dmDisplayFlags; public int dmDisplayFrequency;
    public int dmICMMethod; public int dmICMIntent; public int dmMediaType;
    public int dmDitherType; public int dmReserved1; public int dmReserved2;
    public int dmPanningWidth; public int dmPanningHeight;
  }}
  [DllImport("user32.dll", CharSet = CharSet.Ansi)]
  public static extern int ChangeDisplaySettingsEx(string device, ref DEVMODE mode, IntPtr hwnd, int flags, IntPtr param);
  [DllImport("user32.dll", CharSet = CharSet.Ansi)]
  public static extern bool EnumDisplaySettings(string device, int modeNum, ref DEVMODE mode);
}}
'@
$dm = New-Object CrabbyDisplay+DEVMODE
$dm.dmSize = [System.Runtime.InteropServices.Marshal]::SizeOf($dm)
$dm.dmPelsWidth = {width}; $dm.dmPelsHeight = {height}
$dm.dmDisplayFrequency = {hz}; $dm.dmDisplayOrientation = {orientation}
$dm.dmFields = 0x80000 -bor 0x100000 -bor 0x400000 -bor 0x80
$code = [CrabbyDisplay]::ChangeDisplaySettingsEx($null, [ref]$dm, [IntPtr]::Zero, 1, [IntPtr]::Zero)
$cur = New-Object CrabbyDisplay+DEVMODE
$cur.dmSize = [System.Runtime.InteropServices.Marshal]::SizeOf($cur)
[void][CrabbyDisplay]::EnumDisplaySettings($null, -1, [ref]$cur)
Write-Output ("CRABBY_MODE " + $code + " " + $cur.dmPelsWidth + "x" + $cur.dmPelsHeight + "@" + $cur.dmDisplayFrequency + " " + $cur.dmDisplayOrientation)"#
    )
}

/// Parse the template's `CRABBY_MODE` line:
/// (result code, width, height, Hz, orientation).
pub fn parse_windows_mode_result(text: &str) -> Option<(i32, u32, u32, u32, u32)> {
    // Exactly one marker line, exact field count, canonical
    // integers, Hz/orientation in the ranges the script can
    // legitimately report.
    let mut lines = text
        .lines()
        .filter(|l| l.trim_start().starts_with("CRABBY_MODE"));
    let line = lines.next()?;
    if lines.next().is_some() {
        return None;
    }
    let canonical = |v: &str| {
        let digits = v.strip_prefix('-').unwrap_or(v);
        !digits.is_empty()
            && digits.bytes().all(|b| b.is_ascii_digit())
            && !(digits.len() > 1 && digits.starts_with('0'))
            && v != "-0"
    };
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() != 4 || parts[0] != "CRABBY_MODE" || !canonical(parts[1]) {
        return None;
    }
    let code: i32 = parts[1].parse().ok()?;
    let (res, hz) = parts[2].split_once('@')?;
    let res = Resolution::parse(res)?;
    if !canonical(hz) || !canonical(parts[3]) {
        return None;
    }
    let hz: u32 = hz.parse().ok()?;
    let orientation: u32 = parts[3].parse().ok()?;
    if !(10..=1000).contains(&hz) || orientation > 3 {
        return None;
    }
    Some((code, res.width, res.height, hz, orientation))
}

fn powershell_argv(script: &str) -> Vec<String> {
    vec![
        "powershell".into(),
        "-NoProfile".into(),
        "-NonInteractive".into(),
        "-Command".into(),
        script.to_string(),
    ]
}

/// Apply resolution/refresh/orientation for one monitor.
pub fn apply_display_mode_with(
    runner: Runner<'_>,
    platform: Platform,
    monitor: &MonitorSettings,
) -> ExecOutcome {
    let mut attempted = Vec::new();
    let res = monitor.mode.resolution;
    let hz = (monitor.mode.refresh.hz().round() as u32).clamp(10, 1000);
    if !res.is_valid() || !monitor.mode.refresh.is_valid() {
        return ExecOutcome::new(
            ExecStatus::Refused,
            format!(
                "invalid display mode {} at {}; nothing applied",
                res,
                monitor.mode.refresh.label()
            ),
            attempted,
        );
    }
    match platform {
        Platform::Linux => {
            let output = monitor.id.0.as_str();
            if !valid_output_name(output) {
                return ExecOutcome::new(
                    ExecStatus::Refused,
                    "display output name has an unsafe shape; nothing applied".into(),
                    attempted,
                );
            }
            let mode = format!("{res}");
            let rate = hz.to_string();
            let rotate = match monitor.orientation {
                Orientation::Landscape => "normal",
                Orientation::Portrait => "left",
                Orientation::LandscapeFlipped => "inverted",
                Orientation::PortraitFlipped => "right",
            };
            let transform = match monitor.orientation {
                Orientation::Landscape => "normal",
                Orientation::Portrait => "90",
                Orientation::LandscapeFlipped => "180",
                Orientation::PortraitFlipped => "270",
            };
            let mode_hz = format!("{res}@{hz}");
            let chain: Vec<Vec<&str>> = vec![
                vec![
                    "xrandr", "--output", output, "--mode", &mode, "--rate", &rate, "--rotate",
                    rotate,
                ],
                vec![
                    "wlr-randr",
                    "--output",
                    output,
                    "--mode",
                    &mode_hz,
                    "--transform",
                    transform,
                ],
            ];
            let mut last = String::new();
            for argv in chain {
                match run_argv(runner, &mut attempted, &argv) {
                    Ok(out) if out.success => {
                        // Read back through xrandr when it answers.
                        if argv[0] == "xrandr" {
                            if let Ok(q) = run_argv(runner, &mut attempted, &["xrandr", "--query"])
                            {
                                if q.success {
                                    match parse_xrandr_current(&q.stdout, output) {
                                        Some((got, got_hz))
                                            if got == monitor.orientation.apply(res)
                                                && got_hz.abs_diff(hz) <= 1 => {}
                                        Some((got, got_hz)) => {
                                            return ExecOutcome::new(
                                                ExecStatus::Failed,
                                                format!(
                                                    "xrandr read-back mismatch on {output}: wanted {res}@{hz}, got {got}@{got_hz}"
                                                ),
                                                attempted,
                                            )
                                        }
                                        None => {}
                                    }
                                }
                            }
                        }
                        return ExecOutcome::new(
                            ExecStatus::Applied,
                            format!(
                                "Display {output} set to {res} at {hz} Hz ({}) via {}",
                                monitor.orientation.label(),
                                argv[0]
                            ),
                            attempted,
                        );
                    }
                    Ok(out) => last = last_line(&out.stderr),
                    Err(e) => last = e,
                }
            }
            ExecOutcome::new(
                ExecStatus::Unavailable,
                format!(
                    "no display backend answered ({last}); on GNOME Wayland mode setting belongs to the compositor"
                ),
                attempted,
            )
        }
        Platform::Windows => {
            let orient = match monitor.orientation {
                Orientation::Landscape => 0,
                Orientation::Portrait => 1,
                Orientation::LandscapeFlipped => 2,
                Orientation::PortraitFlipped => 3,
            };
            let shown = monitor.orientation.apply(res);
            let script = windows_mode_script(shown.width, shown.height, hz, orient);
            let argv = powershell_argv(&script);
            let refs: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
            match run_argv(runner, &mut attempted, &refs) {
                Ok(out) if out.success => match parse_windows_mode_result(&out.stdout) {
                    Some((0, w, h, got_hz, got_orient))
                        if w == shown.width
                            && h == shown.height
                            && got_hz.abs_diff(hz) <= 1
                            && got_orient == orient =>
                    {
                        ExecOutcome::new(
                            ExecStatus::Applied,
                            format!(
                                "Windows display set to {shown} at {hz} Hz ({}) via ChangeDisplaySettingsEx (read back)",
                                monitor.orientation.label()
                            ),
                            attempted,
                        )
                    }
                    Some((1, ..)) => ExecOutcome::new(
                        ExecStatus::Failed,
                        "Windows accepted the mode but requires a restart to apply it (DISP_CHANGE_RESTART)".into(),
                        attempted,
                    ),
                    Some((code, w, h, got_hz, _)) => ExecOutcome::new(
                        ExecStatus::Failed,
                        format!(
                            "ChangeDisplaySettingsEx returned {code}; current mode is {w}x{h}@{got_hz}, wanted {shown}@{hz}"
                        ),
                        attempted,
                    ),
                    None => ExecOutcome::new(
                        ExecStatus::Failed,
                        format!(
                            "Windows mode script gave no CRABBY_MODE result: {}",
                            last_line(&out.stdout)
                        ),
                        attempted,
                    ),
                },
                Ok(out) => ExecOutcome::new(
                    ExecStatus::Failed,
                    format!("PowerShell display script failed: {}", last_line(&out.stderr)),
                    attempted,
                ),
                Err(e) => ExecOutcome::new(
                    ExecStatus::Unavailable,
                    format!("powershell unavailable: {e}; display mode unchanged"),
                    attempted,
                ),
            }
        }
        Platform::MacOs => {
            // No stock CLI sets a mode; displayplacer (user-installed)
            // is the real bridge, probed by running it.
            let list = run_argv(runner, &mut attempted, &["displayplacer", "list"]);
            let (id, _) = match list {
                Ok(out) if out.success => match parse_displayplacer_list(&out.stdout) {
                    Some(pair) => pair,
                    None => {
                        return ExecOutcome::new(
                            ExecStatus::Failed,
                            "displayplacer list named no persistent screen id".into(),
                            attempted,
                        )
                    }
                },
                Ok(out) => {
                    return ExecOutcome::new(
                        ExecStatus::Failed,
                        format!("displayplacer list failed: {}", last_line(&out.stderr)),
                        attempted,
                    )
                }
                Err(_) => {
                    return ExecOutcome::new(
                        ExecStatus::Unavailable,
                        "macOS has no stock display-mode command and displayplacer is not installed; mode stored only".into(),
                        attempted,
                    )
                }
            };
            if !valid_output_name(&id) && !id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
                return ExecOutcome::new(
                    ExecStatus::Refused,
                    "displayplacer screen id has an unsafe shape; nothing applied".into(),
                    attempted,
                );
            }
            let degree = monitor.orientation.degrees();
            let spec = format!(
                "id:{id} res:{}x{} hz:{hz} scaling:off origin:(0,0) degree:{degree}",
                res.width, res.height
            );
            match run_argv(runner, &mut attempted, &["displayplacer", &spec]) {
                Ok(out) if out.success => {
                    let back = run_argv(runner, &mut attempted, &["displayplacer", "list"])
                        .ok()
                        .filter(|o| o.success)
                        .and_then(|o| parse_displayplacer_list(&o.stdout))
                        .and_then(|(_, r)| r);
                    if back == Some(monitor.orientation.apply(res)) || back == Some(res) {
                        ExecOutcome::new(
                            ExecStatus::Applied,
                            format!("macOS display set to {res} at {hz} Hz via displayplacer (read back)"),
                            attempted,
                        )
                    } else {
                        ExecOutcome::new(
                            ExecStatus::Failed,
                            format!(
                                "displayplacer read-back mismatch: wanted {res}, got {}",
                                back.map(|r| r.to_string())
                                    .unwrap_or_else(|| "no answer".into())
                            ),
                            attempted,
                        )
                    }
                }
                Ok(out) => ExecOutcome::new(
                    ExecStatus::Failed,
                    format!("displayplacer failed: {}", last_line(&out.stderr)),
                    attempted,
                ),
                Err(e) => ExecOutcome::new(
                    ExecStatus::Unavailable,
                    format!("displayplacer unavailable: {e}; display mode unchanged"),
                    attempted,
                ),
            }
        }
        Platform::Other => ExecOutcome::new(
            ExecStatus::Refused,
            "no display backend for this platform".into(),
            attempted,
        ),
    }
}

/// Apply UI scale. Windows: LogPixels registry (next sign-in, said
/// plainly). Linux/macOS: no stock per-user command that covers
/// the session honestly, so refuse instead of half-applying.
pub fn apply_display_scale_with(
    runner: Runner<'_>,
    platform: Platform,
    scale: Scale,
) -> ExecOutcome {
    let mut attempted = Vec::new();
    if !scale.is_valid() {
        return ExecOutcome::new(
            ExecStatus::Refused,
            format!("invalid display scale {}%", scale.percent),
            attempted,
        );
    }
    match platform {
        Platform::Windows => {
            let log_pixels = (96 * u32::from(scale.percent) / 100).to_string();
            for (name, value) in [("LogPixels", log_pixels.as_str()), ("Win8DpiScaling", "1")] {
                match run_argv(
                    runner,
                    &mut attempted,
                    &[
                        "reg",
                        "add",
                        r"HKCU\Control Panel\Desktop",
                        "/v",
                        name,
                        "/t",
                        "REG_DWORD",
                        "/d",
                        value,
                        "/f",
                    ],
                ) {
                    Ok(out) if out.success => {}
                    Ok(out) => {
                        return ExecOutcome::new(
                            ExecStatus::Failed,
                            format!("reg add {name} failed: {}", last_line(&out.stderr)),
                            attempted,
                        )
                    }
                    Err(e) => {
                        return ExecOutcome::new(
                            ExecStatus::Unavailable,
                            format!("reg unavailable: {e}; display scale unchanged"),
                            attempted,
                        )
                    }
                }
            }
            ExecOutcome::new(
                ExecStatus::Applied,
                format!(
                    "Windows display scale {}% written (LogPixels {log_pixels}); takes effect at next sign-in",
                    scale.percent
                ),
                attempted,
            )
        }
        Platform::Linux => ExecOutcome::new(
            ExecStatus::Refused,
            "Linux session scale belongs to the compositor (no stock cross-desktop command); Crabby chrome scales itself".into(),
            attempted,
        ),
        Platform::MacOs => ExecOutcome::new(
            ExecStatus::Refused,
            "macOS scaled resolutions need displayplacer scaling modes per panel; not guessed here".into(),
            attempted,
        ),
        Platform::Other => ExecOutcome::new(
            ExecStatus::Refused,
            "no display backend for this platform".into(),
            attempted,
        ),
    }
}

/// Apply brightness: Windows WMI, macOS `brightness` bridge when
/// installed, Linux sysfs stays with settings_backends (refused
/// here so there is exactly one Linux brightness writer).
pub fn apply_display_brightness_with(
    runner: Runner<'_>,
    platform: Platform,
    pct: u8,
) -> ExecOutcome {
    let mut attempted = Vec::new();
    let pct = pct.min(100);
    match platform {
        Platform::Windows => {
            let script = format!(
                "(Get-WmiObject -Namespace root/WMI -Class WmiMonitorBrightnessMethods).WmiSetBrightness(1,{pct}); \
                 (Get-WmiObject -Namespace root/WMI -Class WmiMonitorBrightness).CurrentBrightness"
            );
            let argv = powershell_argv(&script);
            let refs: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
            match run_argv(runner, &mut attempted, &refs) {
                Ok(out) if out.success => {
                    let back: Option<u8> = out
                        .stdout
                        .split_whitespace()
                        .last()
                        .and_then(|t| t.parse().ok());
                    if back == Some(pct) {
                        ExecOutcome::new(
                            ExecStatus::Applied,
                            format!("Windows brightness set to {pct}% via WMI (read back)"),
                            attempted,
                        )
                    } else {
                        ExecOutcome::new(
                            ExecStatus::Failed,
                            format!(
                                "WMI brightness read-back mismatch: wanted {pct}%, got {}",
                                back.map(|b| b.to_string()).unwrap_or_else(|| "no answer".into())
                            ),
                            attempted,
                        )
                    }
                }
                Ok(out) => ExecOutcome::new(
                    ExecStatus::Failed,
                    format!("WMI brightness failed: {}", last_line(&out.stderr)),
                    attempted,
                ),
                Err(e) => ExecOutcome::new(
                    ExecStatus::Unavailable,
                    format!("powershell unavailable: {e}; brightness unchanged"),
                    attempted,
                ),
            }
        }
        Platform::MacOs => {
            let level = format!("{:.2}", f32::from(pct) / 100.0);
            match run_argv(runner, &mut attempted, &["brightness", &level]) {
                Ok(out) if out.success => ExecOutcome::new(
                    ExecStatus::Applied,
                    format!("macOS brightness set to {pct}% via the brightness tool"),
                    attempted,
                ),
                Ok(out) => ExecOutcome::new(
                    ExecStatus::Failed,
                    format!("brightness tool failed: {}", last_line(&out.stderr)),
                    attempted,
                ),
                Err(_) => ExecOutcome::new(
                    ExecStatus::Unavailable,
                    "macOS has no stock exact-brightness command and the brightness tool is not installed; preference stored only".into(),
                    attempted,
                ),
            }
        }
        Platform::Linux => ExecOutcome::new(
            ExecStatus::Refused,
            "Linux brightness is applied by the sysfs backend in settings_backends, not duplicated here".into(),
            attempted,
        ),
        Platform::Other => ExecOutcome::new(
            ExecStatus::Refused,
            "no display backend for this platform".into(),
            attempted,
        ),
    }
}

/// GNOME night-light gsettings legs (schema
/// org.gnome.settings-daemon.plugins.color): temperature is
/// clamped to the schema range 1700..=4700 K, schedule maps to
/// schedule-automatic / schedule-from / schedule-to (hours).
/// Returns (key, value) pairs in apply order, enabled last.
pub fn night_light_gsettings(night_light: &NightLight) -> Vec<(&'static str, String)> {
    let temp = night_light.temperature_k.clamp(1700, 4700);
    let mut legs = vec![("night-light-temperature", format!("uint32 {temp}"))];
    match night_light.schedule {
        NightLightSchedule::Manual => {
            legs.push(("night-light-schedule-automatic", "false".into()));
        }
        NightLightSchedule::SunsetToSunrise => {
            legs.push(("night-light-schedule-automatic", "true".into()));
        }
        NightLightSchedule::Custom { start, end } => {
            legs.push(("night-light-schedule-automatic", "false".into()));
            legs.push((
                "night-light-schedule-from",
                format!("{:.4}", f64::from(start.min(1439)) / 60.0),
            ));
            legs.push((
                "night-light-schedule-to",
                format!("{:.4}", f64::from(end.min(1439)) / 60.0),
            ));
        }
    }
    legs.push((
        "night-light-enabled",
        if night_light.enabled { "true" } else { "false" }.into(),
    ));
    legs
}

/// Night light: real on Linux via GNOME gsettings (the same
/// host-leg pattern as fractional scaling); no documented stock
/// command on Windows/macOS, refused with the reason there.
pub fn apply_night_light_with(
    runner: Runner<'_>,
    platform: Platform,
    night_light: &NightLight,
) -> ExecOutcome {
    match platform {
        Platform::Linux => {
            let mut attempted = Vec::new();
            let mut failures = Vec::new();
            for (key, value) in night_light_gsettings(night_light) {
                match run_argv(
                    runner,
                    &mut attempted,
                    &[
                        "gsettings",
                        "set",
                        "org.gnome.settings-daemon.plugins.color",
                        key,
                        &value,
                    ],
                ) {
                    Ok(out) if out.success => {}
                    Ok(out) => failures.push(format!("{key}: {}", last_line(&out.stderr))),
                    Err(e) => failures.push(format!("{key}: {e}")),
                }
            }
            if failures.is_empty() {
                ExecOutcome::new(
                    ExecStatus::Applied,
                    format!(
                        "Night light {} via GNOME gsettings ({} K)",
                        if night_light.enabled { "on" } else { "off" },
                        night_light.temperature_k.clamp(1700, 4700)
                    ),
                    attempted,
                )
            } else {
                ExecOutcome::new(
                    ExecStatus::Failed,
                    format!(
                        "Night light partially applied; failed legs: {}",
                        failures.join("; ")
                    ),
                    attempted,
                )
            }
        }
        Platform::Windows => ExecOutcome::new(
            ExecStatus::Refused,
            "Windows Night Light has no documented stock command; preference stored".into(),
            Vec::new(),
        ),
        Platform::MacOs => ExecOutcome::new(
            ExecStatus::Refused,
            "macOS Night Shift has no stock command; preference stored".into(),
            Vec::new(),
        ),
        Platform::Other => ExecOutcome::new(
            ExecStatus::Refused,
            "no display backend for this platform".into(),
            Vec::new(),
        ),
    }
}

/// Apply the primary monitor's mode (+ scale/brightness legs).
/// Partial success is named per leg, never rounded up.
pub fn apply_display_with(
    runner: Runner<'_>,
    platform: Platform,
    settings: &DisplaySettings,
) -> ExecOutcome {
    let Some(monitor) = settings.primary().or_else(|| settings.monitors.first()) else {
        return ExecOutcome::new(
            ExecStatus::Unavailable,
            "no display configured; nothing applied".into(),
            Vec::new(),
        );
    };
    let mut legs = vec![("mode", apply_display_mode_with(runner, platform, monitor))];
    legs.push((
        "scale",
        apply_display_scale_with(runner, platform, monitor.scale),
    ));
    if let Some(pct) = monitor.brightness_pct {
        legs.push((
            "brightness",
            apply_display_brightness_with(runner, platform, pct),
        ));
    }
    let applied = legs.iter().filter(|(_, o)| o.applied()).count();
    let attempted: Vec<Vec<String>> = legs.iter().flat_map(|(_, o)| o.attempted.clone()).collect();
    let detail = legs
        .iter()
        .map(|(name, o)| format!("{name}: {}", o.message))
        .collect::<Vec<_>>()
        .join("; ");
    let status = if applied == legs.len() {
        ExecStatus::Applied
    } else if applied == 0 {
        ExecStatus::Unavailable
    } else {
        ExecStatus::Failed
    };
    ExecOutcome::new(
        status,
        format!("Display {applied}/{} applied — {detail}", legs.len()),
        attempted,
    )
}

// ---------------------------------------------------------------------
// Host executor round 2: Display settings remainder -> host
// ---------------------------------------------------------------------
// Mode/scale/brightness already have executors; night light's
// Linux gsettings legs run here (its standalone executor is the
// same legs). This
// covers orientation, arrangement, fractional scaling, display
// sleep/lock, and names the HDR/VRR/color legs that have no stock
// writer. Linux: xrandr rotate/same-as/right-of with validated
// connector names, GNOME mutter fractional-scaling experimental
// feature, session idle-delay + screensaver lock. Windows/macOS:
// orientation/arrangement need display-config APIs with no stock
// command, so they are refused; sleep/lock use the documented
// user values. Monitor positions beyond mirror/extend ordering,
// ICC assignment, gamma/temperature, HDR peak and VRR are refused.

use crate::settings_backends::{valid_host_token, CommandRunner, HostApply, HostOutcome};
use crate::settings_personalization::OsKind;

fn xrandr_rotate(orientation: Orientation) -> &'static str {
    match orientation {
        Orientation::Landscape => "normal",
        Orientation::Portrait => "left",
        Orientation::LandscapeFlipped => "inverted",
        Orientation::PortraitFlipped => "right",
    }
}

pub fn apply_display_extras_host_with(
    runner: &dyn CommandRunner,
    os: OsKind,
    s: &DisplaySettings,
) -> HostOutcome {
    let mut a = HostApply::new();
    match os {
        OsKind::Linux => {
            let primary = s.primary().or_else(|| s.monitors.first());
            for m in &s.monitors {
                if valid_host_token(&m.id.0) {
                    a.command(
                        runner,
                        &format!("orientation {}", m.id.0),
                        &[
                            "xrandr",
                            "--output",
                            &m.id.0,
                            "--rotate",
                            xrandr_rotate(m.orientation),
                        ],
                    );
                    if !m.enabled {
                        a.command(
                            runner,
                            &format!("disable {}", m.id.0),
                            &["xrandr", "--output", &m.id.0, "--off"],
                        );
                    }
                } else {
                    a.leg_refused(
                        &format!("monitor {}", m.id.0),
                        "connector name is not a safe token",
                    );
                }
            }
            match (s.arrangement, primary) {
                (ArrangementMode::Mirror, Some(p)) if s.monitors.len() > 1 => {
                    for m in s.monitors.iter().filter(|m| m.id != p.id && m.enabled) {
                        if valid_host_token(&m.id.0) && valid_host_token(&p.id.0) {
                            a.command(
                                runner,
                                &format!("mirror {} on {}", m.id.0, p.id.0),
                                &["xrandr", "--output", &m.id.0, "--same-as", &p.id.0],
                            );
                        }
                    }
                }
                (ArrangementMode::Extend, Some(p)) if s.monitors.len() > 1 => {
                    let mut prev = p.id.0.clone();
                    for m in s.monitors.iter().filter(|m| m.id != p.id && m.enabled) {
                        if valid_host_token(&m.id.0) && valid_host_token(&prev) {
                            a.command(
                                runner,
                                &format!("extend {} right of {prev}", m.id.0),
                                &["xrandr", "--output", &m.id.0, "--right-of", &prev],
                            );
                            prev = m.id.0.clone();
                        }
                    }
                    a.leg_refused("exact monitor positions",
                        "extend ordering is applied; exact x/y positions belong to the compositor layout, not xrandr guesses");
                }
                (ArrangementMode::PrimaryOnly, Some(p)) => {
                    for m in s.monitors.iter().filter(|m| m.id != p.id) {
                        if valid_host_token(&m.id.0) {
                            a.command(
                                runner,
                                &format!("primary-only: off {}", m.id.0),
                                &["xrandr", "--output", &m.id.0, "--off"],
                            );
                        }
                    }
                }
                _ => {}
            }
            let fractional = s.monitors.iter().any(|m| m.advanced.fractional_scaling);
            a.gsettings(
                runner,
                "fractional scaling (mutter experimental)",
                "org.gnome.mutter",
                "experimental-features",
                if fractional {
                    "['scale-monitor-framebuffer']"
                } else {
                    "@as []"
                },
            );
            a.gsettings(
                runner,
                "display sleep delay",
                "org.gnome.desktop.session",
                "idle-delay",
                &format!(
                    "uint32 {}",
                    u32::from(s.sleep_after_minutes).saturating_mul(60)
                ),
            );
            a.gsettings_bool(
                runner,
                "lock when displays sleep",
                "org.gnome.desktop.screensaver",
                "lock-enabled",
                s.lock_on_sleep,
            );
            for (key, value) in night_light_gsettings(&s.night_light) {
                a.gsettings(
                    runner,
                    &format!("night light {key}"),
                    "org.gnome.settings-daemon.plugins.color",
                    key,
                    &value,
                );
            }
        }
        OsKind::Windows => {
            let minutes = u32::from(s.sleep_after_minutes).to_string();
            a.command(
                runner,
                "monitor timeout (AC)",
                &["powercfg", "/change", "monitor-timeout-ac", &minutes],
            );
            a.command(
                runner,
                "monitor timeout (battery)",
                &["powercfg", "/change", "monitor-timeout-dc", &minutes],
            );
            a.leg_refused("orientation and arrangement",
                "Windows display topology needs the display-config API; no stock command, not guessing registry topology blobs");
            a.leg_refused("fractional scaling",
                "per-display scale is a display-config value with no stock command; apply_display_scale_with covers the primary leg it can");
            a.leg_refused("lock when displays sleep",
                "no documented stock value separates display-sleep lock from wake sign-in (Power settings)");
        }
        OsKind::MacOs => {
            a.defaults(
                runner,
                "screensaver idle time",
                "com.apple.screensaver",
                "idleTime",
                "-int",
                &(u32::from(s.sleep_after_minutes).saturating_mul(60)).to_string(),
            );
            a.defaults_bool(
                runner,
                "require password after sleep/screensaver",
                "com.apple.screensaver",
                "askForPassword",
                s.lock_on_sleep,
            );
            a.leg_refused(
                "orientation and arrangement",
                "macOS display topology has no stock command (displayplacer is not stock)",
            );
            a.leg_refused(
                "fractional scaling",
                "macOS scaled resolutions have no stock command",
            );
        }
        OsKind::Other => {
            a.leg_refused(
                "display extras",
                "no host display backend known for this OS",
            );
        }
    }
    if os != OsKind::Other {
        a.leg_refused(
            "HDR mode/peak and SDR brightness",
            "no stock unprivileged HDR writer on any OS; panel capability is read-only here",
        );
        a.leg_refused(
            "variable refresh rate",
            "VRR is a compositor/driver mode with no stock settings writer",
        );
        a.leg_refused("color space, ICC profile, gamma and temperature",
            "ICC assignment belongs to colord/ColorSync profile stores; not writing profile blobs from Settings");
        if os != OsKind::Linux {
            a.leg_refused(
                "night light",
                "no documented stock command on this OS; preference stored",
            );
        }
    }
    a.finish("Display extras")
}

#[cfg(test)]
mod host_round2_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, HostStatus, MockRunner};

    fn two() -> DisplaySettings {
        let infos = vec![
            MonitorInfo {
                id: MonitorId::new("eDP-1"),
                connector: ConnectorKind::from_connector_name("eDP-1"),
                connected: true,
                display_name: None,
                manufacturer: None,
                modes: vec![DisplayMode::new(
                    Resolution::new(1920, 1080),
                    RefreshRate::from_hz(60),
                )],
                diagonal_inches: None,
            },
            MonitorInfo {
                id: MonitorId::new("HDMI-A-1"),
                connector: ConnectorKind::from_connector_name("HDMI-A-1"),
                connected: true,
                display_name: None,
                manufacturer: None,
                modes: vec![DisplayMode::new(
                    Resolution::new(2560, 1440),
                    RefreshRate::from_hz(144),
                )],
                diagonal_inches: None,
            },
        ];
        DisplaySettings::from_detected(&infos)
    }

    #[test]
    fn linux_orientation_arrangement_and_sleep() {
        let mut s = two();
        s.monitors[1].orientation = Orientation::Portrait;
        let probe = apply_display_extras_host_with(&MockRunner::new(), OsKind::Linux, &s);
        assert!(probe
            .attempted
            .iter()
            .any(|a| a.contains(&"left".to_string())));
        assert!(probe
            .attempted
            .iter()
            .any(|a| a.contains(&"--right-of".to_string())));
        let mut mock = MockRunner::new();
        for argv in &probe.attempted {
            let refs: Vec<&str> = argv.iter().map(|x| x.as_str()).collect();
            mock = mock.on(&refs, CommandOutput::ok(""));
            if argv.len() == 5 && argv[1] == "set" {
                mock = mock.on(
                    &["gsettings", "get", &argv[2], &argv[3]],
                    CommandOutput::ok(format!("{}\n", argv[4])),
                );
            }
        }
        let out = apply_display_extras_host_with(&mock, OsKind::Linux, &s);
        assert!(out.applied_legs >= 5, "{}", out.message);
        assert!(out.message.contains("HDR"), "{}", out.message);
    }

    #[test]
    fn windows_mac_other_display_honesty() {
        let s = two();
        let out = apply_display_extras_host_with(&MockRunner::new(), OsKind::Windows, &s);
        assert!(out.attempted.iter().all(|a| a[0] == "powercfg"));
        assert!(out.message.contains("orientation"), "{}", out.message);
        let out = apply_display_extras_host_with(&MockRunner::new(), OsKind::MacOs, &s);
        assert!(out.attempted.iter().all(|a| a[0] == "defaults"));
        let out = apply_display_extras_host_with(&MockRunner::new(), OsKind::Other, &s);
        assert_eq!(out.status, HostStatus::Refused);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(id: &str, modes: &[(u32, u32, u32)]) -> MonitorInfo {
        MonitorInfo {
            id: MonitorId::new(id),
            connector: ConnectorKind::from_connector_name(id),
            connected: true,
            display_name: None,
            manufacturer: None,
            modes: modes
                .iter()
                .enumerate()
                .map(|(i, &(w, h, hz))| {
                    let mut m = DisplayMode::new(Resolution::new(w, h), RefreshRate::from_hz(hz));
                    m.preferred = i == 0;
                    m
                })
                .collect(),
            diagonal_inches: None,
        }
    }

    fn two_monitors() -> (DisplaySettings, Vec<MonitorInfo>) {
        let infos = vec![
            info("eDP-1", &[(1920, 1080, 60), (1280, 720, 60)]),
            info("HDMI-A-1", &[(2560, 1440, 144), (1920, 1080, 60)]),
        ];
        let settings = DisplaySettings::from_detected(&infos);
        (settings, infos)
    }

    #[test]
    fn resolution_parse_and_names() {
        assert_eq!(
            Resolution::parse("1920x1080"),
            Some(Resolution::new(1920, 1080))
        );
        assert_eq!(Resolution::parse("garbage"), None);
        assert_eq!(Resolution::new(3840, 2160).friendly_name(), Some("4K UHD"));
        assert!(Resolution::new(1920, 1080).is_valid());
        assert!(!Resolution::new(10, 10).is_valid());
    }

    #[test]
    fn refresh_rate_labels() {
        assert_eq!(RefreshRate::from_hz(60).label(), "60 Hz");
        assert_eq!(RefreshRate { millihz: 59940 }.label(), "59.94 Hz");
        assert_eq!(RefreshRate { millihz: 143_856 }.label(), "143.856 Hz");
        assert!(RefreshRate::from_hz(144).is_valid());
        assert!(!RefreshRate { millihz: 1 }.is_valid());
    }

    #[test]
    fn scale_recommendation_and_clamp() {
        assert_eq!(Scale::new(10).percent, 50);
        assert_eq!(Scale::new(999).percent, 300);
        // 4K on a 14" laptop is high-DPI; 1080p on 24" is not.
        assert_eq!(
            Scale::recommended(Resolution::new(3840, 2160), Some(14.0)).percent,
            200
        );
        assert_eq!(
            Scale::recommended(Resolution::new(1920, 1080), Some(24.0)).percent,
            100
        );
        assert_eq!(
            Scale::recommended(Resolution::new(1920, 1080), None).percent,
            100
        );
    }

    #[test]
    fn orientation_rotation() {
        let r = Resolution::new(1920, 1080);
        assert_eq!(Orientation::Portrait.apply(r), Resolution::new(1080, 1920));
        assert_eq!(Orientation::LandscapeFlipped.apply(r), r);
        assert_eq!(
            Orientation::from_name("portrait-flipped"),
            Some(Orientation::PortraitFlipped)
        );
    }

    #[test]
    fn from_detected_lays_out_side_by_side() {
        let (settings, infos) = two_monitors();
        assert_eq!(settings.monitors.len(), 2);
        assert!(settings.monitors[0].primary);
        assert_eq!(settings.monitors[1].position_x, 1920);
        settings.validate(&infos).unwrap();
        let bounds = settings.desktop_bounds().unwrap();
        assert_eq!(bounds, (0, 0, 1920 + 2560, 1440));
    }

    #[test]
    fn validation_catches_problems() {
        let (mut settings, infos) = two_monitors();
        settings.monitors[1].position_x = 100; // overlaps primary
        assert!(matches!(
            settings.validate(&infos),
            Err(DisplayError::OverlappingDisplays(..))
        ));

        let (mut settings, infos) = two_monitors();
        settings.monitors[1].primary = true;
        assert_eq!(
            settings.validate(&infos),
            Err(DisplayError::MultiplePrimaries)
        );

        let (mut settings, infos) = two_monitors();
        settings.monitors[0].mode.resolution = Resolution::new(800, 600);
        assert!(matches!(
            settings.validate(&infos),
            Err(DisplayError::UnsupportedMode(..))
        ));

        let (mut settings, infos) = two_monitors();
        settings.monitors[0].hdr.mode = HdrMode::Auto; // panel flag false
        assert!(matches!(
            settings.validate(&infos),
            Err(DisplayError::HdrNotSupported(..))
        ));

        let (mut settings, infos) = two_monitors();
        settings.arrangement = ArrangementMode::Mirror; // 1080p vs 1440p
        assert_eq!(
            settings.validate(&infos),
            Err(DisplayError::MirrorResolutionMismatch)
        );

        let (mut settings, infos) = two_monitors();
        settings.monitors[0].scale = Scale { percent: 125 };
        settings.monitors[0].advanced.fractional_scaling = false;
        assert!(matches!(
            settings.validate(&infos),
            Err(DisplayError::FractionalScaleNotAllowed(..))
        ));
    }

    #[test]
    fn night_light_schedule_wraps_midnight() {
        let nl = NightLight {
            enabled: true,
            temperature_k: 3000,
            schedule: NightLightSchedule::Custom {
                start: 21 * 60,
                end: 7 * 60,
            },
        };
        assert!(nl.is_active_at(22 * 60, None, None));
        assert!(nl.is_active_at(6 * 60, None, None));
        assert!(!nl.is_active_at(12 * 60, None, None));
        let sunset = NightLight {
            schedule: NightLightSchedule::SunsetToSunrise,
            ..nl
        };
        assert!(sunset.is_active_at(20 * 60, Some(19 * 60), Some(6 * 60)));
        assert!(!sunset.is_active_at(20 * 60, None, None)); // no location, no claim
        assert!((NightLight::from_strength(0.0)) == 6500);
        assert!((NightLight::from_strength(1.0)) == 1000);
    }

    #[test]
    fn config_round_trip() {
        let (mut settings, _infos) = two_monitors();
        settings.night_light = NightLight {
            enabled: true,
            temperature_k: 3200,
            schedule: NightLightSchedule::Custom {
                start: 20 * 60 + 30,
                end: 6 * 60 + 45,
            },
        };
        settings.monitors[1].orientation = Orientation::Portrait;
        settings.monitors[1].position_x = 1920;
        settings.monitors[1].scale = Scale::new(125);
        settings.monitors[1].hdr.panel_supports_hdr = true;
        settings.monitors[1].hdr.mode = HdrMode::Auto;
        settings.monitors[1].color.space = ColorSpace::DisplayP3;
        settings.monitors[1].brightness_pct = Some(80);
        let text = settings.to_config_string();
        let parsed = DisplaySettings::from_config_str(&text).unwrap();
        assert_eq!(parsed, settings);
        // Serialising the parsed copy is a fixed point.
        assert_eq!(parsed.to_config_string(), text);
    }

    #[test]
    fn config_parse_errors_and_forward_compat() {
        // Unknown keys are ignored.
        let ok = DisplaySettings::from_config_str(
            "future_key=whatever\nmonitor.eDP-1.primary=true\nmonitor.eDP-1.unknown_field=3\n",
        )
        .unwrap();
        assert_eq!(ok.monitors.len(), 1);
        // Malformed known values report the line.
        let bad =
            DisplaySettings::from_config_str("arrangement=extend\nsleep_after_minutes=soon\n");
        assert!(matches!(bad, Err(DisplayError::ParseError { line: 2, .. })));
        assert!(DisplaySettings::from_config_str("no equals here").is_err());
    }

    #[test]
    fn drm_sysfs_parsing() {
        assert_eq!(
            connector_name_from_sysfs("card0-HDMI-A-1").as_deref(),
            Some("HDMI-A-1")
        );
        assert_eq!(
            connector_name_from_sysfs("card1-eDP-1").as_deref(),
            Some("eDP-1")
        );
        assert_eq!(connector_name_from_sysfs("card0"), None);
        assert_eq!(connector_name_from_sysfs("version"), None);
        assert_eq!(connector_name_from_sysfs("card0-Writeback-1"), None);

        let modes = parse_drm_modes("2560x1440\n1920x1080\n1920x1080\njunk\n1280x720\n");
        assert_eq!(modes.len(), 3);
        assert!(modes[0].preferred);
        assert_eq!(modes[0].resolution, Resolution::new(2560, 1440));
    }

    #[test]
    fn edid_decoding() {
        let mut edid = vec![0u8; 128];
        edid[..8].copy_from_slice(&[0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00]);
        // "DEL": D=4, E=5, L=12 -> bits (4<<10)|(5<<5)|12
        let bits: u16 = (4 << 10) | (5 << 5) | 12;
        edid[8..10].copy_from_slice(&bits.to_be_bytes());
        // Name descriptor at offset 54.
        edid[54 + 3] = 0xFC;
        let name = b"DELL U2723QE\n";
        edid[54 + 5..54 + 5 + name.len()].copy_from_slice(name);
        assert_eq!(edid_manufacturer(&edid).as_deref(), Some("DEL"));
        assert_eq!(edid_monitor_name(&edid).as_deref(), Some("DELL U2723QE"));
        assert_eq!(edid_manufacturer(&[0u8; 128]), None);
        assert_eq!(edid_manufacturer(&[]), None);
    }

    #[test]
    fn drm_and_backlight_readout_from_fake_sysfs() {
        let root = std::env::temp_dir().join(format!("crabby-display-test-{}", std::process::id()));
        let conn = root.join("drm").join("card0-HDMI-A-1");
        std::fs::create_dir_all(&conn).unwrap();
        std::fs::write(conn.join("status"), "connected\n").unwrap();
        std::fs::write(conn.join("modes"), "1920x1080\n1280x720\n").unwrap();
        std::fs::create_dir_all(root.join("drm").join("card0")).unwrap();
        let bl = root.join("backlight").join("intel_backlight");
        std::fs::create_dir_all(&bl).unwrap();
        std::fs::write(bl.join("brightness"), "500\n").unwrap();
        std::fs::write(bl.join("max_brightness"), "1000\n").unwrap();

        let monitors = read_drm_monitors(&root.join("drm"));
        assert_eq!(monitors.len(), 1);
        assert!(monitors[0].connected);
        assert_eq!(monitors[0].connector, ConnectorKind::Hdmi);
        assert_eq!(monitors[0].modes.len(), 2);

        let lights = read_backlights(&root.join("backlight"));
        assert_eq!(lights.len(), 1);
        assert_eq!(lights[0].percent(), 50);

        // Missing roots are empty, not errors.
        assert!(read_drm_monitors(&root.join("nope")).is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn platform_capabilities_are_honest() {
        let win = backend_capabilities(Platform::Windows);
        assert!(matches!(win.apply_mode, Support::Supported));
        let mac = backend_capabilities(Platform::MacOs);
        assert!(matches!(mac.enumerate_monitors, Support::ReadOnly(_)));
        assert!(matches!(mac.apply_mode, Support::NotImplemented(_)));
        assert!(matches!(win.enumerate_monitors, Support::ReadOnly(_)));
        assert!(matches!(win.brightness, Support::Supported));
        let linux = backend_capabilities(Platform::Linux);
        assert!(matches!(linux.enumerate_monitors, Support::ReadOnly(_)));
        assert!(matches!(linux.apply_mode, Support::Supported));
        // Linux night light is real (GNOME gsettings); HDR and
        // Windows night light stay refused (no stock command).
        assert!(matches!(linux.night_light, Support::Supported));
        assert!(matches!(linux.hdr, Support::NotImplemented(_)));
        assert!(matches!(win.night_light, Support::NotImplemented(_)));
    }

    #[test]
    fn agent_actions_permissions_and_audit() {
        let (mut settings, infos) = two_monitors();
        let action = DisplayAction::SetScale {
            monitor: MonitorId::new("HDMI-A-1"),
            scale: Scale::new(125),
        };
        // Without permission: denied, model untouched.
        let before = settings.clone();
        assert_eq!(
            apply_action(&mut settings, &infos, &action, &[], "agent", 1),
            Err(DisplayError::PermissionDenied(
                AgentPermission::ModifyDisplay
            ))
        );
        assert_eq!(settings, before);
        // With permission: applied to model, audit entry produced.
        let entry = apply_action(
            &mut settings,
            &infos,
            &action,
            &[AgentPermission::ModifyDisplay],
            "agent",
            1_700_000_000,
        )
        .unwrap();
        assert_eq!(entry.outcome, AuditOutcome::ModelOnly);
        assert!(entry.action.contains("125%"));
        assert!(entry.to_log_line().contains("actor=agent"));
        assert_eq!(settings.monitors[1].scale.percent, 125);

        // Invalid change (unsupported resolution) rolls back fully.
        let bad = DisplayAction::SetResolution {
            monitor: MonitorId::new("eDP-1"),
            resolution: Resolution::new(800, 600),
        };
        let before = settings.clone();
        assert!(apply_action(
            &mut settings,
            &infos,
            &bad,
            &[AgentPermission::ModifyDisplay],
            "agent",
            2,
        )
        .is_err());
        assert_eq!(settings, before);
        assert!(bad.requires_confirmation());
        assert!(!action.requires_confirmation());

        // Unknown monitor and primary switching.
        let primary = DisplayAction::SetPrimary {
            monitor: MonitorId::new("HDMI-A-1"),
        };
        apply_action(
            &mut settings,
            &infos,
            &primary,
            &[AgentPermission::ModifyArrangement],
            "agent",
            3,
        )
        .unwrap();
        assert_eq!(settings.primary().unwrap().id, MonitorId::new("HDMI-A-1"));
    }

    #[test]
    fn logical_size_accounts_for_scale_and_rotation() {
        let mut m = MonitorSettings::new(
            MonitorId::new("DP-1"),
            DisplayMode::new(Resolution::new(3840, 2160), RefreshRate::from_hz(60)),
        );
        m.scale = Scale::new(200);
        assert_eq!(m.logical_size(), (1920, 1080));
        m.orientation = Orientation::Portrait;
        assert_eq!(m.logical_size(), (1080, 1920));
    }

    #[test]
    fn monitor_id_sanitised_for_config_keys() {
        assert_eq!(MonitorId::new("HDMI.A 1").0, "HDMI-A-1");
        assert_eq!(MonitorId::new("  ").0, "display");
    }
}

#[cfg(test)]
mod exec_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, MockRunner};

    fn monitor() -> MonitorSettings {
        let mut m = MonitorSettings::new(
            MonitorId::new("HDMI-A-1"),
            DisplayMode::new(Resolution::new(1920, 1080), RefreshRate::from_hz(60)),
        );
        m.primary = true;
        m
    }

    #[test]
    fn parsers_xrandr_displayplacer_windows() {
        let text = "HDMI-A-1 connected primary 1920x1080+0+0\n   1920x1080     60.00*+  59.94\n   1280x720      60.00\nDP-1 disconnected\n";
        assert_eq!(
            parse_xrandr_current(text, "HDMI-A-1"),
            Some((Resolution::new(1920, 1080), 60))
        );
        assert_eq!(parse_xrandr_current(text, "DP-1"), None);
        let list = "Persistent screen id: 37D8832A-2D66-02CA-B9F7-8F30A301B230\nResolution: 2560x1440\nHz: 60\n";
        let (id, res) = parse_displayplacer_list(list).unwrap();
        assert!(id.starts_with("37D8832A"));
        assert_eq!(res, Some(Resolution::new(2560, 1440)));
        assert_eq!(
            parse_windows_mode_result("noise\nCRABBY_MODE 0 1920x1080@60 0\n"),
            Some((0, 1920, 1080, 60, 0))
        );
        assert_eq!(parse_windows_mode_result("nothing"), None);
        // Template interpolates integers only.
        let script = windows_mode_script(1920, 1080, 60, 0);
        assert!(script.contains("$dm.dmPelsWidth = 1920"));
        assert!(script.contains("ChangeDisplaySettingsEx"));
    }

    #[test]
    fn linux_mode_xrandr_read_back_and_fallback() {
        let runner = MockRunner::new()
            .on(
                &[
                    "xrandr",
                    "--output",
                    "HDMI-A-1",
                    "--mode",
                    "1920x1080",
                    "--rate",
                    "60",
                    "--rotate",
                    "normal",
                ],
                CommandOutput::ok(""),
            )
            .on(
                &["xrandr", "--query"],
                CommandOutput::ok("HDMI-A-1 connected 1920x1080+0+0\n   1920x1080 60.00*+\n"),
            );
        let out = apply_display_mode_with(&runner, Platform::Linux, &monitor());
        assert!(out.applied(), "{}", out.message);
        // xrandr absent, wlr-randr answers.
        let runner = MockRunner::new().on(
            &[
                "wlr-randr",
                "--output",
                "HDMI-A-1",
                "--mode",
                "1920x1080@60",
                "--transform",
                "normal",
            ],
            CommandOutput::ok(""),
        );
        assert!(apply_display_mode_with(&runner, Platform::Linux, &monitor()).applied());
        // Neither: Unavailable, GNOME Wayland named.
        let out = apply_display_mode_with(&MockRunner::new(), Platform::Linux, &monitor());
        assert_eq!(out.status, ExecStatus::Unavailable);
        assert!(out.message.contains("GNOME Wayland"));
    }

    #[test]
    fn windows_mode_scale_brightness() {
        let script = windows_mode_script(1920, 1080, 60, 0);
        let runner = MockRunner::new().on(
            &[
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &script,
            ],
            CommandOutput::ok("CRABBY_MODE 0 1920x1080@60 0\n"),
        );
        let out = apply_display_mode_with(&runner, Platform::Windows, &monitor());
        assert!(out.applied(), "{}", out.message);
        // Restart-required is Failed, not applied.
        let runner = MockRunner::new().on(
            &[
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &script,
            ],
            CommandOutput::ok("CRABBY_MODE 1 1920x1080@60 0\n"),
        );
        assert_eq!(
            apply_display_mode_with(&runner, Platform::Windows, &monitor()).status,
            ExecStatus::Failed
        );
        let runner = MockRunner::new()
            .on(
                &[
                    "reg",
                    "add",
                    r"HKCU\Control Panel\Desktop",
                    "/v",
                    "LogPixels",
                    "/t",
                    "REG_DWORD",
                    "/d",
                    "120",
                    "/f",
                ],
                CommandOutput::ok(""),
            )
            .on(
                &[
                    "reg",
                    "add",
                    r"HKCU\Control Panel\Desktop",
                    "/v",
                    "Win8DpiScaling",
                    "/t",
                    "REG_DWORD",
                    "/d",
                    "1",
                    "/f",
                ],
                CommandOutput::ok(""),
            );
        let out = apply_display_scale_with(&runner, Platform::Windows, Scale::new(125));
        assert!(out.applied() && out.message.contains("next sign-in"));
    }

    #[test]
    fn macos_bridges_and_honest_refusals() {
        // No displayplacer: Unavailable with the stock-CLI truth.
        let out = apply_display_mode_with(&MockRunner::new(), Platform::MacOs, &monitor());
        assert_eq!(out.status, ExecStatus::Unavailable);
        assert!(out.message.contains("displayplacer is not installed"));
        let list = "Persistent screen id: ABC-123\nResolution: 1920x1080\n";
        let runner = MockRunner::new()
            .on(&["displayplacer", "list"], CommandOutput::ok(list))
            .on(
                &[
                    "displayplacer",
                    "id:ABC-123 res:1920x1080 hz:60 scaling:off origin:(0,0) degree:0",
                ],
                CommandOutput::ok(""),
            );
        let out = apply_display_mode_with(&runner, Platform::MacOs, &monitor());
        assert!(out.applied(), "{}", out.message);
        assert_eq!(
            apply_display_brightness_with(&MockRunner::new(), Platform::MacOs, 70).status,
            ExecStatus::Unavailable
        );
        let runner = MockRunner::new().on(&["brightness", "0.70"], CommandOutput::ok(""));
        assert!(apply_display_brightness_with(&runner, Platform::MacOs, 70).applied());
        for platform in [Platform::Windows, Platform::MacOs] {
            assert_eq!(
                apply_night_light_with(&MockRunner::new(), platform, &NightLight::default()).status,
                ExecStatus::Refused
            );
        }
        // Linux night light is real: GNOME gsettings legs, with
        // temperature clamped to the schema range.
        let nl = NightLight {
            enabled: true,
            temperature_k: 6500,
            schedule: NightLightSchedule::Custom {
                start: 20 * 60 + 30,
                end: 6 * 60,
            },
        };
        let legs = night_light_gsettings(&nl);
        assert_eq!(legs[0].1, "uint32 4700");
        assert!(legs
            .iter()
            .any(|(k, v)| *k == "night-light-schedule-from" && v == "20.5000"));
        assert_eq!(legs.last().unwrap().0, "night-light-enabled");
        let mut runner = MockRunner::new();
        for (key, value) in &legs {
            runner = runner.on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.settings-daemon.plugins.color",
                    key,
                    value,
                ],
                CommandOutput::ok(""),
            );
        }
        let out = apply_night_light_with(&runner, Platform::Linux, &nl);
        assert!(out.applied(), "{}", out.message);
        // No gsettings: failed legs named, never claimed applied.
        let out = apply_night_light_with(&MockRunner::new(), Platform::Linux, &nl);
        assert_eq!(out.status, ExecStatus::Failed);
        assert_eq!(
            apply_display_scale_with(&MockRunner::new(), Platform::Linux, Scale::new(125)).status,
            ExecStatus::Refused
        );
    }
    #[test]
    fn scale_presets_steps_and_dpi() {
        assert_eq!(Scale::PRESETS, [100, 125, 150, 175, 200]);
        assert!(Scale::STEPS.iter().all(|&p| (50..=300).contains(&p)));
        for (pct, dpi) in [(100, 96), (125, 120), (150, 144), (175, 168), (200, 192)] {
            assert_eq!(Scale::new(pct).dpi(), dpi);
            assert!(Scale::new(pct).is_preset());
        }
        assert_eq!(Scale::new(137).snapped().percent, 125);
        assert_eq!(Scale::new(138).snapped().percent, 150);
        assert_eq!(Scale::new(163).nearest_preset().percent, 175);
        assert_eq!(Scale::from_factor(1.25).unwrap().percent, 125);
        assert_eq!(Scale::from_factor(1.5).unwrap().percent, 150);
        for bad in [f64::NAN, f64::INFINITY, 0.0, -1.0, 0.25, 4.0] {
            assert_eq!(Scale::from_factor(bad), None, "{bad}");
        }
        // Hostile stored percent: geometry clamps, validity reports.
        let hostile = Scale { percent: 0 };
        assert!(!hostile.is_valid());
        assert_eq!(hostile.effective_percent(), 50);
        assert_eq!(hostile.logical_size_from_physical(1920), 3840);
        let hostile = Scale { percent: 65_535 };
        assert_eq!(hostile.effective_percent(), 300);
        assert_eq!(hostile.logical_size_from_physical(1920), 640);
        // Recommended: 175% tier exists; absurd diagonals ignored.
        assert_eq!(
            Scale::recommended(Resolution::new(2560, 1440), Some(14.0)).percent,
            175
        );
        assert_eq!(
            Scale::recommended(Resolution::new(3840, 2160), Some(f64::NAN)).percent,
            100
        );
        assert_eq!(
            Scale::recommended(Resolution::new(3840, 2160), Some(10_000.0)).percent,
            100
        );
    }

    #[test]
    fn scale_rounding_is_edge_exact_at_every_preset() {
        for pct in Scale::PRESETS {
            let scale = Scale::new(pct);
            // Round trip physical->logical->physical within 1px,
            // and logical sizes of common panels are exact.
            for physical in [1i64, 3, 100, 1366, 1920, 2560, 3840] {
                let logical = scale.logical_from_physical(physical);
                let back = scale.physical_from_logical(logical);
                assert!(
                    (back - physical).abs() <= 1,
                    "{pct}% {physical}->{logical}->{back}"
                );
            }
            // Adjacent windows sharing a logical edge share the
            // physical edge (edge conversion, not origin+size).
            let mon = {
                let mut m = MonitorSettings::new(
                    MonitorId::new("DP-1"),
                    DisplayMode::new(Resolution::new(3840, 2160), RefreshRate::from_hz(60)),
                );
                m.scale = scale;
                m
            };
            let a = WindowRect::new(0, 0, 333, 200);
            let b = WindowRect::new(333, 0, 333, 200);
            let pa = DisplaySettings::window_physical_rect(a, &mon);
            let pb = DisplaySettings::window_physical_rect(b, &mon);
            assert_eq!(pa.x + pa.width as i32, pb.x, "{pct}% shared edge");
            // Inverse conversion recovers the logical rect.
            let back = DisplaySettings::window_logical_rect(pa, &mon);
            assert!((back.x - a.x).abs() <= 1 && (back.width as i64 - 333).abs() <= 1);
        }
        // Known logical sizes.
        assert_eq!(Scale::new(125).logical_size_from_physical(1920), 1536);
        assert_eq!(Scale::new(150).logical_size_from_physical(3840), 2560);
        assert_eq!(Scale::new(175).logical_size_from_physical(2560), 1463);
        assert_eq!(Scale::new(200).logical_size_from_physical(3840), 1920);
        // Non-zero never collapses to zero.
        assert_eq!(Scale::new(300).logical_size_from_physical(1), 1);
        assert_eq!(Scale::new(50).physical_size_from_logical(1), 1);
        assert_eq!(Scale::new(125).logical_size_from_physical(0), 0);
    }

    fn mixed_dpi_settings() -> DisplaySettings {
        // Laptop 4K at 200% (logical 1920x1080) + external
        // 1440p at 100% to its right.
        let mut laptop = MonitorSettings::new(
            MonitorId::new("eDP-1"),
            DisplayMode::new(Resolution::new(3840, 2160), RefreshRate::from_hz(60)),
        );
        laptop.primary = true;
        laptop.scale = Scale::new(200);
        let mut external = MonitorSettings::new(
            MonitorId::new("HDMI-A-1"),
            DisplayMode::new(Resolution::new(2560, 1440), RefreshRate::from_hz(60)),
        );
        external.position_x = 1920;
        DisplaySettings {
            monitors: vec![laptop, external],
            ..DisplaySettings::default()
        }
    }

    #[test]
    fn mixed_dpi_window_ownership_and_moves() {
        let settings = mixed_dpi_settings();
        assert_eq!(settings.monitors[0].logical_size(), (1920, 1080));
        // Mostly on the external monitor -> belongs there.
        let rect = WindowRect::new(1800, 100, 800, 600);
        assert_eq!(settings.monitor_for_window(rect).unwrap().id.0, "HDMI-A-1");
        // Stranded (monitor unplugged): nearest centre wins.
        let stranded = WindowRect::new(9000, 9000, 800, 600);
        assert_eq!(
            settings.monitor_for_window(stranded).unwrap().id.0,
            "HDMI-A-1"
        );
        // Move preserves logical size + relative position.
        let from = &settings.monitors[0];
        let to = &settings.monitors[1];
        let centred = WindowRect::new(560, 240, 800, 600);
        let moved = DisplaySettings::move_window_between(centred, from, to);
        assert_eq!((moved.width, moved.height), (800, 600));
        assert_eq!(moved.x, 1920 + (2560 - 800) / 2);
        assert_eq!(moved.y, (1440 - 600) / 2);
        // Physical size doubles on the 200% panel, same logical.
        let on_laptop = DisplaySettings::window_physical_rect(centred, from);
        assert_eq!((on_laptop.width, on_laptop.height), (1600, 1200));
        let on_external = DisplaySettings::window_physical_rect(moved, to);
        assert_eq!((on_external.width, on_external.height), (800, 600));
        // Clamp: partially off-screen pulls fully inside;
        // oversized pins top-left (title bar reachable).
        let clamped =
            DisplaySettings::clamp_window_to_monitor(WindowRect::new(-500, 900, 800, 600), from);
        assert_eq!((clamped.x, clamped.y), (0, 480));
        let huge =
            DisplaySettings::clamp_window_to_monitor(WindowRect::new(300, 300, 4000, 3000), from);
        assert_eq!((huge.x, huge.y), (0, 0));
        // Scale-change suggested rect: logical preserved.
        let rescaled = rescale_physical_rect(
            WindowRect::new(0, 0, 1600, 1200),
            Scale::new(200),
            Scale::new(125),
        );
        assert_eq!((rescaled.width, rescaled.height), (1000, 750));
    }

    #[test]
    fn hostile_display_config_is_bounded() {
        // Duplicate keys: first wins.
        let parsed = DisplaySettings::from_config_str(
            "monitor.DP-1.scale_percent=125\nmonitor.DP-1.scale_percent=300\n",
        )
        .unwrap();
        assert_eq!(parsed.monitors[0].scale.percent, 125);
        // BOM tolerated.
        let parsed = DisplaySettings::from_config_str("\u{feff}arrangement=mirror\n").unwrap();
        assert_eq!(parsed.arrangement, ArrangementMode::Mirror);
        // Huge positions clamp to i32 range (no wrap), then
        // validation refuses them by name.
        let parsed = DisplaySettings::from_config_str(
            "monitor.DP-1.primary=true\nmonitor.DP-1.position_x=99999999999\n",
        )
        .unwrap();
        assert_eq!(parsed.monitors[0].position_x, i32::MAX);
        assert!(matches!(
            parsed.validate(&[]),
            Err(DisplayError::InvalidPosition(..))
        ));
        // Non-canonical monitor id (would sanitise-collide).
        assert!(DisplaySettings::from_config_str("monitor.HDMI A 1.enabled=true\n").is_err());
        assert!(DisplaySettings::from_config_str("monitor..enabled=true\n").is_err());
        // NaN gamma refused; monitor flood refused.
        assert!(DisplaySettings::from_config_str("monitor.DP-1.gamma=NaN\n").is_err());
        let mut flood = String::new();
        for i in 0..(MAX_MONITORS + 1) {
            flood.push_str(&format!("monitor.DP-{i}.enabled=true\n"));
        }
        assert!(DisplaySettings::from_config_str(&flood).is_err());
        // Hostile scale in file: geometry stays sane pre-validate.
        let parsed = DisplaySettings::from_config_str("monitor.DP-1.scale_percent=0\n").unwrap();
        let (w, h) = parsed.monitors[0].logical_size();
        assert!(w <= 7680 && h <= 4320, "{w}x{h}");
        assert!(parsed.validate(&[]).is_err());
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_resolution_canonical_and_valid() {
        assert_eq!(
            Resolution::parse("1920x1080"),
            Some(Resolution::new(1920, 1080))
        );
        for bad in [
            "0x0",
            "319x200",
            "16385x1080",
            "+1920x1080",
            "01920x1080",
            "1920 x 1080",
            "1920X1080",
            "1920x1080 junk",
        ] {
            assert_eq!(Resolution::parse(bad), None, "{bad}");
        }
    }
    #[test]
    fn proof11_refresh_from_hz_no_overflow() {
        assert_eq!(RefreshRate::from_hz(60).millihz, 60000);
        assert!(!RefreshRate::from_hz(u32::MAX).is_valid());
        assert_eq!(RefreshRate::from_hz(u32::MAX).millihz, u32::MAX);
    }
    #[test]
    fn proof11_xrandr_rate_exact_and_unambiguous() {
        let ok = "HDMI-A-1 connected\n   1920x1080     60.00*+  59.94\n";
        assert_eq!(
            parse_xrandr_current(ok, "HDMI-A-1"),
            Some((Resolution::new(1920, 1080), 60))
        );
        for rate in [
            "NaN*", "inf*", "-60.00*", "0.00*", "1e3*", "1001.00*", "60.00**",
        ] {
            let text = format!("HDMI-A-1 connected\n   1920x1080     {rate}\n");
            assert_eq!(parse_xrandr_current(&text, "HDMI-A-1"), None, "{rate}");
        }
        let dup = "HDMI-A-1 connected\n   1920x1080     60.00*\nHDMI-A-1 connected\n   1280x720     60.00*\n";
        assert_eq!(
            parse_xrandr_current(dup, "HDMI-A-1"),
            None,
            "duplicate output section"
        );
        let two = "HDMI-A-1 connected\n   1920x1080     60.00*  59.94*\n";
        assert_eq!(
            parse_xrandr_current(two, "HDMI-A-1"),
            None,
            "two current rates"
        );
    }
    #[test]
    fn proof11_windows_mode_exact() {
        assert_eq!(
            parse_windows_mode_result("CRABBY_MODE 0 1920x1080@60 0"),
            Some((0, 1920, 1080, 60, 0))
        );
        for bad in [
            "CRABBY_MODE 0 1920x1080@60 0 extra",
            "CRABBY_MODE 0 1920x1080@60 4",
            "CRABBY_MODE 0 1920x1080@0 0",
            "CRABBY_MODE 0 1920x1080@1001 0",
            "CRABBY_MODE +0 1920x1080@60 0",
            "CRABBY_MODEJUNK 0 1920x1080@60 0",
            "CRABBY_MODE 0 1920x1080@60 0\nCRABBY_MODE 0 1280x720@60 0",
        ] {
            assert_eq!(parse_windows_mode_result(bad), None, "{bad}");
        }
    }
    #[test]
    fn proof11_edid_name_needs_header_and_clean_descriptor() {
        let mut edid = vec![0u8; 128];
        edid[54 + 3] = 0xFC;
        edid[54 + 5..54 + 10].copy_from_slice(b"DELL\n");
        assert_eq!(
            edid_monitor_name(&edid),
            None,
            "name decoded without EDID header"
        );
        edid[..8].copy_from_slice(&[0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0]);
        assert_eq!(edid_monitor_name(&edid).as_deref(), Some("DELL"));
        let mut ctrl = edid.clone();
        ctrl[54 + 5] = 0x1b;
        assert_eq!(edid_monitor_name(&ctrl), None, "control char in name");
        let mut dup = edid.clone();
        dup[72 + 3] = 0xFC;
        dup[72 + 5..72 + 10].copy_from_slice(b"EVIL\n");
        assert_eq!(
            edid_monitor_name(&dup),
            None,
            "conflicting name descriptors"
        );
    }
    #[test]
    fn proof11_drm_modes_bounded_and_valid() {
        let mut text = String::from("0x0\n99999x99999\n");
        for i in 0..2000 {
            text.push_str(&format!("{}x{}\n", 320 + i, 200 + i));
        }
        let modes = parse_drm_modes(&text);
        assert!(modes.len() <= 256, "unbounded modes {}", modes.len());
        assert!(modes.iter().all(|m| m.resolution.is_valid()));
        assert!(modes[0].preferred);
    }
}
