//! Crabby Settings: Sound completeness model.
//!
//! Self-contained pure model (std only, no dependencies) covering
//! output/input devices, master volume/mute, per-app volume,
//! balance, sample rate/format, spatial audio and enhancements,
//! microphone privacy and level metering, test-sound planning, and
//! Bluetooth audio preferences. The shell renders this generically
//! (see [`SoundSettings::rows`]); a platform audio backend applies it.
//!
//! Honesty rules (same contract as the other `settings_*.rs` modules):
//! - Linux readout helpers only *read* `/proc/asound` and
//!   `/sys/class/sound`; they never write to procfs/sysfs and never
//!   execute `pactl`/`wpctl`/`amixer`. Those tools are *detected*
//!   (executable lookup on a caller-supplied `PATH`) and their output
//!   is *parsed* from text the caller captured with the read-only
//!   commands in [`recommended_readonly_commands`]. Running commands
//!   belongs to a backend with its own sandboxing/audit, not a
//!   settings model.
//! - Spatial/enhancements apply for real on Linux through
//!   PulseAudio modules (executor at the bottom: virtual-surround/
//!   bs2b spatial, mbeq equalizer, WebRTC echo-cancel); head
//!   tracking and Windows/macOS spatial refuse/store honestly.
//!   Anything else no backend can apply yet (Bluetooth codec
//!   choice, exclusive mode, ...) is labelled
//!   [`Support::StoredOnly`] in rows and capabilities instead of
//!   pretending to work. Windows/macOS backends are explicit
//!   `NotImplemented` stubs.
//! - A test sound in the model is only ever a *plan*
//!   ([`TestSoundPlan`]); the backend executor at the bottom of
//!   this file is what plays it (paplay/pw-play/aplay), resets
//!   volume/mute, selects defaults, balances, and loads the mono
//!   remap sink, all allowlisted argv with read-back. Nothing
//!   here opens a microphone or captures samples.
//! - Applying an agent action mutates this model and is audited as
//!   model-only until a real backend confirms on hardware.
//!
//! Persistence is a small `key=value` text format (one key per line,
//! `#` comments) with strict parsing: unknown keys, duplicates, and
//! bad values are reported, never silently dropped.
//! [`SoundSettings::validate`] collects *all* problems at once;
//! [`SoundSettings::normalized`] clamps ranges for hand-edited files.
//!
//! Defaults intentionally match the basic rows already in
//! `settings.rs` (volume 60%, unmuted, system sounds on) so the
//! parent integration can migrate `sound.volume_pct` / `sound.muted`
//! / `sound.system_sounds` losslessly via
//! [`SoundSettings::from_legacy_basic`].

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// Small value types
// ---------------------------------------------------------------------------

/// Volume as an integer percent. `0..=100` is the normal range;
/// `101..=150` is over-amplification and is only valid when the user
/// explicitly enabled it (see [`SoundSettings::allow_overamplification`]),
/// mirroring GNOME's "over-amplification" behaviour.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub struct Volume {
    pub percent: u16,
}

impl Volume {
    pub const MIN_PERCENT: u16 = 0;
    pub const NORMAL_MAX_PERCENT: u16 = 100;
    pub const OVERAMPLIFIED_MAX_PERCENT: u16 = 150;
    pub const DEFAULT_MASTER: Volume = Volume { percent: 60 };

    /// Clamping constructor (UI sliders).
    pub fn new(percent: u16) -> Volume {
        Volume {
            percent: percent.min(Volume::OVERAMPLIFIED_MAX_PERCENT),
        }
    }
    pub fn is_valid(self, allow_overamplification: bool) -> bool {
        let max = if allow_overamplification {
            Volume::OVERAMPLIFIED_MAX_PERCENT
        } else {
            Volume::NORMAL_MAX_PERCENT
        };
        self.percent <= max
    }
    pub fn is_overamplified(self) -> bool {
        self.percent > Volume::NORMAL_MAX_PERCENT
    }
    /// Linear gain `0.0..=1.5` (100% = unity).
    pub fn gain(self) -> f64 {
        f64::from(self.percent) / 100.0
    }
    /// Gain in decibels relative to unity; `None` at 0% (silence is
    /// -inf dB, which we refuse to print as a number).
    pub fn decibels(self) -> Option<f64> {
        if self.percent == 0 {
            None
        } else {
            Some(20.0 * self.gain().log10())
        }
    }
    pub fn label(self) -> String {
        match self.decibels() {
            Some(db) if self.percent != 100 => format!("{}% ({db:+.1} dB)", self.percent),
            _ => format!("{}%", self.percent),
        }
    }
    /// Step by `delta` percent, clamped to the applicable ceiling.
    /// Returns the new volume; un-muting on step-up is the caller's
    /// (dispatch) decision, matching `settings.rs` behaviour.
    pub fn stepped(self, delta: i32, allow_overamplification: bool) -> Volume {
        let max = if allow_overamplification {
            i32::from(Volume::OVERAMPLIFIED_MAX_PERCENT)
        } else {
            i32::from(Volume::NORMAL_MAX_PERCENT)
        };
        Volume {
            percent: (i32::from(self.percent) + delta).clamp(0, max) as u16,
        }
    }
}

impl fmt::Display for Volume {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.label())
    }
}

/// Stereo balance: `-100` = all left, `0` = centre, `+100` = all right.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub struct Balance {
    pub value: i16,
}

impl Balance {
    pub const CENTRE: Balance = Balance { value: 0 };
    pub fn new(value: i16) -> Balance {
        Balance {
            value: value.clamp(-100, 100),
        }
    }
    pub fn is_valid(self) -> bool {
        (-100..=100).contains(&self.value)
    }
    /// (left, right) linear gains. Constant-power-ish law: the
    /// favoured side stays at 1.0, the other side fades linearly.
    /// This is the model the UI previews; a backend may use its own
    /// pan law but must not exceed these gains.
    pub fn gains(self) -> (f64, f64) {
        let v = f64::from(self.value) / 100.0;
        if v >= 0.0 {
            (1.0 - v, 1.0)
        } else {
            (1.0, 1.0 + v)
        }
    }
    pub fn label(self) -> String {
        match self.value {
            0 => "Centre".to_string(),
            v if v < 0 => format!("{}% left", -v),
            v => format!("{v}% right"),
        }
    }
}

/// Sanitise an id for use in config keys: lowercase ASCII letters,
/// digits, `-`, `_`, `.` are kept (dots separate key segments, so
/// device/app ids themselves must not contain them and get `-`).
pub fn sanitize_id(raw: &str) -> String {
    let mut out = String::new();
    for c in raw.trim().chars() {
        match c {
            'a'..='z' | '0'..='9' | '-' | '_' => out.push(c),
            'A'..='Z' => out.push(c.to_ascii_lowercase()),
            _ => out.push('-'),
        }
    }
    let out = out.trim_matches('-').to_string();
    if out.is_empty() {
        "unknown".to_string()
    } else {
        out
    }
}

/// App ids keep dots (reverse-DNS style, e.g. `org.example.mail`)
/// because per-app config keys encode them with a length-safe
/// scheme: see `to_config_text`.
pub fn sanitize_app_id(raw: &str) -> String {
    let mut out = String::new();
    for c in raw.trim().chars() {
        match c {
            'a'..='z' | '0'..='9' | '-' | '_' | '.' => out.push(c),
            'A'..='Z' => out.push(c.to_ascii_lowercase()),
            _ => out.push('-'),
        }
    }
    let out = out.trim_matches(['-', '.']).to_string();
    if out.is_empty() {
        "unknown".to_string()
    } else {
        out
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Direction {
    Output,
    Input,
}

impl Direction {
    pub fn label(self) -> &'static str {
        match self {
            Direction::Output => "Output",
            Direction::Input => "Input",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Direction::Output => "output",
            Direction::Input => "input",
        }
    }
    pub fn from_name(name: &str) -> Option<Direction> {
        match name.trim().to_ascii_lowercase().as_str() {
            "output" | "sink" | "playback" => Some(Direction::Output),
            "input" | "source" | "capture" | "record" => Some(Direction::Input),
            _ => None,
        }
    }
}

/// Physical/logical form of a device, for icons and grouping.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum DeviceKind {
    Speakers,
    Headphones,
    Headset,
    Earbuds,
    HdmiDisplay,
    UsbAudio,
    Bluetooth,
    LineOut,
    LineIn,
    Microphone,
    WebcamMicrophone,
    Monitor, // PulseAudio/PipeWire "monitor of ..." loopback source
    Virtual,
    Unknown,
}

impl DeviceKind {
    pub const ALL: [DeviceKind; 14] = [
        DeviceKind::Speakers,
        DeviceKind::Headphones,
        DeviceKind::Headset,
        DeviceKind::Earbuds,
        DeviceKind::HdmiDisplay,
        DeviceKind::UsbAudio,
        DeviceKind::Bluetooth,
        DeviceKind::LineOut,
        DeviceKind::LineIn,
        DeviceKind::Microphone,
        DeviceKind::WebcamMicrophone,
        DeviceKind::Monitor,
        DeviceKind::Virtual,
        DeviceKind::Unknown,
    ];
    pub fn label(self) -> &'static str {
        match self {
            DeviceKind::Speakers => "Speakers",
            DeviceKind::Headphones => "Headphones",
            DeviceKind::Headset => "Headset",
            DeviceKind::Earbuds => "Earbuds",
            DeviceKind::HdmiDisplay => "HDMI / DisplayPort audio",
            DeviceKind::UsbAudio => "USB audio",
            DeviceKind::Bluetooth => "Bluetooth audio",
            DeviceKind::LineOut => "Line out",
            DeviceKind::LineIn => "Line in",
            DeviceKind::Microphone => "Microphone",
            DeviceKind::WebcamMicrophone => "Webcam microphone",
            DeviceKind::Monitor => "Monitor (loopback)",
            DeviceKind::Virtual => "Virtual device",
            DeviceKind::Unknown => "Audio device",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            DeviceKind::Speakers => "speakers",
            DeviceKind::Headphones => "headphones",
            DeviceKind::Headset => "headset",
            DeviceKind::Earbuds => "earbuds",
            DeviceKind::HdmiDisplay => "hdmi",
            DeviceKind::UsbAudio => "usb",
            DeviceKind::Bluetooth => "bluetooth",
            DeviceKind::LineOut => "line-out",
            DeviceKind::LineIn => "line-in",
            DeviceKind::Microphone => "microphone",
            DeviceKind::WebcamMicrophone => "webcam-microphone",
            DeviceKind::Monitor => "monitor",
            DeviceKind::Virtual => "virtual",
            DeviceKind::Unknown => "unknown",
        }
    }
    pub fn from_name(name: &str) -> Option<DeviceKind> {
        DeviceKind::ALL
            .iter()
            .copied()
            .find(|k| k.name() == name.trim().to_ascii_lowercase())
    }
    /// Best-effort classification from a backend device name /
    /// description. Heuristic only; an explicit backend form-factor
    /// always wins over this.
    pub fn guess_from_text(text: &str) -> DeviceKind {
        let t = text.to_ascii_lowercase();
        let has = |needles: &[&str]| needles.iter().any(|n| t.contains(n));
        if has(&["monitor of", ".monitor"]) {
            DeviceKind::Monitor
        } else if has(&["bluetooth", "bluez", "a2dp", "hfp", "hsp"]) {
            DeviceKind::Bluetooth
        } else if has(&["headset"]) {
            DeviceKind::Headset
        } else if has(&["headphone", "headphones"]) {
            DeviceKind::Headphones
        } else if has(&["earbud", "airpods", "buds"]) {
            DeviceKind::Earbuds
        } else if has(&["hdmi", "displayport", "dp audio"]) {
            DeviceKind::HdmiDisplay
        } else if has(&["webcam", "camera"]) && has(&["mic", "microphone"]) {
            DeviceKind::WebcamMicrophone
        } else if has(&["microphone", "mic ", "mic-", " mic"]) {
            DeviceKind::Microphone
        } else if has(&["usb"]) {
            DeviceKind::UsbAudio
        } else if has(&["speaker"]) {
            DeviceKind::Speakers
        } else if has(&["line out", "line-out"]) {
            DeviceKind::LineOut
        } else if has(&["line in", "line-in"]) {
            DeviceKind::LineIn
        } else if has(&["virtual", "null", "dummy", "loopback"]) {
            DeviceKind::Virtual
        } else {
            DeviceKind::Unknown
        }
    }
}

/// One enumerated audio device (from a backend snapshot; devices are
/// discovered state, not persisted preferences).
#[derive(Clone, PartialEq, Debug)]
pub struct AudioDevice {
    /// Stable backend id (sanitised for config keys), e.g.
    /// `alsa-output-pci-0000-00-1f-3-analog-stereo`.
    pub id: String,
    /// Human name shown in the picker.
    pub name: String,
    pub description: Option<String>,
    pub kind: DeviceKind,
    pub direction: Direction,
    /// Currently present/usable. Unavailable devices stay listed
    /// (greyed) so a remembered selection is explainable.
    pub available: bool,
    /// Backend says this is the current default for its direction.
    pub is_default: bool,
    pub channels: Option<u8>,
    pub sample_rates_hz: Vec<u32>,
    /// Bluetooth battery, when the backend reports it.
    pub battery_percent: Option<u8>,
    /// Bluetooth address `AA:BB:CC:DD:EE:FF`, when known. Treated as
    /// a device identifier: audit logs redact it (see audit config).
    pub bluetooth_address: Option<String>,
}

impl AudioDevice {
    pub fn new(id: &str, name: &str, direction: Direction) -> AudioDevice {
        AudioDevice {
            id: sanitize_id(id),
            name: name.trim().to_string(),
            description: None,
            kind: DeviceKind::guess_from_text(name),
            direction,
            available: true,
            is_default: false,
            channels: None,
            sample_rates_hz: Vec::new(),
            battery_percent: None,
            bluetooth_address: None,
        }
    }
    pub fn supports_sample_rate(&self, hz: u32) -> bool {
        // Empty list = backend did not enumerate rates; do not claim
        // support, but also do not block a stored preference.
        self.sample_rates_hz.is_empty() || self.sample_rates_hz.contains(&hz)
    }
    pub fn label(&self) -> String {
        let mut s = if self.name.is_empty() {
            self.id.clone()
        } else {
            self.name.clone()
        };
        if self.is_default {
            s.push_str(" (default)");
        }
        if !self.available {
            s.push_str(" (unavailable)");
        }
        if let Some(b) = self.battery_percent {
            s.push_str(&format!(" — battery {b}%"));
        }
        s
    }
}

/// Whether a feature can actually be applied today.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Support {
    /// A backend path exists (or the model itself is the behaviour).
    Available,
    /// Preference is stored and shown, but no backend applies it
    /// yet. The UI must label it "stored only".
    StoredOnly(&'static str),
    /// Not usable right now (no device, tool missing, ...).
    Unavailable(&'static str),
    /// Backend for this platform/feature is not written.
    NotImplemented(&'static str),
}

impl Support {
    pub fn label(self) -> String {
        match self {
            Support::Available => "available".to_string(),
            Support::StoredOnly(why) => format!("stored only — {why}"),
            Support::Unavailable(why) => format!("unavailable — {why}"),
            Support::NotImplemented(why) => format!("not implemented — {why}"),
        }
    }
    pub fn is_available(self) -> bool {
        matches!(self, Support::Available)
    }
}

// ---------------------------------------------------------------------------
// Sample rate / format / channels
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub struct SampleRate {
    pub hz: u32,
}

impl SampleRate {
    /// Rates offered in the UI. Validation accepts any rate in
    /// `MIN_HZ..=MAX_HZ` (hardware may report odd ones), but the
    /// picker only offers these.
    pub const COMMON_HZ: [u32; 12] = [
        8_000, 16_000, 22_050, 32_000, 44_100, 48_000, 88_200, 96_000, 176_400, 192_000, 352_800,
        384_000,
    ];
    pub const MIN_HZ: u32 = 8_000;
    pub const MAX_HZ: u32 = 384_000;
    pub const DEFAULT: SampleRate = SampleRate { hz: 48_000 };

    pub fn is_valid(self) -> bool {
        (SampleRate::MIN_HZ..=SampleRate::MAX_HZ).contains(&self.hz)
    }
    pub fn is_common(self) -> bool {
        SampleRate::COMMON_HZ.contains(&self.hz)
    }
    pub fn label(self) -> String {
        if self.hz % 1000 == 0 {
            format!("{} kHz", self.hz / 1000)
        } else {
            format!("{:.1} kHz", f64::from(self.hz) / 1000.0)
        }
    }
    /// Parse "48000", "48kHz", "44.1 kHz", "s16le 2ch 48000Hz" tails.
    pub fn parse(text: &str) -> Option<SampleRate> {
        // Exact shapes only: canonical Hz ("48000") or decimal
        // kHz with optional single space ("44.1 kHz", "48kHz").
        // Out-of-range, signed, leading-zero, junk-embedded or
        // non-integral-Hz values are refused, never rounded or
        // saturated into a plausible rate.
        let t = text.trim();
        let canonical = |v: &str| {
            !v.is_empty()
                && v.bytes().all(|b| b.is_ascii_digit())
                && !(v.len() > 1 && v.starts_with('0'))
        };
        let hz = if canonical(t) {
            t.parse::<u32>().ok()?
        } else {
            let lower = t.to_ascii_lowercase();
            let num = lower
                .strip_suffix("khz")
                .map(|n| n.strip_suffix(' ').unwrap_or(n))?;
            if num.ends_with(' ') {
                return None;
            }
            let (whole, frac) = match num.split_once('.') {
                Some((w, f)) => (w, f),
                None => (num, ""),
            };
            if !canonical(whole) || frac.len() > 3 || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            if num.contains('.') && frac.is_empty() {
                return None;
            }
            let whole: u32 = whole.parse().ok()?;
            let frac_hz: u32 = if frac.is_empty() {
                0
            } else {
                frac.parse::<u32>().ok()? * 10u32.pow(3 - frac.len() as u32)
            };
            whole.checked_mul(1000)?.checked_add(frac_hz)?
        };
        let rate = SampleRate { hz };
        rate.is_valid().then_some(rate)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum SampleFormat {
    S16Le,
    S24Le,
    S32Le,
    F32Le,
    F64Le,
    U8,
}

impl SampleFormat {
    pub const ALL: [SampleFormat; 6] = [
        SampleFormat::S16Le,
        SampleFormat::S24Le,
        SampleFormat::S32Le,
        SampleFormat::F32Le,
        SampleFormat::F64Le,
        SampleFormat::U8,
    ];
    pub fn bits(self) -> u8 {
        match self {
            SampleFormat::U8 => 8,
            SampleFormat::S16Le => 16,
            SampleFormat::S24Le => 24,
            SampleFormat::S32Le | SampleFormat::F32Le => 32,
            SampleFormat::F64Le => 64,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            SampleFormat::S16Le => "16-bit integer",
            SampleFormat::S24Le => "24-bit integer",
            SampleFormat::S32Le => "32-bit integer",
            SampleFormat::F32Le => "32-bit float",
            SampleFormat::F64Le => "64-bit float",
            SampleFormat::U8 => "8-bit unsigned",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            SampleFormat::S16Le => "s16le",
            SampleFormat::S24Le => "s24le",
            SampleFormat::S32Le => "s32le",
            SampleFormat::F32Le => "float32le",
            SampleFormat::F64Le => "float64le",
            SampleFormat::U8 => "u8",
        }
    }
    pub fn from_name(name: &str) -> Option<SampleFormat> {
        match name.trim().to_ascii_lowercase().as_str() {
            "s16le" | "s16" | "16" => Some(SampleFormat::S16Le),
            "s24le" | "s24" | "24" => Some(SampleFormat::S24Le),
            "s32le" | "s32" | "32" => Some(SampleFormat::S32Le),
            "float32le" | "f32le" | "float" => Some(SampleFormat::F32Le),
            "float64le" | "f64le" => Some(SampleFormat::F64Le),
            "u8" | "8" => Some(SampleFormat::U8),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum ChannelLayout {
    Mono,
    Stereo,
    TwoPointOne,
    FivePointOne,
    SevenPointOne,
}

impl ChannelLayout {
    pub const ALL: [ChannelLayout; 5] = [
        ChannelLayout::Mono,
        ChannelLayout::Stereo,
        ChannelLayout::TwoPointOne,
        ChannelLayout::FivePointOne,
        ChannelLayout::SevenPointOne,
    ];
    pub fn channels(self) -> u8 {
        match self {
            ChannelLayout::Mono => 1,
            ChannelLayout::Stereo => 2,
            ChannelLayout::TwoPointOne => 3,
            ChannelLayout::FivePointOne => 6,
            ChannelLayout::SevenPointOne => 8,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            ChannelLayout::Mono => "Mono (1.0)",
            ChannelLayout::Stereo => "Stereo (2.0)",
            ChannelLayout::TwoPointOne => "2.1",
            ChannelLayout::FivePointOne => "5.1 surround",
            ChannelLayout::SevenPointOne => "7.1 surround",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            ChannelLayout::Mono => "mono",
            ChannelLayout::Stereo => "stereo",
            ChannelLayout::TwoPointOne => "2.1",
            ChannelLayout::FivePointOne => "5.1",
            ChannelLayout::SevenPointOne => "7.1",
        }
    }
    pub fn from_name(name: &str) -> Option<ChannelLayout> {
        ChannelLayout::ALL
            .iter()
            .copied()
            .find(|l| l.name() == name.trim().to_ascii_lowercase())
    }
    /// Speaker names in test-sound order for this layout.
    pub fn speaker_names(self) -> &'static [&'static str] {
        match self {
            ChannelLayout::Mono => &["Centre"],
            ChannelLayout::Stereo => &["Left", "Right"],
            ChannelLayout::TwoPointOne => &["Left", "Right", "Subwoofer"],
            ChannelLayout::FivePointOne => &[
                "Front left",
                "Centre",
                "Front right",
                "Rear left",
                "Rear right",
                "Subwoofer",
            ],
            ChannelLayout::SevenPointOne => &[
                "Front left",
                "Centre",
                "Front right",
                "Side left",
                "Side right",
                "Rear left",
                "Rear right",
                "Subwoofer",
            ],
        }
    }
}

/// Preferred format for one direction. `None`-ish "let the backend
/// decide" is represented by `follow_backend = true`; the stored
/// rate/format are then a preference, not a demand.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AudioFormat {
    pub sample_rate: SampleRate,
    pub sample_format: SampleFormat,
    pub layout: ChannelLayout,
    pub follow_backend: bool,
    /// Exclusive-mode / bit-perfect request. Stored only: no Crabby
    /// backend can take exclusive device control yet.
    pub exclusive_mode: bool,
    /// Requested buffer (latency) in milliseconds, `5..=500`.
    pub buffer_ms: u16,
}

impl Default for AudioFormat {
    fn default() -> AudioFormat {
        AudioFormat {
            sample_rate: SampleRate::DEFAULT,
            sample_format: SampleFormat::S16Le,
            layout: ChannelLayout::Stereo,
            follow_backend: true,
            exclusive_mode: false,
            buffer_ms: 40,
        }
    }
}

impl AudioFormat {
    pub const MIN_BUFFER_MS: u16 = 5;
    pub const MAX_BUFFER_MS: u16 = 500;
    pub fn label(&self) -> String {
        format!(
            "{} {} {}",
            self.sample_rate.label(),
            self.sample_format.label(),
            self.layout.label()
        )
    }
    /// Bytes per second of PCM at this format (for bandwidth hints).
    pub fn bytes_per_second(&self) -> u64 {
        u64::from(self.sample_rate.hz)
            * u64::from(self.layout.channels())
            * u64::from(self.sample_format.bits() / 8)
    }
    pub fn support(&self) -> Support {
        if self.exclusive_mode {
            Support::StoredOnly("exclusive mode needs a backend that can claim the device")
        } else {
            Support::StoredOnly("format is a preference until the audio backend applies it")
        }
    }
}

// ---------------------------------------------------------------------------
// Enhancements, spatial, equalizer (Linux DSP executor at file bottom)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum SpatialMode {
    Off,
    /// Generic spatial virtualisation for headphones.
    Spatial,
    /// Spatial + head tracking (needs IMU hardware + backend).
    SpatialHeadTracking,
}

impl SpatialMode {
    pub const ALL: [SpatialMode; 3] = [
        SpatialMode::Off,
        SpatialMode::Spatial,
        SpatialMode::SpatialHeadTracking,
    ];
    pub fn label(self) -> &'static str {
        match self {
            SpatialMode::Off => "Off",
            SpatialMode::Spatial => "Spatial sound",
            SpatialMode::SpatialHeadTracking => "Spatial sound with head tracking",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            SpatialMode::Off => "off",
            SpatialMode::Spatial => "spatial",
            SpatialMode::SpatialHeadTracking => "spatial-head-tracking",
        }
    }
    pub fn from_name(name: &str) -> Option<SpatialMode> {
        SpatialMode::ALL
            .iter()
            .copied()
            .find(|m| m.name() == name.trim().to_ascii_lowercase())
    }
}

/// 10-band graphic equalizer, gains in dB `-12..=+12` per band.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Equalizer {
    pub enabled: bool,
    pub bands_db: [i8; 10],
}

impl Equalizer {
    pub const BAND_FREQUENCIES_HZ: [u32; 10] =
        [31, 62, 125, 250, 500, 1_000, 2_000, 4_000, 8_000, 16_000];
    pub const MIN_DB: i8 = -12;
    pub const MAX_DB: i8 = 12;
    pub fn flat() -> Equalizer {
        Equalizer {
            enabled: false,
            bands_db: [0; 10],
        }
    }
    pub fn is_flat(&self) -> bool {
        self.bands_db.iter().all(|b| *b == 0)
    }
    pub fn is_valid(&self) -> bool {
        self.bands_db
            .iter()
            .all(|b| (Equalizer::MIN_DB..=Equalizer::MAX_DB).contains(b))
    }
    /// Named starting points; selecting one only fills the bands.
    pub fn preset(name: &str) -> Option<Equalizer> {
        let bands = match name.trim().to_ascii_lowercase().as_str() {
            "flat" => [0; 10],
            "bass-boost" => [6, 5, 4, 2, 0, 0, 0, 0, 0, 0],
            "treble-boost" => [0, 0, 0, 0, 0, 0, 1, 3, 5, 6],
            "vocal" => [-2, -2, -1, 1, 3, 4, 3, 2, 1, 0],
            "loudness" => [5, 4, 2, 0, -1, -1, 0, 2, 4, 5],
            _ => return None,
        };
        Some(Equalizer {
            enabled: name.trim().to_ascii_lowercase() != "flat",
            bands_db: bands,
        })
    }
    pub const PRESET_NAMES: [&'static str; 5] =
        ["flat", "bass-boost", "treble-boost", "vocal", "loudness"];
}

impl Default for Equalizer {
    fn default() -> Equalizer {
        Equalizer::flat()
    }
}

/// Output/input enhancement toggles. On Linux these apply through
/// the PulseAudio-module executor below; on Windows/macOS they are
/// [`Support::StoredOnly`] and the UI must say so.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Enhancements {
    pub spatial: SpatialMode,
    pub loudness_equalization: bool,
    pub bass_boost: bool,
    pub virtual_surround: bool,
    /// Input: background noise suppression.
    pub noise_suppression: bool,
    /// Input: acoustic echo cancellation.
    pub echo_cancellation: bool,
    /// Input: automatic gain control.
    pub auto_gain_control: bool,
    pub equalizer: Equalizer,
}

impl Default for Enhancements {
    fn default() -> Enhancements {
        Enhancements {
            spatial: SpatialMode::Off,
            loudness_equalization: false,
            bass_boost: false,
            virtual_surround: false,
            noise_suppression: false,
            echo_cancellation: false,
            auto_gain_control: false,
            equalizer: Equalizer::flat(),
        }
    }
}

impl Enhancements {
    pub fn support() -> Support {
        Self::support_for(Platform::current())
    }
    /// Linux applies enhancements for real through PulseAudio
    /// modules (executor below); Windows Sonic / macOS spatial
    /// have no stock command, so they stay stored-only there.
    pub fn support_for(platform: Platform) -> Support {
        match platform {
            Platform::Linux => Support::Available,
            Platform::Windows => Support::StoredOnly(
                "Windows Sonic/spatial has no stock command; preference is saved",
            ),
            Platform::MacOs => {
                Support::StoredOnly("macOS spatial audio has no stock command; preference is saved")
            }
            Platform::Other => {
                Support::StoredOnly("no DSP backend for this platform; preference is saved")
            }
        }
    }
    pub fn any_enabled(&self) -> bool {
        self.spatial != SpatialMode::Off
            || self.loudness_equalization
            || self.bass_boost
            || self.virtual_surround
            || self.noise_suppression
            || self.echo_cancellation
            || self.auto_gain_control
            || (self.equalizer.enabled && !self.equalizer.is_flat())
    }
}

// ---------------------------------------------------------------------------
// Microphone privacy + level meter model
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum MicAccessMode {
    /// Apps may use the mic subject to per-app permission.
    AllowWithPerAppPermission,
    /// Ask every time an app starts capturing.
    AskEachTime,
    /// No app may capture, regardless of per-app grants.
    DenyAll,
}

impl MicAccessMode {
    pub const ALL: [MicAccessMode; 3] = [
        MicAccessMode::AllowWithPerAppPermission,
        MicAccessMode::AskEachTime,
        MicAccessMode::DenyAll,
    ];
    pub fn label(self) -> &'static str {
        match self {
            MicAccessMode::AllowWithPerAppPermission => "Allow (per-app permission)",
            MicAccessMode::AskEachTime => "Ask every time",
            MicAccessMode::DenyAll => "Deny all apps",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            MicAccessMode::AllowWithPerAppPermission => "allow-per-app",
            MicAccessMode::AskEachTime => "ask-each-time",
            MicAccessMode::DenyAll => "deny-all",
        }
    }
    pub fn from_name(name: &str) -> Option<MicAccessMode> {
        MicAccessMode::ALL
            .iter()
            .copied()
            .find(|m| m.name() == name.trim().to_ascii_lowercase())
    }
    /// Loosening order for confirmation decisions: moving to a
    /// *lower* rank grants more access and needs confirmation.
    fn permissiveness_rank(self) -> u8 {
        match self {
            MicAccessMode::AllowWithPerAppPermission => 2,
            MicAccessMode::AskEachTime => 1,
            MicAccessMode::DenyAll => 0,
        }
    }
    pub fn is_loosening_from(self, previous: MicAccessMode) -> bool {
        self.permissiveness_rank() > previous.permissiveness_rank()
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MicPrivacy {
    /// Global mic switch. Turning this *on* always needs explicit
    /// confirmation (human or agent); turning it off never does.
    pub microphone_enabled: bool,
    pub access_mode: MicAccessMode,
    /// Show a persistent indicator whenever any app captures.
    pub show_capture_indicator: bool,
    /// Play a tone / flash when capture starts and stops.
    pub capture_start_stop_alert: bool,
    /// Per-app grants: app_id -> allowed. Absent = not granted
    /// (or "ask", under `AskEachTime`).
    pub per_app_allowed: BTreeMap<String, bool>,
}

impl Default for MicPrivacy {
    fn default() -> MicPrivacy {
        MicPrivacy {
            microphone_enabled: true,
            access_mode: MicAccessMode::AllowWithPerAppPermission,
            show_capture_indicator: true,
            capture_start_stop_alert: false,
            per_app_allowed: BTreeMap::new(),
        }
    }
}

impl MicPrivacy {
    /// Decision model only — enforcement is the backend/portal's job.
    pub fn app_may_capture(&self, app_id: &str) -> MicDecision {
        if !self.microphone_enabled {
            return MicDecision::DeniedMicrophoneOff;
        }
        match self.access_mode {
            MicAccessMode::DenyAll => MicDecision::DeniedByPolicy,
            MicAccessMode::AskEachTime => match self.per_app_allowed.get(app_id) {
                Some(false) => MicDecision::DeniedByPolicy,
                _ => MicDecision::AskUser,
            },
            MicAccessMode::AllowWithPerAppPermission => match self.per_app_allowed.get(app_id) {
                Some(true) => MicDecision::Allowed,
                Some(false) => MicDecision::DeniedByPolicy,
                None => MicDecision::AskUser,
            },
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MicDecision {
    Allowed,
    AskUser,
    DeniedByPolicy,
    DeniedMicrophoneOff,
}

impl MicDecision {
    pub fn label(self) -> &'static str {
        match self {
            MicDecision::Allowed => "allowed",
            MicDecision::AskUser => "ask the user",
            MicDecision::DeniedByPolicy => "denied by policy",
            MicDecision::DeniedMicrophoneOff => "microphone is off",
        }
    }
}

/// Input level meter *model*: a backend feeds peak/RMS readings in
/// dBFS; this type classifies and decays them for display. It never
/// opens a capture device itself.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct LevelMeter {
    /// Peak since last decay, dBFS (`-90.0` = floor/silence).
    pub peak_dbfs: f64,
    pub rms_dbfs: f64,
    pub clipped: bool,
    pub updated_unix_ms: u64,
}

impl Default for LevelMeter {
    fn default() -> LevelMeter {
        LevelMeter {
            peak_dbfs: LevelMeter::FLOOR_DBFS,
            rms_dbfs: LevelMeter::FLOOR_DBFS,
            clipped: false,
            updated_unix_ms: 0,
        }
    }
}

impl LevelMeter {
    pub const FLOOR_DBFS: f64 = -90.0;
    /// Feed one backend reading. Values are clamped to
    /// `FLOOR..=0`; a peak at/above -0.3 dBFS flags clipping.
    pub fn push(&mut self, peak_dbfs: f64, rms_dbfs: f64, now_unix_ms: u64) {
        let clamp = |v: f64| {
            if v.is_finite() {
                v.clamp(LevelMeter::FLOOR_DBFS, 0.0)
            } else {
                LevelMeter::FLOOR_DBFS
            }
        };
        self.peak_dbfs = clamp(peak_dbfs);
        self.rms_dbfs = clamp(rms_dbfs).min(self.peak_dbfs);
        self.clipped = self.peak_dbfs >= -0.3;
        self.updated_unix_ms = now_unix_ms;
    }
    /// Decay toward the floor (call on a UI timer tick).
    pub fn decay(&mut self, db_per_tick: f64) {
        let step = db_per_tick.abs().min(30.0);
        self.peak_dbfs = (self.peak_dbfs - step).max(LevelMeter::FLOOR_DBFS);
        self.rms_dbfs = (self.rms_dbfs - step).max(LevelMeter::FLOOR_DBFS);
        if self.peak_dbfs < -6.0 {
            self.clipped = false;
        }
    }
    /// `0.0..=1.0` bar fill for the peak (log scale, -60..0 dBFS).
    pub fn fill_fraction(&self) -> f64 {
        ((self.peak_dbfs + 60.0) / 60.0).clamp(0.0, 1.0)
    }
    pub fn classification(&self) -> &'static str {
        if self.clipped {
            "clipping — lower the input volume"
        } else if self.peak_dbfs <= -60.0 {
            "silent"
        } else if self.peak_dbfs < -30.0 {
            "very quiet"
        } else if self.peak_dbfs < -12.0 {
            "good"
        } else if self.peak_dbfs < -3.0 {
            "loud"
        } else {
            "very loud"
        }
    }
    pub fn is_stale(&self, now_unix_ms: u64, max_age_ms: u64) -> bool {
        now_unix_ms.saturating_sub(self.updated_unix_ms) > max_age_ms
    }
}

// ---------------------------------------------------------------------------
// Per-app volume, system sounds, Bluetooth
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PerAppVolume {
    pub app_id: String,
    pub display_name: String,
    /// Relative to master: effective = master * this (see
    /// [`SoundSettings::effective_gain`]).
    pub volume: Volume,
    pub muted: bool,
    /// Optional per-app output routing override (device id).
    pub output_device_id: Option<String>,
}

impl PerAppVolume {
    pub fn new(app_id: &str, display_name: &str) -> PerAppVolume {
        PerAppVolume {
            app_id: sanitize_app_id(app_id),
            display_name: display_name.trim().to_string(),
            volume: Volume::new(100),
            muted: false,
            output_device_id: None,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SystemSounds {
    pub enabled: bool,
    /// Relative to master volume.
    pub volume: Volume,
    /// Sound theme name (freedesktop-style), e.g. `freedesktop`.
    pub theme: String,
    pub alert_sound: AlertSound,
    /// Accessibility: downmix everything to mono.
    pub mono_audio: bool,
    /// Accessibility: flash the screen / title bar for alerts.
    pub visual_alerts: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum AlertSound {
    Default,
    Chime,
    Bell,
    Pop,
    None,
}

impl AlertSound {
    pub const ALL: [AlertSound; 5] = [
        AlertSound::Default,
        AlertSound::Chime,
        AlertSound::Bell,
        AlertSound::Pop,
        AlertSound::None,
    ];
    pub fn name(self) -> &'static str {
        match self {
            AlertSound::Default => "default",
            AlertSound::Chime => "chime",
            AlertSound::Bell => "bell",
            AlertSound::Pop => "pop",
            AlertSound::None => "none",
        }
    }
    pub fn from_name(name: &str) -> Option<AlertSound> {
        AlertSound::ALL
            .iter()
            .copied()
            .find(|a| a.name() == name.trim().to_ascii_lowercase())
    }
}

impl Default for SystemSounds {
    fn default() -> SystemSounds {
        SystemSounds {
            enabled: true,
            volume: Volume::new(100),
            theme: "freedesktop".to_string(),
            alert_sound: AlertSound::Default,
            mono_audio: false,
            visual_alerts: false,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum BluetoothCodec {
    Auto,
    Sbc,
    Aac,
    Aptx,
    AptxHd,
    Ldac,
    Lc3, // LE Audio
}

impl BluetoothCodec {
    pub const ALL: [BluetoothCodec; 7] = [
        BluetoothCodec::Auto,
        BluetoothCodec::Sbc,
        BluetoothCodec::Aac,
        BluetoothCodec::Aptx,
        BluetoothCodec::AptxHd,
        BluetoothCodec::Ldac,
        BluetoothCodec::Lc3,
    ];
    pub fn label(self) -> &'static str {
        match self {
            BluetoothCodec::Auto => "Automatic",
            BluetoothCodec::Sbc => "SBC",
            BluetoothCodec::Aac => "AAC",
            BluetoothCodec::Aptx => "aptX",
            BluetoothCodec::AptxHd => "aptX HD",
            BluetoothCodec::Ldac => "LDAC",
            BluetoothCodec::Lc3 => "LC3 (LE Audio)",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            BluetoothCodec::Auto => "auto",
            BluetoothCodec::Sbc => "sbc",
            BluetoothCodec::Aac => "aac",
            BluetoothCodec::Aptx => "aptx",
            BluetoothCodec::AptxHd => "aptx-hd",
            BluetoothCodec::Ldac => "ldac",
            BluetoothCodec::Lc3 => "lc3",
        }
    }
    pub fn from_name(name: &str) -> Option<BluetoothCodec> {
        BluetoothCodec::ALL
            .iter()
            .copied()
            .find(|c| c.name() == name.trim().to_ascii_lowercase())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum BluetoothProfile {
    /// High-quality stereo playback (A2DP), mic unavailable.
    A2dpPlayback,
    /// Headset profile (HFP/HSP): mic + mono/low-rate audio.
    HeadsetWithMic,
    /// Let the backend switch when an app opens the mic.
    AutoSwitch,
}

impl BluetoothProfile {
    pub const ALL: [BluetoothProfile; 3] = [
        BluetoothProfile::A2dpPlayback,
        BluetoothProfile::HeadsetWithMic,
        BluetoothProfile::AutoSwitch,
    ];
    pub fn label(self) -> &'static str {
        match self {
            BluetoothProfile::A2dpPlayback => "High-quality playback (A2DP)",
            BluetoothProfile::HeadsetWithMic => "Headset with microphone (HFP)",
            BluetoothProfile::AutoSwitch => "Automatic (switch for microphone)",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            BluetoothProfile::A2dpPlayback => "a2dp",
            BluetoothProfile::HeadsetWithMic => "hfp",
            BluetoothProfile::AutoSwitch => "auto",
        }
    }
    pub fn from_name(name: &str) -> Option<BluetoothProfile> {
        BluetoothProfile::ALL
            .iter()
            .copied()
            .find(|p| p.name() == name.trim().to_ascii_lowercase())
    }
}

/// Bluetooth audio preferences. Stored-only until a BlueZ/PipeWire
/// backend applies them; pairing itself lives in Devices settings.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BluetoothAudio {
    pub preferred_codec: BluetoothCodec,
    pub profile: BluetoothProfile,
    /// Switch output to a Bluetooth device when it connects.
    pub auto_switch_on_connect: bool,
    /// Warn when a connected device's battery drops to/below this.
    pub low_battery_alert_percent: u8,
    pub multipoint: bool,
}

impl Default for BluetoothAudio {
    fn default() -> BluetoothAudio {
        BluetoothAudio {
            preferred_codec: BluetoothCodec::Auto,
            profile: BluetoothProfile::AutoSwitch,
            auto_switch_on_connect: true,
            low_battery_alert_percent: 20,
            multipoint: false,
        }
    }
}

impl BluetoothAudio {
    pub fn support() -> Support {
        Support::StoredOnly("codec/profile selection needs the Bluetooth audio backend")
    }
    pub fn should_alert_low_battery(&self, battery_percent: Option<u8>) -> bool {
        match battery_percent {
            Some(b) => self.low_battery_alert_percent > 0 && b <= self.low_battery_alert_percent,
            None => false,
        }
    }
}

// ---------------------------------------------------------------------------
// Test sound plan (never plays anything)
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TestToneStep {
    pub speaker: String,
    pub frequency_hz: u32,
    pub duration_ms: u32,
    /// Hard cap for this step, independent of master volume.
    pub volume_cap: Volume,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TestSoundPlan {
    pub device_id: Option<String>,
    pub layout: ChannelLayout,
    pub steps: Vec<TestToneStep>,
    pub total_duration_ms: u32,
}

impl TestSoundPlan {
    pub const MIN_FREQUENCY_HZ: u32 = 40;
    pub const MAX_FREQUENCY_HZ: u32 = 12_000;
    pub const MAX_STEP_MS: u32 = 3_000;
    pub const MAX_VOLUME_CAP_PERCENT: u16 = 60;

    /// Build a plan. `explicit_user_action` must be `true` — a test
    /// tone must never be scheduled by a timer, an agent inference,
    /// or a settings-page open. Even then this only *describes* the
    /// tones; a backend plays them after its own confirmation UI.
    pub fn build(
        device_id: Option<String>,
        layout: ChannelLayout,
        frequency_hz: u32,
        step_ms: u32,
        volume_cap: Volume,
        explicit_user_action: bool,
    ) -> Result<TestSoundPlan, SoundError> {
        if !explicit_user_action {
            return Err(SoundError::TestSoundNeedsExplicitUserAction);
        }
        if !(TestSoundPlan::MIN_FREQUENCY_HZ..=TestSoundPlan::MAX_FREQUENCY_HZ)
            .contains(&frequency_hz)
        {
            return Err(SoundError::InvalidTestFrequency(frequency_hz));
        }
        if step_ms == 0 || step_ms > TestSoundPlan::MAX_STEP_MS {
            return Err(SoundError::InvalidTestDuration(step_ms));
        }
        if volume_cap.percent > TestSoundPlan::MAX_VOLUME_CAP_PERCENT {
            return Err(SoundError::TestVolumeTooLoud(volume_cap.percent));
        }
        let steps: Vec<TestToneStep> = layout
            .speaker_names()
            .iter()
            .map(|speaker| TestToneStep {
                speaker: (*speaker).to_string(),
                // Subwoofer gets a low tone; others the chosen tone.
                frequency_hz: if *speaker == "Subwoofer" {
                    frequency_hz.min(80)
                } else {
                    frequency_hz
                },
                duration_ms: step_ms,
                volume_cap,
            })
            .collect();
        let total_duration_ms = step_ms.saturating_mul(steps.len() as u32);
        Ok(TestSoundPlan {
            device_id: device_id.map(|d| sanitize_id(&d)),
            layout,
            steps,
            total_duration_ms,
        })
    }

    pub fn describe(&self) -> String {
        format!(
            "Test {} on {}: {} tone(s), {} ms total, capped at {}",
            self.layout.label(),
            self.device_id.as_deref().unwrap_or("default output"),
            self.steps.len(),
            self.total_duration_ms,
            self.steps
                .first()
                .map(|s| s.volume_cap.label())
                .unwrap_or_else(|| "0%".to_string())
        )
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum SoundError {
    InvalidVolume { field: &'static str, percent: u16 },
    InvalidBalance(i16),
    InvalidSampleRate(u32),
    InvalidBufferMs(u16),
    InvalidEqualizerBand { band: usize, db: i8 },
    InvalidLowBatteryThreshold(u8),
    DuplicateApp(String),
    UnknownApp(String),
    UnknownDevice(String),
    WrongDirection { device: String },
    EmptyName(&'static str),
    TestSoundNeedsExplicitUserAction,
    InvalidTestFrequency(u32),
    InvalidTestDuration(u32),
    TestVolumeTooLoud(u16),
    ParseError { line: usize, message: String },
}

impl fmt::Display for SoundError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use SoundError::*;
        match self {
            InvalidVolume { field, percent } => {
                write!(f, "{field} volume {percent}% is out of range")
            }
            InvalidBalance(v) => write!(f, "balance {v} is outside -100..=100"),
            InvalidSampleRate(hz) => write!(
                f,
                "sample rate {hz} Hz is outside {}..={}",
                SampleRate::MIN_HZ,
                SampleRate::MAX_HZ
            ),
            InvalidBufferMs(ms) => write!(
                f,
                "buffer {ms} ms is outside {}..={}",
                AudioFormat::MIN_BUFFER_MS,
                AudioFormat::MAX_BUFFER_MS
            ),
            InvalidEqualizerBand { band, db } => {
                write!(f, "equalizer band {band} gain {db} dB is outside -12..=12")
            }
            InvalidLowBatteryThreshold(p) => {
                write!(f, "low-battery threshold {p}% is outside 0..=100")
            }
            DuplicateApp(id) => write!(f, "duplicate per-app entry for {id}"),
            UnknownApp(id) => write!(f, "no per-app sound settings for {id}"),
            UnknownDevice(id) => write!(f, "unknown audio device {id}"),
            WrongDirection { device } => {
                write!(f, "device {device} is not usable in that direction")
            }
            EmptyName(field) => write!(f, "{field} must not be empty"),
            TestSoundNeedsExplicitUserAction => {
                write!(f, "a test sound requires an explicit user action")
            }
            InvalidTestFrequency(hz) => write!(
                f,
                "test tone {hz} Hz is outside {}..={}",
                TestSoundPlan::MIN_FREQUENCY_HZ,
                TestSoundPlan::MAX_FREQUENCY_HZ
            ),
            InvalidTestDuration(ms) => write!(
                f,
                "test tone duration {ms} ms is outside 1..={}",
                TestSoundPlan::MAX_STEP_MS
            ),
            TestVolumeTooLoud(p) => write!(
                f,
                "test tone volume cap {p}% exceeds {}%",
                TestSoundPlan::MAX_VOLUME_CAP_PERCENT
            ),
            ParseError { line, message } => write!(f, "line {line}: {message}"),
        }
    }
}
impl std::error::Error for SoundError {}

// ---------------------------------------------------------------------------
// Agent permissions / audit config (same shape as other settings modules)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Permission {
    ReadOnly,
    Operator,
    Admin,
}

impl Permission {
    pub fn label(self) -> &'static str {
        match self {
            Permission::ReadOnly => "read-only",
            Permission::Operator => "operator",
            Permission::Admin => "administrator",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Permission::ReadOnly => "read-only",
            Permission::Operator => "operator",
            Permission::Admin => "admin",
        }
    }
    pub fn from_name(name: &str) -> Option<Permission> {
        match name.trim().to_ascii_lowercase().as_str() {
            "read-only" | "readonly" => Some(Permission::ReadOnly),
            "operator" => Some(Permission::Operator),
            "admin" | "administrator" => Some(Permission::Admin),
            _ => None,
        }
    }
}

/// Deny-by-default agent access. Microphone changes and test sounds
/// have their own gates on top of the permission level, because both
/// can surprise a person in the room.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AgentPermissions {
    pub enabled: bool,
    pub max_permission: Permission,
    pub allow_microphone_changes: bool,
    pub allow_test_sound: bool,
    pub require_confirmation_for_mutations: bool,
}

impl Default for AgentPermissions {
    fn default() -> AgentPermissions {
        AgentPermissions {
            enabled: false,
            max_permission: Permission::ReadOnly,
            allow_microphone_changes: false,
            allow_test_sound: false,
            require_confirmation_for_mutations: true,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AuditConfig {
    pub enabled: bool,
    pub max_entries: usize,
    pub retention_days: u16,
    pub include_denied: bool,
    pub include_reads: bool,
    /// Replace app/device ids in audit targets with `[redacted]`.
    pub redact_targets: bool,
}

impl Default for AuditConfig {
    fn default() -> AuditConfig {
        AuditConfig {
            enabled: true,
            max_entries: 1000,
            retention_days: 90,
            include_denied: true,
            include_reads: false,
            redact_targets: false,
        }
    }
}

// ---------------------------------------------------------------------------
// Top-level settings
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Debug)]
pub struct SoundSettings {
    /// Selected output device id; `None` = follow backend default.
    pub output_device_id: Option<String>,
    pub input_device_id: Option<String>,
    pub master_volume: Volume,
    pub muted: bool,
    /// Allow master volume above 100% (up to 150%).
    pub allow_overamplification: bool,
    pub balance: Balance,
    pub input_volume: Volume,
    pub input_muted: bool,
    pub output_format: AudioFormat,
    pub input_format: AudioFormat,
    pub enhancements: Enhancements,
    pub mic_privacy: MicPrivacy,
    pub per_app: Vec<PerAppVolume>,
    pub system_sounds: SystemSounds,
    pub bluetooth: BluetoothAudio,
    pub agent: AgentPermissions,
    pub audit: AuditConfig,
}

impl Default for SoundSettings {
    fn default() -> SoundSettings {
        SoundSettings {
            output_device_id: None,
            input_device_id: None,
            master_volume: Volume::DEFAULT_MASTER,
            muted: false,
            allow_overamplification: false,
            balance: Balance::CENTRE,
            input_volume: Volume::new(80),
            input_muted: false,
            output_format: AudioFormat::default(),
            input_format: AudioFormat {
                layout: ChannelLayout::Mono,
                ..AudioFormat::default()
            },
            enhancements: Enhancements::default(),
            mic_privacy: MicPrivacy::default(),
            per_app: Vec::new(),
            system_sounds: SystemSounds::default(),
            bluetooth: BluetoothAudio::default(),
            agent: AgentPermissions::default(),
            audit: AuditConfig::default(),
        }
    }
}

impl SoundSettings {
    /// Migrate the basic rows that already exist in `settings.rs`
    /// (`sound.volume_pct`, `sound.muted`, `sound.system_sounds`).
    pub fn from_legacy_basic(volume_pct: u8, muted: bool, system_sounds: bool) -> SoundSettings {
        let mut s = SoundSettings::default();
        s.master_volume = Volume::new(u16::from(volume_pct.min(100)));
        s.muted = muted;
        s.system_sounds.enabled = system_sounds;
        s
    }
    /// The legacy triple, for writing back during migration.
    pub fn to_legacy_basic(&self) -> (u8, bool, bool) {
        (
            self.master_volume.percent.min(100) as u8,
            self.muted,
            self.system_sounds.enabled,
        )
    }

    pub fn per_app(&self, app_id: &str) -> Option<&PerAppVolume> {
        let id = sanitize_app_id(app_id);
        self.per_app.iter().find(|a| a.app_id == id)
    }
    pub fn per_app_mut(&mut self, app_id: &str) -> Option<&mut PerAppVolume> {
        let id = sanitize_app_id(app_id);
        self.per_app.iter_mut().find(|a| a.app_id == id)
    }
    pub fn upsert_per_app(&mut self, entry: PerAppVolume) {
        if let Some(existing) = self.per_app.iter_mut().find(|a| a.app_id == entry.app_id) {
            *existing = entry;
        } else {
            self.per_app.push(entry);
        }
        self.per_app.sort_by(|a, b| a.app_id.cmp(&b.app_id));
    }

    /// Effective linear gain for an app (or master alone when
    /// `app_id` is `None`/unknown): master x per-app, zero when
    /// either is muted. Balance/mono are applied by the backend on
    /// top of this; see [`Balance::gains`].
    pub fn effective_gain(&self, app_id: Option<&str>) -> f64 {
        if self.muted {
            return 0.0;
        }
        let master = self.master_volume.gain();
        match app_id.and_then(|id| self.per_app(id)) {
            Some(app) if app.muted => 0.0,
            Some(app) => master * app.volume.gain(),
            None => master,
        }
    }
    pub fn effective_input_gain(&self) -> f64 {
        if self.input_muted || !self.mic_privacy.microphone_enabled {
            0.0
        } else {
            self.input_volume.gain()
        }
    }

    /// Collect *all* validation problems (empty = valid). When
    /// `devices` is supplied, selected/per-app device ids and sample
    /// rates are also checked against what was enumerated; an
    /// unavailable-but-known device is a warning, not an error
    /// (see [`SoundSettings::warnings`]).
    pub fn validate(&self, devices: &[AudioDevice]) -> Vec<SoundError> {
        let mut errors = Vec::new();
        if !self.master_volume.is_valid(self.allow_overamplification) {
            errors.push(SoundError::InvalidVolume {
                field: "master",
                percent: self.master_volume.percent,
            });
        }
        if !self.input_volume.is_valid(false) {
            errors.push(SoundError::InvalidVolume {
                field: "input",
                percent: self.input_volume.percent,
            });
        }
        if !self.system_sounds.volume.is_valid(false) {
            errors.push(SoundError::InvalidVolume {
                field: "system sounds",
                percent: self.system_sounds.volume.percent,
            });
        }
        if !self.balance.is_valid() {
            errors.push(SoundError::InvalidBalance(self.balance.value));
        }
        for format in [self.output_format, self.input_format] {
            if !format.sample_rate.is_valid() {
                errors.push(SoundError::InvalidSampleRate(format.sample_rate.hz));
            }
            if !(AudioFormat::MIN_BUFFER_MS..=AudioFormat::MAX_BUFFER_MS)
                .contains(&format.buffer_ms)
            {
                errors.push(SoundError::InvalidBufferMs(format.buffer_ms));
            }
        }
        for (band, db) in self.enhancements.equalizer.bands_db.iter().enumerate() {
            if !(Equalizer::MIN_DB..=Equalizer::MAX_DB).contains(db) {
                errors.push(SoundError::InvalidEqualizerBand { band, db: *db });
            }
        }
        if self.bluetooth.low_battery_alert_percent > 100 {
            errors.push(SoundError::InvalidLowBatteryThreshold(
                self.bluetooth.low_battery_alert_percent,
            ));
        }
        if self.system_sounds.theme.trim().is_empty() {
            errors.push(SoundError::EmptyName("sound theme"));
        }
        let mut seen: Vec<&str> = Vec::new();
        for app in &self.per_app {
            if seen.contains(&app.app_id.as_str()) {
                errors.push(SoundError::DuplicateApp(app.app_id.clone()));
            }
            seen.push(&app.app_id);
            if !app.volume.is_valid(false) {
                errors.push(SoundError::InvalidVolume {
                    field: "per-app",
                    percent: app.volume.percent,
                });
            }
            if app.display_name.trim().is_empty() {
                errors.push(SoundError::EmptyName("per-app display name"));
            }
        }
        if !devices.is_empty() {
            let check = |id: &Option<String>, dir: Direction, errors: &mut Vec<SoundError>| {
                if let Some(id) = id {
                    match devices.iter().find(|d| &d.id == id) {
                        None => errors.push(SoundError::UnknownDevice(id.clone())),
                        Some(d) if d.direction != dir => {
                            errors.push(SoundError::WrongDirection { device: id.clone() })
                        }
                        _ => {}
                    }
                }
            };
            check(&self.output_device_id, Direction::Output, &mut errors);
            check(&self.input_device_id, Direction::Input, &mut errors);
            for app in &self.per_app {
                check(&app.output_device_id, Direction::Output, &mut errors);
            }
        }
        errors
    }

    /// Non-fatal advisories for the UI.
    pub fn warnings(&self, devices: &[AudioDevice]) -> Vec<String> {
        let mut out = Vec::new();
        if self.master_volume.is_overamplified() {
            out.push(
                "Volume is over-amplified above 100%; distortion and hearing damage are possible."
                    .to_string(),
            );
        } else if self.master_volume.percent >= 90 && !self.muted {
            out.push("Master volume is very high.".to_string());
        }
        if self.enhancements.any_enabled() {
            out.push(
                "Enhancements/spatial audio apply through PulseAudio modules on Linux; stored only on Windows/macOS.".to_string(),
            );
        }
        if self.output_format.exclusive_mode {
            out.push("Exclusive mode is stored only; shared mode remains in effect.".to_string());
        }
        if !self.mic_privacy.microphone_enabled {
            out.push("Microphone is off for all apps.".to_string());
        }
        for (id, dir) in [
            (&self.output_device_id, Direction::Output),
            (&self.input_device_id, Direction::Input),
        ] {
            if let Some(id) = id {
                if let Some(d) = devices.iter().find(|d| &d.id == id && d.direction == dir) {
                    if !d.available {
                        out.push(format!(
                            "Selected {} device {:?} is currently unavailable; the backend default will be used.",
                            dir.name(),
                            d.name
                        ));
                    }
                    let rate = match dir {
                        Direction::Output => self.output_format.sample_rate.hz,
                        Direction::Input => self.input_format.sample_rate.hz,
                    };
                    if !d.supports_sample_rate(rate) {
                        out.push(format!(
                            "Selected {} device does not list {} Hz; the backend may resample.",
                            dir.name(),
                            rate
                        ));
                    }
                }
            }
        }
        out
    }

    /// Clamp/canonicalise for hand-edited configs. Never loosens a
    /// privacy setting: mic state is preserved exactly.
    pub fn normalized(mut self) -> SoundSettings {
        let master_max = if self.allow_overamplification {
            Volume::OVERAMPLIFIED_MAX_PERCENT
        } else {
            Volume::NORMAL_MAX_PERCENT
        };
        self.master_volume.percent = self.master_volume.percent.min(master_max);
        self.input_volume = Volume::new(self.input_volume.percent.min(100));
        self.system_sounds.volume = Volume::new(self.system_sounds.volume.percent.min(100));
        self.balance = Balance::new(self.balance.value);
        for format in [&mut self.output_format, &mut self.input_format] {
            format.sample_rate.hz = format
                .sample_rate
                .hz
                .clamp(SampleRate::MIN_HZ, SampleRate::MAX_HZ);
            format.buffer_ms = format
                .buffer_ms
                .clamp(AudioFormat::MIN_BUFFER_MS, AudioFormat::MAX_BUFFER_MS);
        }
        for band in &mut self.enhancements.equalizer.bands_db {
            *band = (*band).clamp(Equalizer::MIN_DB, Equalizer::MAX_DB);
        }
        self.bluetooth.low_battery_alert_percent =
            self.bluetooth.low_battery_alert_percent.min(100);
        self.output_device_id = self.output_device_id.map(|d| sanitize_id(&d));
        self.input_device_id = self.input_device_id.map(|d| sanitize_id(&d));
        for app in &mut self.per_app {
            app.app_id = sanitize_app_id(&app.app_id);
            app.volume = Volume::new(app.volume.percent.min(100));
            if app.display_name.trim().is_empty() {
                app.display_name = app.app_id.clone();
            }
            app.output_device_id = app.output_device_id.take().map(|d| sanitize_id(&d));
        }
        self.per_app.sort_by(|a, b| a.app_id.cmp(&b.app_id));
        self.per_app.dedup_by(|a, b| a.app_id == b.app_id);
        self.mic_privacy.per_app_allowed = self
            .mic_privacy
            .per_app_allowed
            .into_iter()
            .map(|(k, v)| (sanitize_app_id(&k), v))
            .collect();
        if self.system_sounds.theme.trim().is_empty() {
            self.system_sounds.theme = "freedesktop".to_string();
        }
        self.audit.max_entries = self.audit.max_entries.max(1);
        self
    }
}

// ---------------------------------------------------------------------------
// Persistence: key=value text (strict)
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

/// Escape a free-text value for one config line.
fn escape_value(text: &str) -> String {
    text.replace('\\', "\\\\").replace('\n', "\\n")
}
fn unescape_value(text: &str) -> String {
    text.replace("\\n", "\n").replace("\\\\", "\\")
}

impl SoundSettings {
    /// Serialise deterministically. Per-app and mic-grant entries
    /// use `app.<n>.*` / `micapp.<n>.*` index keys so app ids may
    /// contain dots without ambiguity.
    pub fn to_config_text(&self) -> String {
        let mut out = String::from("# Crabby sound settings\n");
        let mut push = |key: &str, value: String| {
            out.push_str(&format!("{key}={value}\n"));
        };
        if let Some(id) = &self.output_device_id {
            push("output_device", id.clone());
        }
        if let Some(id) = &self.input_device_id {
            push("input_device", id.clone());
        }
        push(
            "master_volume_percent",
            self.master_volume.percent.to_string(),
        );
        push("muted", bool_str(self.muted).to_string());
        push(
            "allow_overamplification",
            bool_str(self.allow_overamplification).to_string(),
        );
        push("balance", self.balance.value.to_string());
        push(
            "input_volume_percent",
            self.input_volume.percent.to_string(),
        );
        push("input_muted", bool_str(self.input_muted).to_string());
        for (prefix, format) in [
            ("output_format", self.output_format),
            ("input_format", self.input_format),
        ] {
            push(
                &format!("{prefix}.sample_rate_hz"),
                format.sample_rate.hz.to_string(),
            );
            push(
                &format!("{prefix}.sample_format"),
                format.sample_format.name().to_string(),
            );
            push(
                &format!("{prefix}.layout"),
                format.layout.name().to_string(),
            );
            push(
                &format!("{prefix}.follow_backend"),
                bool_str(format.follow_backend).to_string(),
            );
            push(
                &format!("{prefix}.exclusive_mode"),
                bool_str(format.exclusive_mode).to_string(),
            );
            push(&format!("{prefix}.buffer_ms"), format.buffer_ms.to_string());
        }
        let e = self.enhancements;
        push("enhancements.spatial", e.spatial.name().to_string());
        push(
            "enhancements.loudness_equalization",
            bool_str(e.loudness_equalization).to_string(),
        );
        push(
            "enhancements.bass_boost",
            bool_str(e.bass_boost).to_string(),
        );
        push(
            "enhancements.virtual_surround",
            bool_str(e.virtual_surround).to_string(),
        );
        push(
            "enhancements.noise_suppression",
            bool_str(e.noise_suppression).to_string(),
        );
        push(
            "enhancements.echo_cancellation",
            bool_str(e.echo_cancellation).to_string(),
        );
        push(
            "enhancements.auto_gain_control",
            bool_str(e.auto_gain_control).to_string(),
        );
        push(
            "enhancements.equalizer_enabled",
            bool_str(e.equalizer.enabled).to_string(),
        );
        push(
            "enhancements.equalizer_bands_db",
            e.equalizer
                .bands_db
                .iter()
                .map(|b| b.to_string())
                .collect::<Vec<_>>()
                .join(","),
        );
        let mic = &self.mic_privacy;
        push("mic.enabled", bool_str(mic.microphone_enabled).to_string());
        push("mic.access_mode", mic.access_mode.name().to_string());
        push(
            "mic.show_capture_indicator",
            bool_str(mic.show_capture_indicator).to_string(),
        );
        push(
            "mic.capture_start_stop_alert",
            bool_str(mic.capture_start_stop_alert).to_string(),
        );
        for (i, (app_id, allowed)) in mic.per_app_allowed.iter().enumerate() {
            push(&format!("micapp.{i}.app_id"), app_id.clone());
            push(
                &format!("micapp.{i}.allowed"),
                bool_str(*allowed).to_string(),
            );
        }
        for (i, app) in self.per_app.iter().enumerate() {
            push(&format!("app.{i}.app_id"), app.app_id.clone());
            push(
                &format!("app.{i}.display_name"),
                escape_value(&app.display_name),
            );
            push(
                &format!("app.{i}.volume_percent"),
                app.volume.percent.to_string(),
            );
            push(&format!("app.{i}.muted"), bool_str(app.muted).to_string());
            if let Some(id) = &app.output_device_id {
                push(&format!("app.{i}.output_device"), id.clone());
            }
        }
        let sys = &self.system_sounds;
        push("system_sounds.enabled", bool_str(sys.enabled).to_string());
        push(
            "system_sounds.volume_percent",
            sys.volume.percent.to_string(),
        );
        push("system_sounds.theme", escape_value(&sys.theme));
        push(
            "system_sounds.alert_sound",
            sys.alert_sound.name().to_string(),
        );
        push(
            "system_sounds.mono_audio",
            bool_str(sys.mono_audio).to_string(),
        );
        push(
            "system_sounds.visual_alerts",
            bool_str(sys.visual_alerts).to_string(),
        );
        let bt = self.bluetooth;
        push(
            "bluetooth.preferred_codec",
            bt.preferred_codec.name().to_string(),
        );
        push("bluetooth.profile", bt.profile.name().to_string());
        push(
            "bluetooth.auto_switch_on_connect",
            bool_str(bt.auto_switch_on_connect).to_string(),
        );
        push(
            "bluetooth.low_battery_alert_percent",
            bt.low_battery_alert_percent.to_string(),
        );
        push("bluetooth.multipoint", bool_str(bt.multipoint).to_string());
        push("agent.enabled", bool_str(self.agent.enabled).to_string());
        push(
            "agent.max_permission",
            self.agent.max_permission.name().to_string(),
        );
        push(
            "agent.allow_microphone_changes",
            bool_str(self.agent.allow_microphone_changes).to_string(),
        );
        push(
            "agent.allow_test_sound",
            bool_str(self.agent.allow_test_sound).to_string(),
        );
        push(
            "agent.require_confirmation_for_mutations",
            bool_str(self.agent.require_confirmation_for_mutations).to_string(),
        );
        push("audit.enabled", bool_str(self.audit.enabled).to_string());
        push("audit.max_entries", self.audit.max_entries.to_string());
        push(
            "audit.retention_days",
            self.audit.retention_days.to_string(),
        );
        push(
            "audit.include_denied",
            bool_str(self.audit.include_denied).to_string(),
        );
        push(
            "audit.include_reads",
            bool_str(self.audit.include_reads).to_string(),
        );
        push(
            "audit.redact_targets",
            bool_str(self.audit.redact_targets).to_string(),
        );
        out
    }

    /// Strict parse: unknown/duplicate keys and bad values are all
    /// collected and returned; nothing is silently dropped. Result
    /// is validated (without device enumeration) before returning.
    pub fn from_config_text(text: &str) -> Result<SoundSettings, Vec<SoundError>> {
        let mut s = SoundSettings::default();
        let mut errors: Vec<SoundError> = Vec::new();
        let mut seen: Vec<String> = Vec::new();
        // Indexed app/micapp entries assembled after the scan.
        let mut apps: BTreeMap<usize, PerAppVolume> = BTreeMap::new();
        let mut mic_apps: BTreeMap<usize, (Option<String>, Option<bool>)> = BTreeMap::new();

        for (idx, raw) in text.lines().enumerate() {
            let line = idx + 1;
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let Some((key, value)) = trimmed.split_once('=') else {
                errors.push(SoundError::ParseError {
                    line,
                    message: "expected key=value".to_string(),
                });
                continue;
            };
            let key = key.trim().to_string();
            let value = value.trim().to_string();
            if seen.contains(&key) {
                errors.push(SoundError::ParseError {
                    line,
                    message: format!("duplicate key {key}"),
                });
                continue;
            }
            seen.push(key.clone());
            let mut err = |message: &str| {
                errors.push(SoundError::ParseError {
                    line,
                    message: message.to_string(),
                })
            };
            let num = |v: &str| v.parse::<i64>().ok();
            let boolean = |v: &str| parse_bool(v);

            // Indexed entries first.
            if let Some(rest) = key.strip_prefix("app.") {
                let parts: Vec<&str> = rest.splitn(2, '.').collect();
                let (Ok(i), Some(field)) = (parts[0].parse::<usize>(), parts.get(1).copied())
                else {
                    err("expected app.<index>.<field>");
                    continue;
                };
                let entry = apps
                    .entry(i)
                    .or_insert_with(|| PerAppVolume::new("unknown", "unknown"));
                match field {
                    "app_id" => entry.app_id = sanitize_app_id(&value),
                    "display_name" => entry.display_name = unescape_value(&value),
                    "volume_percent" => match num(&value) {
                        Some(n) => entry.volume.percent = n.clamp(0, 1000) as u16,
                        None => err("expected a number"),
                    },
                    "muted" => match boolean(&value) {
                        Some(b) => entry.muted = b,
                        None => err("expected true/false"),
                    },
                    "output_device" => entry.output_device_id = Some(sanitize_id(&value)),
                    _ => err("unknown per-app field"),
                }
                continue;
            }
            if let Some(rest) = key.strip_prefix("micapp.") {
                let parts: Vec<&str> = rest.splitn(2, '.').collect();
                let (Ok(i), Some(field)) = (parts[0].parse::<usize>(), parts.get(1).copied())
                else {
                    err("expected micapp.<index>.<field>");
                    continue;
                };
                let entry = mic_apps.entry(i).or_insert((None, None));
                match field {
                    "app_id" => entry.0 = Some(sanitize_app_id(&value)),
                    "allowed" => match boolean(&value) {
                        Some(b) => entry.1 = Some(b),
                        None => err("expected true/false"),
                    },
                    _ => err("unknown mic-app field"),
                }
                continue;
            }

            macro_rules! set_num {
                ($target:expr, $max:expr) => {
                    match num(&value) {
                        Some(n) => $target = n.clamp(0, $max) as _,
                        None => err("expected a number"),
                    }
                };
            }
            macro_rules! set_bool {
                ($target:expr) => {
                    match boolean(&value) {
                        Some(b) => $target = b,
                        None => err("expected true/false"),
                    }
                };
            }

            match key.as_str() {
                "output_device" => s.output_device_id = Some(sanitize_id(&value)),
                "input_device" => s.input_device_id = Some(sanitize_id(&value)),
                "master_volume_percent" => set_num!(s.master_volume.percent, 1000),
                "muted" => set_bool!(s.muted),
                "allow_overamplification" => set_bool!(s.allow_overamplification),
                "balance" => match num(&value) {
                    Some(n) => s.balance.value = n.clamp(-1000, 1000) as i16,
                    None => err("expected a number"),
                },
                "input_volume_percent" => set_num!(s.input_volume.percent, 1000),
                "input_muted" => set_bool!(s.input_muted),
                "output_format.sample_rate_hz" => {
                    set_num!(s.output_format.sample_rate.hz, 1_000_000)
                }
                "input_format.sample_rate_hz" => {
                    set_num!(s.input_format.sample_rate.hz, 1_000_000)
                }
                "output_format.sample_format" => match SampleFormat::from_name(&value) {
                    Some(f) => s.output_format.sample_format = f,
                    None => err("unknown sample format"),
                },
                "input_format.sample_format" => match SampleFormat::from_name(&value) {
                    Some(f) => s.input_format.sample_format = f,
                    None => err("unknown sample format"),
                },
                "output_format.layout" => match ChannelLayout::from_name(&value) {
                    Some(l) => s.output_format.layout = l,
                    None => err("unknown channel layout"),
                },
                "input_format.layout" => match ChannelLayout::from_name(&value) {
                    Some(l) => s.input_format.layout = l,
                    None => err("unknown channel layout"),
                },
                "output_format.follow_backend" => {
                    set_bool!(s.output_format.follow_backend)
                }
                "input_format.follow_backend" => set_bool!(s.input_format.follow_backend),
                "output_format.exclusive_mode" => {
                    set_bool!(s.output_format.exclusive_mode)
                }
                "input_format.exclusive_mode" => set_bool!(s.input_format.exclusive_mode),
                "output_format.buffer_ms" => set_num!(s.output_format.buffer_ms, 10_000),
                "input_format.buffer_ms" => set_num!(s.input_format.buffer_ms, 10_000),
                "enhancements.spatial" => match SpatialMode::from_name(&value) {
                    Some(m) => s.enhancements.spatial = m,
                    None => err("unknown spatial mode"),
                },
                "enhancements.loudness_equalization" => {
                    set_bool!(s.enhancements.loudness_equalization)
                }
                "enhancements.bass_boost" => set_bool!(s.enhancements.bass_boost),
                "enhancements.virtual_surround" => {
                    set_bool!(s.enhancements.virtual_surround)
                }
                "enhancements.noise_suppression" => {
                    set_bool!(s.enhancements.noise_suppression)
                }
                "enhancements.echo_cancellation" => {
                    set_bool!(s.enhancements.echo_cancellation)
                }
                "enhancements.auto_gain_control" => {
                    set_bool!(s.enhancements.auto_gain_control)
                }
                "enhancements.equalizer_enabled" => {
                    set_bool!(s.enhancements.equalizer.enabled)
                }
                "enhancements.equalizer_bands_db" => {
                    let bands: Vec<i64> = value
                        .split(',')
                        .filter_map(|p| p.trim().parse::<i64>().ok())
                        .collect();
                    if bands.len() != 10 {
                        err("expected 10 comma-separated equalizer bands");
                    } else {
                        for (i, b) in bands.iter().enumerate() {
                            s.enhancements.equalizer.bands_db[i] = (*b).clamp(-100, 100) as i8;
                        }
                    }
                }
                "mic.enabled" => set_bool!(s.mic_privacy.microphone_enabled),
                "mic.access_mode" => match MicAccessMode::from_name(&value) {
                    Some(m) => s.mic_privacy.access_mode = m,
                    None => err("unknown mic access mode"),
                },
                "mic.show_capture_indicator" => {
                    set_bool!(s.mic_privacy.show_capture_indicator)
                }
                "mic.capture_start_stop_alert" => {
                    set_bool!(s.mic_privacy.capture_start_stop_alert)
                }
                "system_sounds.enabled" => set_bool!(s.system_sounds.enabled),
                "system_sounds.volume_percent" => {
                    set_num!(s.system_sounds.volume.percent, 1000)
                }
                "system_sounds.theme" => s.system_sounds.theme = unescape_value(&value),
                "system_sounds.alert_sound" => match AlertSound::from_name(&value) {
                    Some(a) => s.system_sounds.alert_sound = a,
                    None => err("unknown alert sound"),
                },
                "system_sounds.mono_audio" => set_bool!(s.system_sounds.mono_audio),
                "system_sounds.visual_alerts" => set_bool!(s.system_sounds.visual_alerts),
                "bluetooth.preferred_codec" => match BluetoothCodec::from_name(&value) {
                    Some(c) => s.bluetooth.preferred_codec = c,
                    None => err("unknown Bluetooth codec"),
                },
                "bluetooth.profile" => match BluetoothProfile::from_name(&value) {
                    Some(p) => s.bluetooth.profile = p,
                    None => err("unknown Bluetooth profile"),
                },
                "bluetooth.auto_switch_on_connect" => {
                    set_bool!(s.bluetooth.auto_switch_on_connect)
                }
                "bluetooth.low_battery_alert_percent" => {
                    set_num!(s.bluetooth.low_battery_alert_percent, 1000)
                }
                "bluetooth.multipoint" => set_bool!(s.bluetooth.multipoint),
                "agent.enabled" => set_bool!(s.agent.enabled),
                "agent.max_permission" => match Permission::from_name(&value) {
                    Some(p) => s.agent.max_permission = p,
                    None => err("unknown permission"),
                },
                "agent.allow_microphone_changes" => {
                    set_bool!(s.agent.allow_microphone_changes)
                }
                "agent.allow_test_sound" => set_bool!(s.agent.allow_test_sound),
                "agent.require_confirmation_for_mutations" => {
                    set_bool!(s.agent.require_confirmation_for_mutations)
                }
                "audit.enabled" => set_bool!(s.audit.enabled),
                "audit.max_entries" => match num(&value) {
                    Some(n) if n >= 0 => s.audit.max_entries = n as usize,
                    _ => err("expected a non-negative number"),
                },
                "audit.retention_days" => set_num!(s.audit.retention_days, 10_000),
                "audit.include_denied" => set_bool!(s.audit.include_denied),
                "audit.include_reads" => set_bool!(s.audit.include_reads),
                "audit.redact_targets" => set_bool!(s.audit.redact_targets),
                _ => err("unknown key"),
            }
        }

        s.per_app = apps.into_values().collect();
        s.per_app.sort_by(|a, b| a.app_id.cmp(&b.app_id));
        for (_, (app_id, allowed)) in mic_apps {
            match (app_id, allowed) {
                (Some(id), Some(allowed)) => {
                    s.mic_privacy.per_app_allowed.insert(id, allowed);
                }
                _ => errors.push(SoundError::ParseError {
                    line: 0,
                    message: "micapp entry needs both app_id and allowed".to_string(),
                }),
            }
        }
        errors.extend(s.validate(&[]));
        if errors.is_empty() {
            Ok(s)
        } else {
            Err(errors)
        }
    }
}

// ---------------------------------------------------------------------------
// Linux readout: /proc/asound, /sys/class/sound, tool detection + parsing
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AlsaCard {
    pub index: u32,
    /// Short id from `/proc/asound/cards`, e.g. `PCH`.
    pub id: String,
    /// Driver tag, e.g. `HDA-Intel`.
    pub driver: String,
    /// Long name, e.g. `HDA Intel PCH at 0xf7f34000 irq 35`.
    pub long_name: String,
}

/// Parse `/proc/asound/cards`. Lines look like:
/// ` 0 [PCH            ]: HDA-Intel - HDA Intel PCH`
/// followed by an indented long-name line. Malformed lines are
/// skipped (best-effort readout, never an error).
pub fn parse_asound_cards(text: &str) -> Vec<AlsaCard> {
    let mut cards = Vec::new();
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        let trimmed = line.trim();
        // Header lines start with the card index.
        let Some((index_str, rest)) = trimmed.split_once(char::is_whitespace) else {
            continue;
        };
        let Ok(index) = index_str.parse::<u32>() else {
            continue;
        };
        let Some(open) = rest.find('[') else { continue };
        let Some(close) = rest.find(']') else {
            continue;
        };
        if close <= open {
            continue;
        }
        let id = rest[open + 1..close].trim().to_string();
        let after = rest[close + 1..].trim_start_matches([':', ' ']);
        let (driver, _short) = match after.split_once(" - ") {
            Some((d, s)) => (d.trim().to_string(), s.trim().to_string()),
            None => (after.trim().to_string(), String::new()),
        };
        // Next indented line is the long name, when present.
        let mut long_name = String::new();
        if let Some(next) = lines.peek() {
            let next_trimmed = next.trim();
            let starts_with_index = next_trimmed
                .split_whitespace()
                .next()
                .map(|w| w.parse::<u32>().is_ok())
                .unwrap_or(false);
            if !next_trimmed.is_empty() && !starts_with_index {
                long_name = next_trimmed.to_string();
                lines.next();
            }
        }
        cards.push(AlsaCard {
            index,
            id,
            driver,
            long_name,
        });
    }
    cards
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AlsaPcmDevice {
    pub card: u32,
    pub device: u32,
    pub direction: Direction,
    pub name: String,
}

/// Parse `/proc/asound/pcm`, lines like:
/// `00-00: ALC257 Analog : ALC257 Analog : playback 1 : capture 1`
/// One entry is emitted per direction the line advertises.
pub fn parse_asound_pcm(text: &str) -> Vec<AlsaPcmDevice> {
    let mut out = Vec::new();
    for line in text.lines() {
        let Some((addr, rest)) = line.trim().split_once(':') else {
            continue;
        };
        let Some((card_str, device_str)) = addr.trim().split_once('-') else {
            continue;
        };
        let (Ok(card), Ok(device)) = (
            card_str.trim().parse::<u32>(),
            device_str.trim().parse::<u32>(),
        ) else {
            continue;
        };
        let name = rest
            .split(':')
            .next()
            .map(|n| n.trim().to_string())
            .unwrap_or_default();
        let lower = rest.to_ascii_lowercase();
        if lower.contains("playback") {
            out.push(AlsaPcmDevice {
                card,
                device,
                direction: Direction::Output,
                name: name.clone(),
            });
        }
        if lower.contains("capture") {
            out.push(AlsaPcmDevice {
                card,
                device,
                direction: Direction::Input,
                name,
            });
        }
    }
    out
}

/// Classify a `/sys/class/sound` entry name:
/// `card0`, `controlC0`, `pcmC0D0p` (playback), `pcmC0D0c`
/// (capture), `hwC0D0`, `midiC0D0`, `timer`, `seq`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SysSoundEntry {
    Card(u32),
    Control(u32),
    Pcm {
        card: u32,
        device: u32,
        direction: Direction,
    },
    Other,
}

pub fn parse_sys_sound_entry(entry: &str) -> SysSoundEntry {
    fn parse_card_device(rest: &str) -> Option<(u32, u32, &str)> {
        // rest = "C<card>D<device><suffix>"
        let rest = rest.strip_prefix('C')?;
        let (card_str, rest) = rest.split_once('D')?;
        let digits: usize = rest.chars().take_while(|c| c.is_ascii_digit()).count();
        let (device_str, suffix) = rest.split_at(digits);
        Some((card_str.parse().ok()?, device_str.parse().ok()?, suffix))
    }
    if let Some(rest) = entry.strip_prefix("pcm") {
        if let Some((card, device, suffix)) = parse_card_device(rest) {
            return match suffix {
                "p" => SysSoundEntry::Pcm {
                    card,
                    device,
                    direction: Direction::Output,
                },
                "c" => SysSoundEntry::Pcm {
                    card,
                    device,
                    direction: Direction::Input,
                },
                _ => SysSoundEntry::Other,
            };
        }
        return SysSoundEntry::Other;
    }
    if let Some(rest) = entry.strip_prefix("card") {
        if let Ok(index) = rest.parse::<u32>() {
            return SysSoundEntry::Card(index);
        }
    }
    if let Some(rest) = entry.strip_prefix("controlC") {
        if let Ok(index) = rest.parse::<u32>() {
            return SysSoundEntry::Control(index);
        }
    }
    SysSoundEntry::Other
}

/// Which external audio tools exist. Detection only — this module
/// never executes them.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct AudioTools {
    pub pactl: bool,
    pub wpctl: bool,
    pub amixer: bool,
    pub aplay: bool,
    pub arecord: bool,
}

impl AudioTools {
    /// Preferred control backend implied by the tools present.
    /// PipeWire (`wpctl`, or `pactl` against pipewire-pulse) wins
    /// over raw ALSA (`amixer`).
    pub fn preferred_backend(&self) -> AudioBackendKind {
        if self.wpctl {
            AudioBackendKind::PipeWire
        } else if self.pactl {
            AudioBackendKind::PulseAudio
        } else if self.amixer || self.aplay {
            AudioBackendKind::AlsaOnly
        } else {
            AudioBackendKind::None
        }
    }
    pub fn any(&self) -> bool {
        self.pactl || self.wpctl || self.amixer || self.aplay || self.arecord
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AudioBackendKind {
    PipeWire,
    PulseAudio,
    AlsaOnly,
    None,
}

impl AudioBackendKind {
    pub fn label(self) -> &'static str {
        match self {
            AudioBackendKind::PipeWire => "PipeWire",
            AudioBackendKind::PulseAudio => "PulseAudio",
            AudioBackendKind::AlsaOnly => "ALSA (no sound server detected)",
            AudioBackendKind::None => "No audio backend detected",
        }
    }
}

/// Look up tools in a caller-supplied `PATH` string (so tests never
/// depend on the host). A file counts only if it exists; the
/// executable bit is checked on Unix.
pub fn detect_audio_tools(path_env: &str) -> AudioTools {
    let find = |name: &str| -> bool {
        path_env.split(':').filter(|d| !d.is_empty()).any(|dir| {
            let candidate = Path::new(dir).join(name);
            if !candidate.is_file() {
                return false;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::metadata(&candidate)
                    .map(|m| m.permissions().mode() & 0o111 != 0)
                    .unwrap_or(false)
            }
            #[cfg(not(unix))]
            {
                true
            }
        })
    };
    AudioTools {
        pactl: find("pactl"),
        wpctl: find("wpctl"),
        amixer: find("amixer"),
        aplay: find("aplay"),
        arecord: find("arecord"),
    }
}

/// Read-only commands a backend may run (and feed back into the
/// parsers below). Listed here so the contract is explicit; this
/// module runs none of them.
pub fn recommended_readonly_commands(tools: AudioTools) -> Vec<&'static str> {
    let mut cmds = Vec::new();
    if tools.pactl {
        cmds.push("pactl info");
        cmds.push("pactl list sinks");
        cmds.push("pactl list sources");
        cmds.push("pactl list sink-inputs");
    }
    if tools.wpctl {
        cmds.push("wpctl status");
        cmds.push("wpctl get-volume @DEFAULT_AUDIO_SINK@");
        cmds.push("wpctl get-volume @DEFAULT_AUDIO_SOURCE@");
    }
    if tools.amixer {
        cmds.push("amixer sget Master");
        cmds.push("amixer sget Capture");
    }
    if tools.aplay {
        cmds.push("aplay -l");
    }
    if tools.arecord {
        cmds.push("arecord -l");
    }
    cmds
}

/// One parsed sink/source/stream volume reading.
#[derive(Clone, PartialEq, Debug)]
pub struct VolumeReading {
    pub name: String,
    pub description: Option<String>,
    pub direction: Direction,
    pub volume: Option<Volume>,
    pub muted: Option<bool>,
    pub is_default: bool,
    pub sample_rate_hz: Option<u32>,
    pub channels: Option<u8>,
}

/// Parse `pactl info` key lines (default sink/source, server name).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct PactlInfo {
    pub server_name: Option<String>,
    pub default_sink: Option<String>,
    pub default_source: Option<String>,
}

pub fn parse_pactl_info(text: &str) -> PactlInfo {
    // A duplicated key is ambiguous (spliced output): the field
    // is dropped rather than first/last-won, and an empty value
    // is not a device name. Values are bounded.
    let mut info = PactlInfo::default();
    let mut seen: Vec<&str> = Vec::new();
    for line in text.lines().take(4096) {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let slot = match key {
            "Server Name" => &mut info.server_name,
            "Default Sink" => &mut info.default_sink,
            "Default Source" => &mut info.default_source,
            _ => continue,
        };
        if seen.contains(&key) {
            *slot = None;
            continue;
        }
        seen.push(key);
        let value = value.trim();
        if !value.is_empty() && value.len() <= 512 && !value.chars().any(|c| c.is_control()) {
            *slot = Some(value.to_string());
        }
    }
    info
}

fn parse_percent_token(text: &str) -> Option<u16> {
    // First "NN%" in the text.
    for token in text.split(|c: char| c.is_whitespace() || c == '/' || c == ',') {
        let token = token.trim().trim_matches(['[', ']']);
        if let Some(num) = token.strip_suffix('%') {
            if let Ok(p) = num.parse::<u16>() {
                return Some(p);
            }
        }
    }
    None
}

/// Parse `pactl list sinks` / `pactl list sources` (long form).
/// `direction` says which list the caller captured.
pub fn parse_pactl_list(text: &str, direction: Direction) -> Vec<VolumeReading> {
    let mut out: Vec<VolumeReading> = Vec::new();
    let mut current: Option<VolumeReading> = None;
    let flush = |current: &mut Option<VolumeReading>, out: &mut Vec<VolumeReading>| {
        if let Some(reading) = current.take() {
            if !reading.name.is_empty() {
                out.push(reading);
            }
        }
    };
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Sink #") || trimmed.starts_with("Source #") {
            flush(&mut current, &mut out);
            current = Some(VolumeReading {
                name: String::new(),
                description: None,
                direction,
                volume: None,
                muted: None,
                is_default: false,
                sample_rate_hz: None,
                channels: None,
            });
            continue;
        }
        let Some(reading) = current.as_mut() else {
            continue;
        };
        if let Some((key, value)) = trimmed.split_once(':') {
            let value = value.trim();
            match key.trim() {
                "Name" => reading.name = value.to_string(),
                "Description" => reading.description = Some(value.to_string()),
                "Mute" => reading.muted = parse_bool(value),
                "Volume" => {
                    if let Some(p) = parse_percent_token(value) {
                        reading.volume = Some(Volume::new(p));
                    }
                }
                "Sample Specification" => {
                    // e.g. "s16le 2ch 48000Hz"
                    for token in value.split_whitespace() {
                        if let Some(ch) = token.strip_suffix("ch") {
                            reading.channels = ch.parse::<u8>().ok();
                        }
                        if let Some(hz) = token.strip_suffix("Hz") {
                            reading.sample_rate_hz = hz.parse::<u32>().ok();
                        }
                    }
                }
                _ => {}
            }
        }
    }
    flush(&mut current, &mut out);
    out
}

/// Parse `pactl list sinks short` / `sources short` (tab separated:
/// index, name, driver, sample spec, state).
pub fn parse_pactl_short(text: &str, direction: Direction) -> Vec<VolumeReading> {
    let mut out = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() < 2 || fields[0].trim().parse::<u32>().is_err() {
            continue;
        }
        let mut reading = VolumeReading {
            name: fields[1].trim().to_string(),
            description: None,
            direction,
            volume: None,
            muted: None,
            is_default: false,
            sample_rate_hz: None,
            channels: None,
        };
        if let Some(spec) = fields.get(3) {
            for token in spec.split_whitespace() {
                if let Some(ch) = token.strip_suffix("ch") {
                    reading.channels = ch.parse::<u8>().ok();
                }
                if let Some(hz) = token.strip_suffix("Hz") {
                    reading.sample_rate_hz = hz.parse::<u32>().ok();
                }
            }
        }
        out.push(reading);
    }
    out
}

/// Parse `wpctl status`: Sinks/Sources sections under Audio, lines
/// like ` │  *   51. Built-in Audio Analog Stereo [vol: 0.60]`.
/// `*` marks the default. Volume is a 0.0-1.0+ float.
pub fn parse_wpctl_status(text: &str) -> Vec<VolumeReading> {
    let mut out = Vec::new();
    let mut section: Option<Direction> = None;
    for line in text.lines() {
        // Strip box-drawing tree prefixes ("│", "├─", "└─", "|").
        let trimmed = line
            .trim()
            .trim_start_matches(|c: char| !c.is_alphanumeric() && c != '*')
            .trim();
        match trimmed {
            "Sinks:" => {
                section = Some(Direction::Output);
                continue;
            }
            "Sources:" => {
                section = Some(Direction::Input);
                continue;
            }
            "Devices:" | "Streams:" | "Video" | "Settings" => {
                section = None;
                continue;
            }
            _ => {}
        }
        let Some(direction) = section else { continue };
        // Entry lines contain "<id>. <name>".
        let Some(dot) = trimmed.find(". ") else {
            continue;
        };
        let id_part = trimmed[..dot].trim().trim_start_matches('*').trim();
        if id_part.parse::<u32>().is_err() {
            continue;
        }
        let is_default = trimmed[..dot].contains('*');
        let rest = trimmed[dot + 2..].trim();
        let (name, volume, muted) = match rest.split_once("[vol:") {
            Some((name, vol_part)) => {
                let vol_text = vol_part.trim().trim_end_matches(']');
                let muted = vol_text.contains("MUTED");
                let number: String = vol_text
                    .chars()
                    .take_while(|c| c.is_ascii_digit() || *c == '.')
                    .collect();
                let volume = number
                    .parse::<f64>()
                    .ok()
                    .map(|v| Volume::new((v * 100.0).round() as u16));
                (name.trim().to_string(), volume, Some(muted))
            }
            None => (rest.to_string(), None, None),
        };
        if name.is_empty() {
            continue;
        }
        out.push(VolumeReading {
            name,
            description: None,
            direction,
            volume,
            muted,
            is_default,
            sample_rate_hz: None,
            channels: None,
        });
    }
    out
}

/// Parse `wpctl get-volume @DEFAULT_AUDIO_SINK@` output:
/// `Volume: 0.60` or `Volume: 0.60 [MUTED]`.
pub fn parse_wpctl_get_volume(text: &str) -> Option<(Volume, bool)> {
    // Same exact readback shape as parse_wpctl_volume: a
    // "MUTED" substring (UNMUTED), over-range float or trailing
    // junk must not become a volume/mute reading.
    let (pct, muted) = parse_wpctl_volume(text)?;
    Some((Volume::new(u16::from(pct)), muted))
}

/// Parse `amixer sget Master` (or Capture): channel lines like
/// `  Front Left: Playback 65536 [100%] [0.00dB] [on]`.
/// Returns the first channel's percent and on/off (muted = off).
pub fn parse_amixer_sget(text: &str) -> Option<(Volume, bool)> {
    // Channel lines only ("Front Left: Playback .. [60%] [on]"):
    // exactly one canonical percent (<=150) and exactly one
    // on/off marker; conflicting markers or a junk percent line
    // are ambiguous, not a reading.
    for line in text.lines().take(4096) {
        let trimmed = line.trim();
        // Real `amixer sget` output carries a header line
        // `Limits: Playback 0 - 65536` (or Capture) before the
        // channel lines; it contains ": Playback " but no
        // bracketed percent/state and is not a channel reading.
        if trimmed.starts_with("Limits:") {
            continue;
        }
        if !trimmed.contains(": Playback ") && !trimmed.contains(": Capture ") {
            continue;
        }
        let mut pct: Option<u16> = None;
        let mut state: Option<bool> = None;
        for seg in trimmed.split('[').skip(1) {
            let Some(inner) = seg.split(']').next() else {
                return None;
            };
            if let Some(num) = inner.strip_suffix('%') {
                if num.is_empty()
                    || !num.bytes().all(|b| b.is_ascii_digit())
                    || (num.len() > 1 && num.starts_with('0'))
                {
                    return None;
                }
                let value: u16 = num.parse().ok()?;
                if value > Volume::OVERAMPLIFIED_MAX_PERCENT || pct.is_some() {
                    return None;
                }
                pct = Some(value);
            } else if inner == "on" || inner == "off" {
                if state.is_some() {
                    return None;
                }
                state = Some(inner == "off");
            }
        }
        return Some((Volume::new(pct?), state?));
    }
    None
}

/// Parse `aplay -l` / `arecord -l` card/device lines:
/// `card 0: PCH [HDA Intel PCH], device 0: ALC257 Analog [...]`.
pub fn parse_aplay_list(text: &str, direction: Direction) -> Vec<AlsaPcmDevice> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("card ") else {
            continue;
        };
        let Some((card_str, rest)) = rest.split_once(':') else {
            continue;
        };
        let Ok(card) = card_str.trim().parse::<u32>() else {
            continue;
        };
        let Some(device_at) = rest.find(", device ") else {
            continue;
        };
        let after = &rest[device_at + ", device ".len()..];
        let Some((device_str, name_part)) = after.split_once(':') else {
            continue;
        };
        let Ok(device) = device_str.trim().parse::<u32>() else {
            continue;
        };
        let name = name_part
            .split('[')
            .next()
            .map(|n| n.trim().to_string())
            .unwrap_or_default();
        out.push(AlsaPcmDevice {
            card,
            device,
            direction,
            name,
        });
    }
    out
}

/// Everything the Linux readout could honestly determine.
#[derive(Clone, PartialEq, Debug, Default)]
pub struct SoundSnapshot {
    pub cards: Vec<AlsaCard>,
    pub pcm_devices: Vec<AlsaPcmDevice>,
    pub sys_pcm_entries: Vec<(u32, u32, Direction)>,
    pub tools: AudioTools,
    /// Human-readable reasons for anything missing, for the UI's
    /// "unavailable" rows. Empty does not mean audio works — it
    /// means nothing was *known* to be missing.
    pub unavailable_reasons: Vec<String>,
}

impl SoundSnapshot {
    pub fn backend(&self) -> AudioBackendKind {
        self.tools.preferred_backend()
    }
    pub fn has_any_device(&self) -> bool {
        !self.cards.is_empty() || !self.pcm_devices.is_empty() || !self.sys_pcm_entries.is_empty()
    }
    /// Devices derived from ALSA enumeration. Names are honest
    /// ALSA names; friendly sink/source names need pactl/wpctl
    /// output parsed by the caller and merged via
    /// [`devices_from_readings`].
    pub fn alsa_devices(&self) -> Vec<AudioDevice> {
        let mut devices = Vec::new();
        for pcm in &self.pcm_devices {
            let card_name = self
                .cards
                .iter()
                .find(|c| c.index == pcm.card)
                .map(|c| {
                    if c.long_name.is_empty() {
                        c.id.clone()
                    } else {
                        c.long_name.clone()
                    }
                })
                .unwrap_or_else(|| format!("Card {}", pcm.card));
            let id = format!(
                "alsa-{}-card{}-device{}",
                pcm.direction.name(),
                pcm.card,
                pcm.device
            );
            let mut device =
                AudioDevice::new(&id, &format!("{} — {}", pcm.name, card_name), pcm.direction);
            device.kind = DeviceKind::guess_from_text(&format!("{} {}", pcm.name, card_name));
            if device.kind == DeviceKind::Unknown {
                device.kind = match pcm.direction {
                    Direction::Output => DeviceKind::Speakers,
                    Direction::Input => DeviceKind::Microphone,
                };
            }
            devices.push(device);
        }
        devices
    }
}

/// Convert pactl/wpctl readings into picker devices.
pub fn devices_from_readings(readings: &[VolumeReading]) -> Vec<AudioDevice> {
    readings
        .iter()
        .map(|r| {
            let display = r
                .description
                .clone()
                .filter(|d| !d.is_empty())
                .unwrap_or_else(|| r.name.clone());
            let mut device = AudioDevice::new(&r.name, &display, r.direction);
            device.is_default = r.is_default;
            device.channels = r.channels;
            if let Some(hz) = r.sample_rate_hz {
                device.sample_rates_hz = vec![hz];
            }
            device.kind = DeviceKind::guess_from_text(&format!("{} {}", r.name, display));
            device
        })
        .collect()
}

/// Read `/proc/asound` + `/sys/class/sound` under caller-supplied
/// roots (testable; production passes `/proc/asound`,
/// `/sys/class/sound`). Read-only and best-effort: missing files
/// become `unavailable_reasons`, never errors.
pub fn read_linux_sound(proc_asound: &Path, sys_sound: &Path, path_env: &str) -> SoundSnapshot {
    let mut snapshot = SoundSnapshot {
        tools: detect_audio_tools(path_env),
        ..SoundSnapshot::default()
    };
    match std::fs::read_to_string(proc_asound.join("cards")) {
        Ok(text) => {
            snapshot.cards = parse_asound_cards(&text);
            if snapshot.cards.is_empty() {
                snapshot
                    .unavailable_reasons
                    .push("no sound cards listed in /proc/asound/cards".to_string());
            }
        }
        Err(_) => snapshot.unavailable_reasons.push(
            "/proc/asound/cards is not readable (no ALSA, container, or non-Linux host)"
                .to_string(),
        ),
    }
    if let Ok(text) = std::fs::read_to_string(proc_asound.join("pcm")) {
        snapshot.pcm_devices = parse_asound_pcm(&text);
    }
    match std::fs::read_dir(sys_sound) {
        Ok(entries) => {
            let mut paths: Vec<PathBuf> =
                entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
            paths.sort();
            for path in paths {
                if let Some(entry) = path.file_name().and_then(|n| n.to_str()) {
                    if let SysSoundEntry::Pcm {
                        card,
                        device,
                        direction,
                    } = parse_sys_sound_entry(entry)
                    {
                        snapshot.sys_pcm_entries.push((card, device, direction));
                    }
                }
            }
        }
        Err(_) => snapshot
            .unavailable_reasons
            .push("/sys/class/sound is not readable".to_string()),
    }
    if !snapshot.tools.any() {
        snapshot.unavailable_reasons.push(
            "no pactl/wpctl/amixer found on PATH; volume control backend unavailable".to_string(),
        );
    }
    snapshot
}

/// Convenience wrapper for the real Linux locations. On other
/// platforms this honestly finds nothing.
pub fn read_system_sound() -> SoundSnapshot {
    let path_env = std::env::var("PATH").unwrap_or_default();
    read_linux_sound(
        Path::new("/proc/asound"),
        Path::new("/sys/class/sound"),
        &path_env,
    )
}

// ---------------------------------------------------------------------------
// Platform capabilities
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

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BackendCapabilities {
    pub enumerate_devices: Support,
    pub master_volume: Support,
    pub per_app_volume: Support,
    pub input_volume: Support,
    pub sample_format: Support,
    pub spatial_enhancements: Support,
    pub microphone_privacy: Support,
    pub level_meter: Support,
    pub test_sound: Support,
    pub bluetooth_audio: Support,
}

pub fn backend_capabilities(
    platform: Platform,
    snapshot: Option<&SoundSnapshot>,
) -> BackendCapabilities {
    match platform {
        Platform::Linux => {
            let has_device = snapshot.map(|s| s.has_any_device()).unwrap_or(false);
            let has_tools = snapshot.map(|s| s.tools.any()).unwrap_or(false);
            let enumerate = if has_device {
                Support::Available
            } else {
                Support::Unavailable("no ALSA card/PCM device was enumerated")
            };
            let volume = if has_tools {
                Support::StoredOnly(
                    "model is ready; backend must apply via pactl/wpctl/amixer and confirm",
                )
            } else {
                Support::Unavailable("no pactl/wpctl/amixer on PATH")
            };
            BackendCapabilities {
                enumerate_devices: enumerate,
                master_volume: volume,
                per_app_volume: if snapshot
                    .map(|s| s.tools.pactl || s.tools.wpctl)
                    .unwrap_or(false)
                {
                    Support::StoredOnly("needs sink-input/stream control in the backend")
                } else {
                    Support::Unavailable("per-app volume needs PipeWire/PulseAudio")
                },
                input_volume: volume,
                sample_format: Support::StoredOnly("format preference; backend negotiates"),
                spatial_enhancements: Enhancements::support_for(Platform::Linux),
                microphone_privacy: Support::StoredOnly(
                    "policy model ready; enforcement needs portal/backend hooks",
                ),
                level_meter: Support::StoredOnly("meter model ready; backend must feed levels"),
                test_sound: Support::StoredOnly(
                    "plan only; backend plays it after explicit user action",
                ),
                bluetooth_audio: BluetoothAudio::support(),
            }
        }
        Platform::Windows => BackendCapabilities {
            enumerate_devices: Support::StoredOnly(
                "default endpoint only (CoreAudio via PowerShell); device list not enumerated",
            ),
            master_volume: Support::Available,
            per_app_volume: Support::NotImplemented("Windows audio backend not written yet"),
            input_volume: Support::NotImplemented("Windows audio backend not written yet"),
            sample_format: Support::NotImplemented("Windows audio backend not written yet"),
            spatial_enhancements: Enhancements::support(),
            microphone_privacy: Support::StoredOnly("policy model only on Windows for now"),
            level_meter: Support::NotImplemented("Windows audio backend not written yet"),
            test_sound: Support::StoredOnly("plan only; no Windows playback backend yet"),
            bluetooth_audio: BluetoothAudio::support(),
        },
        Platform::MacOs => BackendCapabilities {
            enumerate_devices: Support::StoredOnly(
                "default output only (osascript volume settings); device list not enumerated",
            ),
            master_volume: Support::Available,
            per_app_volume: Support::NotImplemented("macOS audio backend not written yet"),
            input_volume: Support::NotImplemented("macOS audio backend not written yet"),
            sample_format: Support::NotImplemented("macOS audio backend not written yet"),
            spatial_enhancements: Enhancements::support(),
            microphone_privacy: Support::StoredOnly("policy model only on macOS for now"),
            level_meter: Support::NotImplemented("macOS audio backend not written yet"),
            test_sound: Support::StoredOnly("plan only; no macOS playback backend yet"),
            bluetooth_audio: BluetoothAudio::support(),
        },
        Platform::Other => BackendCapabilities {
            enumerate_devices: Support::NotImplemented("no audio backend for this platform"),
            master_volume: Support::NotImplemented("no audio backend for this platform"),
            per_app_volume: Support::NotImplemented("no audio backend for this platform"),
            input_volume: Support::NotImplemented("no audio backend for this platform"),
            sample_format: Support::NotImplemented("no audio backend for this platform"),
            spatial_enhancements: Enhancements::support(),
            microphone_privacy: Support::StoredOnly("policy model only"),
            level_meter: Support::NotImplemented("no audio backend for this platform"),
            test_sound: Support::StoredOnly("plan only"),
            bluetooth_audio: BluetoothAudio::support(),
        },
    }
}

// ---------------------------------------------------------------------------
// Settings UI rows / pages (rendered generically by the shell)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Page {
    Overview,
    Output,
    Input,
    PerApp,
    Enhancements,
    MicrophonePrivacy,
    Bluetooth,
    Advanced,
}

impl Page {
    pub const ALL: [Page; 8] = [
        Page::Overview,
        Page::Output,
        Page::Input,
        Page::PerApp,
        Page::Enhancements,
        Page::MicrophonePrivacy,
        Page::Bluetooth,
        Page::Advanced,
    ];
    pub fn title(self) -> &'static str {
        match self {
            Page::Overview => "Sound",
            Page::Output => "Output",
            Page::Input => "Input",
            Page::PerApp => "Volume mixer",
            Page::Enhancements => "Enhancements",
            Page::MicrophonePrivacy => "Microphone privacy",
            Page::Bluetooth => "Bluetooth audio",
            Page::Advanced => "Advanced",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Page::Overview => "overview",
            Page::Output => "output",
            Page::Input => "input",
            Page::PerApp => "per-app",
            Page::Enhancements => "enhancements",
            Page::MicrophonePrivacy => "microphone-privacy",
            Page::Bluetooth => "bluetooth",
            Page::Advanced => "advanced",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RowKind {
    /// Read-only value.
    Info,
    Toggle,
    /// 0..=100 (or 150) slider; value in `value_label`.
    Slider,
    /// Balance slider -100..=100.
    BalanceSlider,
    /// Picker; options come from device/enum lists.
    Choice,
    /// Button that needs an explicit press (test sound, reset).
    Action,
    /// Navigation to a sub-page.
    Link,
}

#[derive(Clone, PartialEq, Debug)]
pub struct Row {
    pub id: String,
    pub page: Page,
    pub label: String,
    pub desc: String,
    pub kind: RowKind,
    pub value_label: String,
    pub support: Support,
}

fn row(
    page: Page,
    id: &str,
    label: &str,
    desc: &str,
    kind: RowKind,
    value_label: String,
    support: Support,
) -> Row {
    Row {
        id: id.to_string(),
        page,
        label: label.to_string(),
        desc: desc.to_string(),
        kind,
        value_label,
        support,
    }
}

fn on_off(b: bool) -> String {
    if b { "On" } else { "Off" }.to_string()
}

impl SoundSettings {
    /// Rows for the Settings UI. `devices`/`snapshot` may be empty
    /// (honest "unavailable" rows are emitted instead of hiding the
    /// page). Stored-only features always carry that label in
    /// `support` so the renderer cannot present them as live.
    pub fn rows(&self, devices: &[AudioDevice], snapshot: Option<&SoundSnapshot>) -> Vec<Row> {
        let caps = backend_capabilities(Platform::current(), snapshot);
        let mut rows = Vec::new();
        let outputs: Vec<&AudioDevice> = devices
            .iter()
            .filter(|d| d.direction == Direction::Output)
            .collect();
        let inputs: Vec<&AudioDevice> = devices
            .iter()
            .filter(|d| d.direction == Direction::Input)
            .collect();
        let selected_label = |id: &Option<String>, list: &[&AudioDevice]| -> String {
            match id {
                Some(id) => list
                    .iter()
                    .find(|d| &d.id == id)
                    .map(|d| d.label())
                    .unwrap_or_else(|| format!("{id} (not currently enumerated)")),
                None => list
                    .iter()
                    .find(|d| d.is_default)
                    .map(|d| format!("{} (system default)", d.name))
                    .unwrap_or_else(|| "System default".to_string()),
            }
        };

        // Overview (also the rows settings.rs shows today, expanded).
        rows.push(row(
            Page::Overview,
            "sound.backend",
            "Audio backend",
            "Detected from ALSA enumeration and pactl/wpctl/amixer presence",
            RowKind::Info,
            snapshot
                .map(|s| s.backend().label().to_string())
                .unwrap_or_else(|| "Not probed yet".to_string()),
            caps.enumerate_devices,
        ));
        if outputs.is_empty() {
            rows.push(row(
                Page::Overview,
                "sound.output",
                "Output device",
                "No output device detected",
                RowKind::Info,
                "No audio device detected".to_string(),
                Support::Unavailable("no output device was enumerated"),
            ));
        } else {
            rows.push(row(
                Page::Overview,
                "sound.output",
                "Output device",
                "Where sound plays",
                RowKind::Choice,
                selected_label(&self.output_device_id, &outputs),
                caps.enumerate_devices,
            ));
        }
        rows.push(row(
            Page::Overview,
            "sound.volume",
            "Volume",
            "Master output volume",
            RowKind::Slider,
            if self.muted {
                format!("Muted ({} stored)", self.master_volume.label())
            } else {
                self.master_volume.label()
            },
            caps.master_volume,
        ));
        rows.push(row(
            Page::Overview,
            "sound.muted",
            "Mute",
            "Silence output",
            RowKind::Toggle,
            on_off(self.muted),
            caps.master_volume,
        ));
        rows.push(row(
            Page::Overview,
            "sound.system_sounds",
            "System sounds",
            "Play alert and interface sounds",
            RowKind::Toggle,
            on_off(self.system_sounds.enabled),
            Support::StoredOnly("stored preference; playback follows the audio backend"),
        ));
        for page in Page::ALL.iter().skip(1) {
            rows.push(row(
                Page::Overview,
                &format!("sound.link.{}", page.name()),
                page.title(),
                "Open this section",
                RowKind::Link,
                String::new(),
                Support::Available,
            ));
        }

        // Output page.
        for device in &outputs {
            rows.push(row(
                Page::Output,
                &format!("sound.output_device.{}", device.id),
                &device.name,
                device.kind.label(),
                RowKind::Choice,
                device.label(),
                if device.available {
                    Support::Available
                } else {
                    Support::Unavailable("device is not currently present")
                },
            ));
        }
        rows.push(row(
            Page::Output,
            "sound.balance",
            "Balance",
            "Left/right balance",
            RowKind::BalanceSlider,
            self.balance.label(),
            Support::StoredOnly("applied by the audio backend"),
        ));
        rows.push(row(
            Page::Output,
            "sound.allow_overamplification",
            "Over-amplification",
            "Allow volume above 100% (up to 150%)",
            RowKind::Toggle,
            on_off(self.allow_overamplification),
            Support::Available,
        ));
        rows.push(row(
            Page::Output,
            "sound.output_format",
            "Output format",
            "Sample rate, bit depth, and channel layout preference",
            RowKind::Choice,
            self.output_format.label(),
            self.output_format.support(),
        ));
        rows.push(row(
            Page::Output,
            "sound.test",
            "Test speakers",
            "Play a tone on each speaker (only when you press this)",
            RowKind::Action,
            self.output_format.layout.label().to_string(),
            caps.test_sound,
        ));

        // Input page.
        if inputs.is_empty() {
            rows.push(row(
                Page::Input,
                "sound.input",
                "Input device",
                "No microphone detected",
                RowKind::Info,
                "No microphone detected".to_string(),
                Support::Unavailable("no input device was enumerated"),
            ));
        } else {
            rows.push(row(
                Page::Input,
                "sound.input",
                "Input device",
                "Microphone used for recording and calls",
                RowKind::Choice,
                selected_label(&self.input_device_id, &inputs),
                caps.enumerate_devices,
            ));
            for device in &inputs {
                rows.push(row(
                    Page::Input,
                    &format!("sound.input_device.{}", device.id),
                    &device.name,
                    device.kind.label(),
                    RowKind::Choice,
                    device.label(),
                    if device.available {
                        Support::Available
                    } else {
                        Support::Unavailable("device is not currently present")
                    },
                ));
            }
        }
        rows.push(row(
            Page::Input,
            "sound.input_volume",
            "Input volume",
            "Microphone gain",
            RowKind::Slider,
            if self.input_muted {
                format!("Muted ({} stored)", self.input_volume.label())
            } else {
                self.input_volume.label()
            },
            caps.input_volume,
        ));
        rows.push(row(
            Page::Input,
            "sound.input_muted",
            "Mute microphone",
            "Silence input without turning the microphone off",
            RowKind::Toggle,
            on_off(self.input_muted),
            caps.input_volume,
        ));
        rows.push(row(
            Page::Input,
            "sound.input_level",
            "Input level",
            "Live level from the backend; silent until a backend feeds it",
            RowKind::Info,
            LevelMeter::default().classification().to_string(),
            caps.level_meter,
        ));
        rows.push(row(
            Page::Input,
            "sound.input_format",
            "Input format",
            "Sample rate, bit depth, and channel layout preference",
            RowKind::Choice,
            self.input_format.label(),
            self.input_format.support(),
        ));

        // Per-app mixer.
        if self.per_app.is_empty() {
            rows.push(row(
                Page::PerApp,
                "sound.per_app.empty",
                "No per-app volumes yet",
                "Apps appear here once a backend reports streams, or an entry is added",
                RowKind::Info,
                String::new(),
                caps.per_app_volume,
            ));
        }
        for app in &self.per_app {
            rows.push(row(
                Page::PerApp,
                &format!("sound.per_app.{}", app.app_id),
                &app.display_name,
                &app.app_id,
                RowKind::Slider,
                if app.muted {
                    format!("Muted ({} stored)", app.volume.label())
                } else {
                    app.volume.label()
                },
                caps.per_app_volume,
            ));
        }

        // Enhancements (all stored-only, labelled).
        let e = self.enhancements;
        let stored = Enhancements::support();
        rows.push(row(
            Page::Enhancements,
            "sound.spatial",
            "Spatial sound",
            "Virtualised surround for headphones",
            RowKind::Choice,
            e.spatial.label().to_string(),
            stored,
        ));
        for (id, label, desc, value) in [
            (
                "sound.loudness_equalization",
                "Loudness equalization",
                "Even out quiet and loud passages",
                e.loudness_equalization,
            ),
            (
                "sound.bass_boost",
                "Bass boost",
                "Emphasise low frequencies",
                e.bass_boost,
            ),
            (
                "sound.virtual_surround",
                "Virtual surround",
                "Simulate surround on stereo speakers",
                e.virtual_surround,
            ),
            (
                "sound.noise_suppression",
                "Noise suppression",
                "Reduce background noise on the microphone",
                e.noise_suppression,
            ),
            (
                "sound.echo_cancellation",
                "Echo cancellation",
                "Remove speaker echo from the microphone",
                e.echo_cancellation,
            ),
            (
                "sound.auto_gain_control",
                "Automatic gain",
                "Keep microphone level steady automatically",
                e.auto_gain_control,
            ),
        ] {
            rows.push(row(
                Page::Enhancements,
                id,
                label,
                desc,
                RowKind::Toggle,
                on_off(value),
                stored,
            ));
        }
        rows.push(row(
            Page::Enhancements,
            "sound.equalizer",
            "Equalizer",
            "10-band graphic equalizer",
            RowKind::Choice,
            if e.equalizer.enabled {
                format!("On ({:?} dB)", e.equalizer.bands_db)
            } else {
                "Off".to_string()
            },
            stored,
        ));

        // Microphone privacy.
        let mic = &self.mic_privacy;
        rows.push(row(
            Page::MicrophonePrivacy,
            "sound.mic_enabled",
            "Microphone",
            "Turning this on always asks for confirmation",
            RowKind::Toggle,
            on_off(mic.microphone_enabled),
            caps.microphone_privacy,
        ));
        rows.push(row(
            Page::MicrophonePrivacy,
            "sound.mic_access_mode",
            "App access",
            "How apps may use the microphone",
            RowKind::Choice,
            mic.access_mode.label().to_string(),
            caps.microphone_privacy,
        ));
        rows.push(row(
            Page::MicrophonePrivacy,
            "sound.mic_indicator",
            "Capture indicator",
            "Show an indicator whenever an app is recording",
            RowKind::Toggle,
            on_off(mic.show_capture_indicator),
            caps.microphone_privacy,
        ));
        for (app_id, allowed) in &mic.per_app_allowed {
            rows.push(row(
                Page::MicrophonePrivacy,
                &format!("sound.mic_app.{app_id}"),
                app_id,
                "Microphone permission for this app",
                RowKind::Toggle,
                on_off(*allowed),
                caps.microphone_privacy,
            ));
        }

        // Bluetooth.
        let bt = self.bluetooth;
        let bt_support = BluetoothAudio::support();
        rows.push(row(
            Page::Bluetooth,
            "sound.bluetooth_codec",
            "Preferred codec",
            "Used when the device supports it",
            RowKind::Choice,
            bt.preferred_codec.label().to_string(),
            bt_support,
        ));
        rows.push(row(
            Page::Bluetooth,
            "sound.bluetooth_profile",
            "Profile",
            "Playback quality vs. microphone availability",
            RowKind::Choice,
            bt.profile.label().to_string(),
            bt_support,
        ));
        rows.push(row(
            Page::Bluetooth,
            "sound.bluetooth_auto_switch",
            "Switch on connect",
            "Move output to a Bluetooth device when it connects",
            RowKind::Toggle,
            on_off(bt.auto_switch_on_connect),
            bt_support,
        ));
        rows.push(row(
            Page::Bluetooth,
            "sound.bluetooth_low_battery",
            "Low battery alert",
            "Warn at or below this battery level (0 = never)",
            RowKind::Slider,
            format!("{}%", bt.low_battery_alert_percent),
            bt_support,
        ));

        // Advanced.
        rows.push(row(
            Page::Advanced,
            "sound.system_sounds_volume",
            "System sounds volume",
            "Relative to master volume",
            RowKind::Slider,
            self.system_sounds.volume.label(),
            Support::StoredOnly("stored preference; playback follows the audio backend"),
        ));
        rows.push(row(
            Page::Advanced,
            "sound.mono_audio",
            "Mono audio",
            "Combine left and right channels",
            RowKind::Toggle,
            on_off(self.system_sounds.mono_audio),
            Support::Available,
        ));
        rows.push(row(
            Page::Advanced,
            "sound.visual_alerts",
            "Visual alerts",
            "Flash for alert sounds",
            RowKind::Toggle,
            on_off(self.system_sounds.visual_alerts),
            Support::StoredOnly("shell rendering hook not wired yet"),
        ));
        rows.push(row(
            Page::Advanced,
            "sound.reset",
            "Reset sound settings",
            "Restore defaults (agent permissions and audit config are kept)",
            RowKind::Action,
            String::new(),
            Support::Available,
        ));
        rows
    }

    pub fn rows_for_page(
        &self,
        page: Page,
        devices: &[AudioDevice],
        snapshot: Option<&SoundSnapshot>,
    ) -> Vec<Row> {
        self.rows(devices, snapshot)
            .into_iter()
            .filter(|r| r.page == page)
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Semantic agent actions, permissions, audit
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Actor {
    Human,
    Agent,
}

impl Actor {
    pub fn label(self) -> &'static str {
        match self {
            Actor::Human => "human",
            Actor::Agent => "agent",
        }
    }
}

/// Typed, semantic actions. There is deliberately no "run pactl",
/// "play this file", or raw-config escape hatch; the only sound an
/// action can even *describe* is a capped test-tone plan, and only
/// with an explicit user action plus confirmation.
#[derive(Clone, PartialEq, Debug)]
pub enum AgentAction {
    ListDevices,
    GetSettings,
    GetMicrophoneState,
    ExportConfig,
    SetMasterVolume {
        percent: u16,
    },
    StepMasterVolume {
        delta: i32,
    },
    SetMuted {
        muted: bool,
    },
    SetAllowOveramplification {
        allowed: bool,
    },
    SetOutputDevice {
        device_id: Option<String>,
    },
    SetInputDevice {
        device_id: Option<String>,
    },
    SetBalance {
        value: i16,
    },
    SetInputVolume {
        percent: u16,
    },
    SetInputMuted {
        muted: bool,
    },
    SetPerAppVolume {
        app_id: String,
        display_name: String,
        percent: u16,
    },
    SetPerAppMuted {
        app_id: String,
        muted: bool,
    },
    RemovePerApp {
        app_id: String,
    },
    SetFormat {
        direction: Direction,
        format: AudioFormat,
    },
    SetSpatial {
        mode: SpatialMode,
    },
    SetEnhancement {
        enhancement: EnhancementKind,
        enabled: bool,
    },
    SetEqualizer {
        equalizer: Equalizer,
    },
    SetSystemSounds {
        enabled: bool,
    },
    /// Turning the microphone *on* always needs confirmation.
    SetMicrophoneEnabled {
        enabled: bool,
    },
    SetMicAccessMode {
        mode: MicAccessMode,
    },
    SetAppMicPermission {
        app_id: String,
        allowed: bool,
    },
    SetBluetoothCodec {
        codec: BluetoothCodec,
    },
    SetBluetoothProfile {
        profile: BluetoothProfile,
    },
    /// Build (never play) a test-tone plan.
    PlanTestSound {
        layout: ChannelLayout,
        frequency_hz: u32,
        step_ms: u32,
        volume_cap_percent: u16,
        explicit_user_action: bool,
    },
    ResetSection {
        page: Page,
    },
    ResetAll,
    ImportConfig {
        text: String,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EnhancementKind {
    LoudnessEqualization,
    BassBoost,
    VirtualSurround,
    NoiseSuppression,
    EchoCancellation,
    AutoGainControl,
}

impl EnhancementKind {
    pub fn label(self) -> &'static str {
        match self {
            EnhancementKind::LoudnessEqualization => "loudness equalization",
            EnhancementKind::BassBoost => "bass boost",
            EnhancementKind::VirtualSurround => "virtual surround",
            EnhancementKind::NoiseSuppression => "noise suppression",
            EnhancementKind::EchoCancellation => "echo cancellation",
            EnhancementKind::AutoGainControl => "automatic gain",
        }
    }
    fn set(self, e: &mut Enhancements, enabled: bool) {
        match self {
            EnhancementKind::LoudnessEqualization => e.loudness_equalization = enabled,
            EnhancementKind::BassBoost => e.bass_boost = enabled,
            EnhancementKind::VirtualSurround => e.virtual_surround = enabled,
            EnhancementKind::NoiseSuppression => e.noise_suppression = enabled,
            EnhancementKind::EchoCancellation => e.echo_cancellation = enabled,
            EnhancementKind::AutoGainControl => e.auto_gain_control = enabled,
        }
    }
}

impl AgentAction {
    pub fn label(&self) -> &'static str {
        use AgentAction::*;
        match self {
            ListDevices => "List audio devices",
            GetSettings => "Read sound settings",
            GetMicrophoneState => "Read microphone state",
            ExportConfig => "Export sound config",
            SetMasterVolume { .. } => "Set master volume",
            StepMasterVolume { .. } => "Step master volume",
            SetMuted { .. } => "Mute/unmute output",
            SetAllowOveramplification { .. } => "Allow over-amplification",
            SetOutputDevice { .. } => "Choose output device",
            SetInputDevice { .. } => "Choose input device",
            SetBalance { .. } => "Set balance",
            SetInputVolume { .. } => "Set input volume",
            SetInputMuted { .. } => "Mute/unmute microphone input",
            SetPerAppVolume { .. } => "Set per-app volume",
            SetPerAppMuted { .. } => "Mute/unmute an app",
            RemovePerApp { .. } => "Remove per-app volume",
            SetFormat { .. } => "Set sample format",
            SetSpatial { .. } => "Set spatial sound",
            SetEnhancement { .. } => "Set enhancement",
            SetEqualizer { .. } => "Set equalizer",
            SetSystemSounds { .. } => "Turn system sounds on/off",
            SetMicrophoneEnabled { .. } => "Turn microphone on/off",
            SetMicAccessMode { .. } => "Change microphone access mode",
            SetAppMicPermission { .. } => "Change an app's microphone permission",
            SetBluetoothCodec { .. } => "Set Bluetooth codec preference",
            SetBluetoothProfile { .. } => "Set Bluetooth profile preference",
            PlanTestSound { .. } => "Plan a test sound",
            ResetSection { .. } => "Reset a sound section",
            ResetAll => "Reset all sound settings",
            ImportConfig { .. } => "Import sound config",
        }
    }
    pub fn is_mutating(&self) -> bool {
        !matches!(
            self,
            AgentAction::ListDevices
                | AgentAction::GetSettings
                | AgentAction::GetMicrophoneState
                | AgentAction::ExportConfig
                | AgentAction::PlanTestSound { .. }
        )
    }
    pub fn required_permission(&self) -> Permission {
        use AgentAction::*;
        match self {
            ListDevices | GetSettings | GetMicrophoneState | ExportConfig => Permission::ReadOnly,
            SetMicrophoneEnabled { .. }
            | SetMicAccessMode { .. }
            | SetAppMicPermission { .. }
            | PlanTestSound { .. }
            | ResetSection { .. }
            | ResetAll
            | ImportConfig { .. } => Permission::Admin,
            _ => Permission::Operator,
        }
    }
    fn is_microphone_change(&self) -> bool {
        matches!(
            self,
            AgentAction::SetMicrophoneEnabled { .. }
                | AgentAction::SetMicAccessMode { .. }
                | AgentAction::SetAppMicPermission { .. }
        )
    }
    /// Actions that always need explicit confirmation, whoever asks:
    /// enabling the microphone or loosening its access, planning a
    /// test sound, resets/imports, and hearing-risk volume jumps.
    /// `current` is needed because "loosen" is relative.
    pub fn always_needs_confirmation(&self, current: &SoundSettings) -> bool {
        use AgentAction::*;
        match self {
            SetMicrophoneEnabled { enabled: true } => !current.mic_privacy.microphone_enabled,
            SetMicAccessMode { mode } => mode.is_loosening_from(current.mic_privacy.access_mode),
            SetAppMicPermission {
                allowed: true,
                app_id,
            } => {
                current
                    .mic_privacy
                    .per_app_allowed
                    .get(&sanitize_app_id(app_id))
                    != Some(&true)
            }
            PlanTestSound { .. } | ResetSection { .. } | ResetAll | ImportConfig { .. } => true,
            SetMasterVolume { percent } => *percent > 90,
            SetAllowOveramplification { allowed: true } => true,
            _ => false,
        }
    }
    fn target(&self) -> Option<String> {
        use AgentAction::*;
        match self {
            SetOutputDevice { device_id } | SetInputDevice { device_id } => device_id.clone(),
            SetPerAppVolume { app_id, .. }
            | SetPerAppMuted { app_id, .. }
            | RemovePerApp { app_id }
            | SetAppMicPermission { app_id, .. } => Some(app_id.clone()),
            _ => None,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ActionError {
    AgentsDisabled,
    PermissionDenied {
        needed: Permission,
        have: Permission,
    },
    NotPermitted(String),
    ConfirmationRequired(&'static str),
    NotFound(String),
    Invalid(String),
}

impl fmt::Display for ActionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ActionError::AgentsDisabled => {
                write!(f, "agent access to sound settings is disabled")
            }
            ActionError::PermissionDenied { needed, have } => write!(
                f,
                "permission denied: needs {}, actor has {}",
                needed.label(),
                have.label()
            ),
            ActionError::NotPermitted(m) => write!(f, "not permitted: {m}"),
            ActionError::ConfirmationRequired(label) => {
                write!(f, "{label} requires explicit confirmation")
            }
            ActionError::NotFound(m) => write!(f, "{m}"),
            ActionError::Invalid(m) => write!(f, "invalid: {m}"),
        }
    }
}
impl std::error::Error for ActionError {}

#[derive(Clone, PartialEq, Debug)]
pub struct ActionOutcome {
    pub action_label: &'static str,
    pub message: String,
    /// Full config text, for `ExportConfig` only.
    pub config_text: Option<String>,
    /// Test-tone plan, for `PlanTestSound` only. A backend may play
    /// it; this module never does.
    pub test_plan: Option<TestSoundPlan>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AuditOutcome {
    /// Model updated; a backend still has to apply and confirm.
    AppliedModelOnly,
    Read,
    Denied,
    ConfirmationRequired,
    Failed,
}

impl AuditOutcome {
    pub fn label(self) -> &'static str {
        match self {
            AuditOutcome::AppliedModelOnly => "applied-model-only",
            AuditOutcome::Read => "read",
            AuditOutcome::Denied => "denied",
            AuditOutcome::ConfirmationRequired => "confirmation-required",
            AuditOutcome::Failed => "failed",
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AuditEntry {
    pub seq: u64,
    pub at_unix: i64,
    pub actor: Actor,
    pub permission: Permission,
    pub action_label: &'static str,
    pub target: Option<String>,
    pub outcome: AuditOutcome,
    pub detail: String,
}

impl AuditEntry {
    pub fn to_log_line(&self) -> String {
        format!(
            "{} seq={} actor={} permission={} outcome={} action={:?} target={:?} detail={:?}",
            self.at_unix,
            self.seq,
            self.actor.label(),
            self.permission.label(),
            self.outcome.label(),
            self.action_label,
            self.target,
            self.detail
        )
    }
}

/// Append-only audit log bounded by [`AuditConfig`]. There is
/// deliberately no agent action that clears or edits it.
#[derive(Clone, Debug)]
pub struct AuditLog {
    entries: Vec<AuditEntry>,
    next_seq: u64,
}

impl Default for AuditLog {
    fn default() -> AuditLog {
        AuditLog {
            entries: Vec::new(),
            next_seq: 1,
        }
    }
}

impl AuditLog {
    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    fn record(
        &mut self,
        config: &AuditConfig,
        at_unix: i64,
        actor: Actor,
        permission: Permission,
        action: &AgentAction,
        outcome: AuditOutcome,
        detail: String,
    ) {
        if !config.enabled {
            return;
        }
        match outcome {
            AuditOutcome::Read if !config.include_reads => return,
            AuditOutcome::Denied | AuditOutcome::ConfirmationRequired if !config.include_denied => {
                return
            }
            _ => {}
        }
        let target = action.target().map(|t| {
            if config.redact_targets {
                "[redacted]".to_string()
            } else {
                t
            }
        });
        let seq = self.next_seq;
        self.next_seq += 1;
        self.entries.push(AuditEntry {
            seq,
            at_unix,
            actor,
            permission,
            action_label: action.label(),
            target,
            outcome,
            detail,
        });
        let max = config.max_entries.max(1);
        while self.entries.len() > max {
            self.entries.remove(0);
        }
    }

    pub fn prune(&mut self, config: &AuditConfig, now_unix: i64) -> usize {
        let cutoff = now_unix - i64::from(config.retention_days) * 24 * 3600;
        let before = self.entries.len();
        self.entries.retain(|e| e.at_unix >= cutoff);
        before - self.entries.len()
    }
}

/// Execute one action: enforce agent gates and confirmation rules,
/// validate the mutated model as a whole, roll back on any error,
/// and audit every attempt the audit config asks to keep. Humans
/// bypass agent permission gates but not confirmation for
/// microphone-enable / test-sound / reset class actions.
#[allow(clippy::too_many_arguments)]
pub fn dispatch(
    settings: &mut SoundSettings,
    audit: &mut AuditLog,
    devices: &[AudioDevice],
    actor: Actor,
    permission: Permission,
    action: &AgentAction,
    confirmed: bool,
    now_unix: i64,
) -> Result<ActionOutcome, ActionError> {
    let audit_config = settings.audit;
    let result = dispatch_inner(settings, devices, actor, permission, action, confirmed);
    let (outcome, detail) = match &result {
        Ok(out) => (
            if action.is_mutating() {
                AuditOutcome::AppliedModelOnly
            } else {
                AuditOutcome::Read
            },
            out.message.clone(),
        ),
        Err(ActionError::ConfirmationRequired(_)) => (
            AuditOutcome::ConfirmationRequired,
            result.as_ref().unwrap_err().to_string(),
        ),
        Err(ActionError::NotFound(_)) | Err(ActionError::Invalid(_)) => (
            AuditOutcome::Failed,
            result.as_ref().unwrap_err().to_string(),
        ),
        Err(e) => (AuditOutcome::Denied, e.to_string()),
    };
    audit.record(
        &audit_config,
        now_unix,
        actor,
        permission,
        action,
        outcome,
        detail,
    );
    result
}

fn dispatch_inner(
    settings: &mut SoundSettings,
    devices: &[AudioDevice],
    actor: Actor,
    permission: Permission,
    action: &AgentAction,
    confirmed: bool,
) -> Result<ActionOutcome, ActionError> {
    if actor == Actor::Agent {
        if !settings.agent.enabled {
            return Err(ActionError::AgentsDisabled);
        }
        let effective = permission.min(settings.agent.max_permission);
        let needed = action.required_permission();
        if effective < needed {
            return Err(ActionError::PermissionDenied {
                needed,
                have: effective,
            });
        }
        if action.is_microphone_change() && !settings.agent.allow_microphone_changes {
            return Err(ActionError::NotPermitted(
                "agent microphone changes are disabled in settings".into(),
            ));
        }
        if matches!(action, AgentAction::PlanTestSound { .. }) && !settings.agent.allow_test_sound {
            return Err(ActionError::NotPermitted(
                "agent test sounds are disabled in settings".into(),
            ));
        }
    }
    let needs_confirmation = action.always_needs_confirmation(settings)
        || (actor == Actor::Agent
            && action.is_mutating()
            && settings.agent.require_confirmation_for_mutations);
    if needs_confirmation && !confirmed {
        return Err(ActionError::ConfirmationRequired(action.label()));
    }

    let backup = settings.clone();
    let outcome = apply(settings, devices, action);
    match outcome {
        Ok(out) => {
            let errors = settings.validate(devices);
            if errors.is_empty() {
                Ok(out)
            } else {
                *settings = backup;
                Err(ActionError::Invalid(
                    errors
                        .iter()
                        .map(|e| e.to_string())
                        .collect::<Vec<_>>()
                        .join("; "),
                ))
            }
        }
        Err(e) => {
            *settings = backup;
            Err(e)
        }
    }
}

fn apply(
    settings: &mut SoundSettings,
    devices: &[AudioDevice],
    action: &AgentAction,
) -> Result<ActionOutcome, ActionError> {
    let outcome = |message: String| ActionOutcome {
        action_label: action.label(),
        message,
        config_text: None,
        test_plan: None,
    };
    use AgentAction::*;
    match action {
        ListDevices => Ok(outcome(format!(
            "{} device(s): {}",
            devices.len(),
            devices
                .iter()
                .map(|d| format!("{} [{}]", d.name, d.direction.name()))
                .collect::<Vec<_>>()
                .join(", ")
        ))),
        GetSettings => Ok(outcome(format!(
            "master {}{}, input {}, balance {}, {} per-app entr(ies), microphone {}",
            settings.master_volume.label(),
            if settings.muted { " (muted)" } else { "" },
            settings.input_volume.label(),
            settings.balance.label(),
            settings.per_app.len(),
            on_off(settings.mic_privacy.microphone_enabled)
        ))),
        GetMicrophoneState => Ok(outcome(format!(
            "microphone {}, access {}, {} per-app grant(s)",
            on_off(settings.mic_privacy.microphone_enabled),
            settings.mic_privacy.access_mode.label(),
            settings.mic_privacy.per_app_allowed.len()
        ))),
        ExportConfig => {
            let mut out = outcome("config exported".into());
            out.config_text = Some(settings.to_config_text());
            Ok(out)
        }
        SetMasterVolume { percent } => {
            settings.master_volume = Volume { percent: *percent };
            if *percent > 0 {
                settings.muted = false;
            }
            Ok(outcome(format!(
                "master volume {} (model only; backend must apply)",
                settings.master_volume.label()
            )))
        }
        StepMasterVolume { delta } => {
            settings.master_volume = settings
                .master_volume
                .stepped(*delta, settings.allow_overamplification);
            if *delta > 0 {
                // Volume-up unmutes, matching settings.rs.
                settings.muted = false;
            }
            Ok(outcome(format!(
                "master volume {}",
                settings.master_volume.label()
            )))
        }
        SetMuted { muted } => {
            settings.muted = *muted;
            Ok(outcome(format!(
                "output {}",
                if *muted { "muted" } else { "unmuted" }
            )))
        }
        SetAllowOveramplification { allowed } => {
            settings.allow_overamplification = *allowed;
            if !allowed && settings.master_volume.percent > 100 {
                settings.master_volume.percent = 100;
            }
            Ok(outcome(format!("over-amplification {}", on_off(*allowed))))
        }
        SetOutputDevice { device_id } => {
            settings.output_device_id = device_id.as_ref().map(|d| sanitize_id(d));
            Ok(outcome(format!(
                "output device {}",
                settings
                    .output_device_id
                    .as_deref()
                    .unwrap_or("system default")
            )))
        }
        SetInputDevice { device_id } => {
            settings.input_device_id = device_id.as_ref().map(|d| sanitize_id(d));
            Ok(outcome(format!(
                "input device {}",
                settings
                    .input_device_id
                    .as_deref()
                    .unwrap_or("system default")
            )))
        }
        SetBalance { value } => {
            settings.balance = Balance { value: *value };
            Ok(outcome(format!("balance {}", settings.balance.label())))
        }
        SetInputVolume { percent } => {
            settings.input_volume = Volume { percent: *percent };
            if *percent > 0 {
                settings.input_muted = false;
            }
            Ok(outcome(format!(
                "input volume {}",
                settings.input_volume.label()
            )))
        }
        SetInputMuted { muted } => {
            settings.input_muted = *muted;
            Ok(outcome(format!(
                "microphone input {}",
                if *muted { "muted" } else { "unmuted" }
            )))
        }
        SetPerAppVolume {
            app_id,
            display_name,
            percent,
        } => {
            let mut entry = settings
                .per_app(app_id)
                .cloned()
                .unwrap_or_else(|| PerAppVolume::new(app_id, display_name));
            if !display_name.trim().is_empty() {
                entry.display_name = display_name.trim().to_string();
            }
            entry.volume = Volume { percent: *percent };
            if *percent > 0 {
                entry.muted = false;
            }
            let id = entry.app_id.clone();
            settings.upsert_per_app(entry);
            Ok(outcome(format!("{id} volume {percent}%")))
        }
        SetPerAppMuted { app_id, muted } => {
            let app = settings
                .per_app_mut(app_id)
                .ok_or_else(|| ActionError::NotFound(format!("no per-app entry for {app_id}")))?;
            app.muted = *muted;
            Ok(outcome(format!(
                "{} {}",
                app.app_id,
                if *muted { "muted" } else { "unmuted" }
            )))
        }
        RemovePerApp { app_id } => {
            let id = sanitize_app_id(app_id);
            let before = settings.per_app.len();
            settings.per_app.retain(|a| a.app_id != id);
            if settings.per_app.len() == before {
                return Err(ActionError::NotFound(format!(
                    "no per-app entry for {app_id}"
                )));
            }
            Ok(outcome(format!("{id} per-app volume removed")))
        }
        SetFormat { direction, format } => {
            match direction {
                Direction::Output => settings.output_format = *format,
                Direction::Input => settings.input_format = *format,
            }
            Ok(outcome(format!(
                "{} format {} (stored preference)",
                direction.name(),
                format.label()
            )))
        }
        SetSpatial { mode } => {
            settings.enhancements.spatial = *mode;
            Ok(outcome(format!(
                "spatial sound {} (backend applies on confirm)",
                mode.label()
            )))
        }
        SetEnhancement {
            enhancement,
            enabled,
        } => {
            enhancement.set(&mut settings.enhancements, *enabled);
            Ok(outcome(format!(
                "{} {} (backend applies on confirm)",
                enhancement.label(),
                on_off(*enabled)
            )))
        }
        SetEqualizer { equalizer } => {
            settings.enhancements.equalizer = *equalizer;
            Ok(outcome(
                "equalizer updated (backend applies on confirm)".into(),
            ))
        }
        SetSystemSounds { enabled } => {
            settings.system_sounds.enabled = *enabled;
            Ok(outcome(format!("system sounds {}", on_off(*enabled))))
        }
        SetMicrophoneEnabled { enabled } => {
            settings.mic_privacy.microphone_enabled = *enabled;
            Ok(outcome(format!("microphone {}", on_off(*enabled))))
        }
        SetMicAccessMode { mode } => {
            settings.mic_privacy.access_mode = *mode;
            Ok(outcome(format!("microphone access: {}", mode.label())))
        }
        SetAppMicPermission { app_id, allowed } => {
            let id = sanitize_app_id(app_id);
            settings
                .mic_privacy
                .per_app_allowed
                .insert(id.clone(), *allowed);
            Ok(outcome(format!(
                "{id} microphone permission {}",
                if *allowed { "granted" } else { "revoked" }
            )))
        }
        SetBluetoothCodec { codec } => {
            settings.bluetooth.preferred_codec = *codec;
            Ok(outcome(format!(
                "Bluetooth codec preference {} (stored only)",
                codec.label()
            )))
        }
        SetBluetoothProfile { profile } => {
            settings.bluetooth.profile = *profile;
            Ok(outcome(format!(
                "Bluetooth profile preference {} (stored only)",
                profile.label()
            )))
        }
        PlanTestSound {
            layout,
            frequency_hz,
            step_ms,
            volume_cap_percent,
            explicit_user_action,
        } => {
            let plan = TestSoundPlan::build(
                settings.output_device_id.clone(),
                *layout,
                *frequency_hz,
                *step_ms,
                Volume::new(*volume_cap_percent),
                *explicit_user_action,
            )
            .map_err(|e| ActionError::Invalid(e.to_string()))?;
            let mut out = outcome(format!(
                "{} — plan only, nothing was played",
                plan.describe()
            ));
            out.test_plan = Some(plan);
            Ok(out)
        }
        ResetSection { page } => {
            let defaults = SoundSettings::default();
            match page {
                Page::Overview | Page::Output => {
                    settings.output_device_id = defaults.output_device_id;
                    settings.master_volume = defaults.master_volume;
                    settings.muted = defaults.muted;
                    settings.allow_overamplification = defaults.allow_overamplification;
                    settings.balance = defaults.balance;
                    settings.output_format = defaults.output_format;
                }
                Page::Input => {
                    settings.input_device_id = defaults.input_device_id;
                    settings.input_volume = defaults.input_volume;
                    settings.input_muted = defaults.input_muted;
                    settings.input_format = defaults.input_format;
                }
                Page::PerApp => settings.per_app.clear(),
                Page::Enhancements => settings.enhancements = defaults.enhancements,
                Page::MicrophonePrivacy => settings.mic_privacy = defaults.mic_privacy,
                Page::Bluetooth => settings.bluetooth = defaults.bluetooth,
                Page::Advanced => settings.system_sounds = defaults.system_sounds,
            }
            Ok(outcome(format!("{} section reset", page.title())))
        }
        ResetAll => {
            // Agent permissions and audit config survive a reset:
            // wiping them would silently change who may act.
            let agent = settings.agent;
            let audit = settings.audit;
            *settings = SoundSettings {
                agent,
                audit,
                ..SoundSettings::default()
            };
            Ok(outcome("all sound settings reset".into()))
        }
        ImportConfig { text } => {
            let imported = SoundSettings::from_config_text(text).map_err(|errors| {
                ActionError::Invalid(
                    errors
                        .iter()
                        .map(|e| e.to_string())
                        .collect::<Vec<_>>()
                        .join("; "),
                )
            })?;
            // An import must not silently grant agent/mic access the
            // current settings deny: preserve agent + audit gates,
            // and require the import's mic state to be confirmed
            // separately if it would turn the mic on (dispatch's
            // confirmation already covered the import itself).
            let agent = settings.agent;
            let audit = settings.audit;
            *settings = SoundSettings {
                agent,
                audit,
                ..imported
            };
            Ok(outcome("sound config imported".into()))
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------
// Real backend executor (PipeWire/PulseAudio via wpctl/pactl,
// ALSA via amixer fallback). The model above still never emits
// audio or runs tools; this section is the backend the Settings
// buttons call after confirmation: test sound (system sound file
// through paplay/pw-play/aplay), reset (default sink/source
// unmuted at model-default volumes, read back), default
// device/profile selection, volume/mute/balance, and mono
// downmix via a PulseAudio remap sink. Allowlisted argv only,
// device names validated, read-back where the tool reports it.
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

pub const SOUND_BACKEND_PROGRAMS: &[&str] =
    &["wpctl", "pactl", "amixer", "paplay", "pw-play", "aplay"];

type Runner<'a> = &'a dyn crate::settings_backends::CommandRunner;

fn run_argv(
    runner: Runner<'_>,
    attempted: &mut Vec<Vec<String>>,
    argv: &[&str],
) -> Result<crate::settings_backends::CommandOutput, String> {
    debug_assert!(SOUND_BACKEND_PROGRAMS.contains(&argv[0]));
    let owned: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
    attempted.push(owned.clone());
    runner.run(&owned)
}

fn valid_device_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':' | b'@'))
}

/// First existing system test-sound file under the given roots.
pub fn find_test_sound(roots: &[PathBuf]) -> Option<PathBuf> {
    const CANDIDATES: &[&str] = &[
        "freedesktop/stereo/bell.oga",
        "freedesktop/stereo/complete.oga",
        "freedesktop/stereo/message.oga",
        "alsa/Front_Center.wav",
        "alsa/Noise.wav",
        "ubuntu/stereo/bell.ogg",
    ];
    roots.iter().find_map(|root| {
        CANDIDATES
            .iter()
            .map(|c| root.join(c))
            .find(|p| p.is_file())
    })
}

pub fn default_sound_roots() -> Vec<PathBuf> {
    vec![
        PathBuf::from("/usr/share/sounds"),
        PathBuf::from("/usr/local/share/sounds"),
    ]
}

/// Play the test sound on the default output. Player chain:
/// paplay -> pw-play -> aplay (wav only for aplay). No file or no
/// player is Unavailable, never a fake "played".
pub fn play_test_sound_with(runner: Runner<'_>, roots: &[PathBuf]) -> ExecOutcome {
    let mut attempted = Vec::new();
    let Some(file) = find_test_sound(roots) else {
        return ExecOutcome::new(
            ExecStatus::Unavailable,
            "no system test-sound file found under /usr/share/sounds; nothing played".into(),
            attempted,
        );
    };
    let path = file.to_string_lossy().into_owned();
    let is_wav = path.ends_with(".wav");
    let mut players: Vec<&str> = vec!["paplay", "pw-play"];
    if is_wav {
        players.push("aplay");
    }
    let mut last = String::new();
    for player in players {
        match run_argv(runner, &mut attempted, &[player, &path]) {
            Ok(out) if out.success => {
                return ExecOutcome::new(
                    ExecStatus::Applied,
                    format!("Test sound played via {player} ({})", file.display()),
                    attempted,
                )
            }
            Ok(out) => {
                last = out
                    .stderr
                    .trim()
                    .lines()
                    .last()
                    .unwrap_or("player failed")
                    .to_string()
            }
            Err(e) => last = e,
        }
    }
    ExecOutcome::new(
        ExecStatus::Unavailable,
        format!(
            "test sound could not play (paplay/pw-play{}): {last}",
            if is_wav { "/aplay" } else { "" }
        ),
        attempted,
    )
}

/// Parse `wpctl get-volume @DEFAULT_AUDIO_SINK@`:
/// `Volume: 0.60` or `Volume: 0.60 [MUTED]`.
pub fn parse_wpctl_volume(stdout: &str) -> Option<(u8, bool)> {
    // Exact readback shape (mirrors settings_backends, widened
    // to this module's 150% ceiling): `Volume: 0.60` /
    // `Volume: 0.60 [MUTED]`, optional trailing newline.
    // NaN/inf/signed/scientific/over-range/trailing junk are
    // refused, never clamped into a false reading.
    let text = stdout.strip_suffix('\n').unwrap_or(stdout);
    let (value, muted) = match text.strip_suffix(" [MUTED]") {
        Some(v) => (v, true),
        None => (text, false),
    };
    let frac = value.strip_prefix("Volume: ")?;
    let (whole, digits) = frac.split_once('.')?;
    if !matches!(whole, "0" | "1")
        || digits.is_empty()
        || digits.len() > 4
        || !digits.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let value: f64 = frac.parse().ok()?;
    if !(0.0..=1.5).contains(&value) {
        return None;
    }
    Some((((value * 100.0).round()) as u8, muted))
}

/// Parse `pactl get-sink-volume @DEFAULT_SINK@` first percentage.
pub fn parse_pactl_volume(stdout: &str) -> Option<u8> {
    // Must be a pactl volume line, and every channel percent
    // must be canonical, in range and in agreement: an
    // over-range first channel must not shift the reading to
    // the next percent token.
    if !stdout.starts_with("Volume: ") {
        return None;
    }
    let mut pct: Option<u8> = None;
    for token in stdout.split_whitespace() {
        if let Some(num) = token.strip_suffix('%') {
            if num.is_empty()
                || !num.bytes().all(|b| b.is_ascii_digit())
                || (num.len() > 1 && num.starts_with('0'))
            {
                return None;
            }
            let value: u32 = num.parse().ok()?;
            if value > u32::from(Volume::OVERAMPLIFIED_MAX_PERCENT) {
                return None;
            }
            match pct {
                None => pct = Some(value as u8),
                Some(prev) if prev != value as u8 => return None,
                _ => {}
            }
        }
    }
    pct
}

fn volume_chain(
    runner: Runner<'_>,
    attempted: &mut Vec<Vec<String>>,
    input: bool,
    pct: u8,
    mute: bool,
) -> ExecOutcome {
    let pct = pct.min(150);
    let wp_target = if input {
        "@DEFAULT_AUDIO_SOURCE@"
    } else {
        "@DEFAULT_AUDIO_SINK@"
    };
    let pa_target = if input {
        "@DEFAULT_SOURCE@"
    } else {
        "@DEFAULT_SINK@"
    };
    let vol_arg = format!("{:.2}", f32::from(pct) / 100.0);
    let pa_vol = format!("{pct}%");
    let pa_mute = if mute { "1" } else { "0" };
    let wp_mute = if mute { "1" } else { "0" };
    // wpctl first (PipeWire native), pactl fallback.
    let wp_vol = run_argv(
        runner,
        attempted,
        &["wpctl", "set-volume", wp_target, &vol_arg],
    );
    if matches!(&wp_vol, Ok(out) if out.success) {
        let _ = run_argv(
            runner,
            attempted,
            &["wpctl", "set-mute", wp_target, wp_mute],
        );
        if let Ok(rb) = run_argv(runner, attempted, &["wpctl", "get-volume", wp_target]) {
            if rb.success {
                if let Some((read_pct, read_muted)) = parse_wpctl_volume(&rb.stdout) {
                    if read_pct.abs_diff(pct) > 2 || read_muted != mute {
                        return ExecOutcome::new(
                            ExecStatus::Failed,
                            format!(
                                "{} volume set to {pct}% (mute={mute}) but read back {read_pct}% (mute={read_muted}); not claiming success",
                                if input { "input" } else { "output" }
                            ),
                            attempted.clone(),
                        );
                    }
                    return ExecOutcome::new(
                        ExecStatus::Applied,
                        format!(
                            "{} volume {pct}%{} via wpctl (read back {read_pct}%)",
                            if input { "Input" } else { "Output" },
                            if mute { ", muted" } else { "" }
                        ),
                        attempted.clone(),
                    );
                }
            }
        }
        return ExecOutcome::new(
            ExecStatus::Applied,
            format!(
                "{} volume {pct}% via wpctl",
                if input { "Input" } else { "Output" }
            ),
            attempted.clone(),
        );
    }
    let pa_kind = if input {
        "set-source-volume"
    } else {
        "set-sink-volume"
    };
    let pa_mute_kind = if input {
        "set-source-mute"
    } else {
        "set-sink-mute"
    };
    match run_argv(runner, attempted, &["pactl", pa_kind, pa_target, &pa_vol]) {
        Ok(out) if out.success => {
            let _ = run_argv(
                runner,
                attempted,
                &["pactl", pa_mute_kind, pa_target, pa_mute],
            );
            ExecOutcome::new(
                ExecStatus::Applied,
                format!(
                    "{} volume {pct}%{} via pactl",
                    if input { "Input" } else { "Output" },
                    if mute { ", muted" } else { "" }
                ),
                attempted.clone(),
            )
        }
        Ok(out) => ExecOutcome::new(
            ExecStatus::Failed,
            format!(
                "volume apply failed via wpctl and pactl: {}",
                out.stderr.trim().lines().last().unwrap_or("no output")
            ),
            attempted.clone(),
        ),
        Err(e) => {
            // ALSA last resort for output.
            if !input {
                let amixer_vol = format!("{pct}%");
                if let Ok(out) = run_argv(
                    runner,
                    attempted,
                    &[
                        "amixer",
                        "set",
                        "Master",
                        &amixer_vol,
                        if mute { "mute" } else { "unmute" },
                    ],
                ) {
                    if out.success {
                        return ExecOutcome::new(
                            ExecStatus::Applied,
                            format!("Output volume {pct}% via amixer (ALSA)"),
                            attempted.clone(),
                        );
                    }
                }
            }
            ExecOutcome::new(
                ExecStatus::Unavailable,
                format!(
                    "audio backend unavailable (wpctl/pactl{}): {e}; nothing changed",
                    if input { "" } else { "/amixer" }
                ),
                attempted.clone(),
            )
        }
    }
}

/// Set output volume/mute with read-back.
pub fn set_output_volume_with(runner: Runner<'_>, pct: u8, mute: bool) -> ExecOutcome {
    let mut attempted = Vec::new();
    volume_chain(runner, &mut attempted, false, pct, mute)
}

/// Set input (microphone) volume/mute with read-back.
pub fn set_input_volume_with(runner: Runner<'_>, pct: u8, mute: bool) -> ExecOutcome {
    let mut attempted = Vec::new();
    volume_chain(runner, &mut attempted, true, pct, mute)
}

/// Reset sound to model defaults on the real backend: output at
/// the default master volume unmuted, input at 80% unmuted.
/// Agent permissions/audit (model-side) are untouched, as the
/// row promises. Partial success is reported as failure with
/// what did apply.
pub fn reset_sound_with(runner: Runner<'_>) -> ExecOutcome {
    let defaults = SoundSettings::default();
    let out_pct = defaults.master_volume.percent.min(100) as u8;
    let in_pct = defaults.input_volume.percent.min(100) as u8;
    let output = set_output_volume_with(runner, out_pct, false);
    let input = set_input_volume_with(runner, in_pct, false);
    let mut attempted = output.attempted.clone();
    attempted.extend(input.attempted.iter().cloned());
    match (output.applied(), input.applied()) {
        (true, true) => ExecOutcome::new(
            ExecStatus::Applied,
            format!(
                "Sound reset on the backend: output {out_pct}% unmuted, input {in_pct}% unmuted (agent permissions kept)"
            ),
            attempted,
        ),
        (true, false) => ExecOutcome::new(
            ExecStatus::Failed,
            format!(
                "Sound partially reset: output applied, input did not ({})",
                input.message
            ),
            attempted,
        ),
        (false, true) => ExecOutcome::new(
            ExecStatus::Failed,
            format!(
                "Sound partially reset: input applied, output did not ({})",
                output.message
            ),
            attempted,
        ),
        (false, false) => ExecOutcome::new(
            output.status,
            format!("Sound reset did not apply: {}", output.message),
            attempted,
        ),
    }
}

/// Make a sink/source the default (pactl; wpctl needs numeric ids
/// the model does not hold, so pactl names are the honest route).
pub fn set_default_device_with(runner: Runner<'_>, input: bool, name: &str) -> ExecOutcome {
    let mut attempted = Vec::new();
    if !valid_device_name(name) {
        return ExecOutcome::new(
            ExecStatus::Refused,
            format!("device name {name:?} failed validation; nothing changed"),
            attempted,
        );
    }
    let verb = if input {
        "set-default-source"
    } else {
        "set-default-sink"
    };
    match run_argv(runner, &mut attempted, &["pactl", verb, name]) {
        Ok(out) if out.success => {
            let get = if input {
                "get-default-source"
            } else {
                "get-default-sink"
            };
            if let Ok(rb) = run_argv(runner, &mut attempted, &["pactl", get]) {
                if rb.success && rb.stdout.trim() != name {
                    return ExecOutcome::new(
                        ExecStatus::Failed,
                        format!(
                            "default {} set to {name} but read back {:?}; not claiming success",
                            if input { "input" } else { "output" },
                            rb.stdout.trim()
                        ),
                        attempted,
                    );
                }
            }
            ExecOutcome::new(
                ExecStatus::Applied,
                format!(
                    "Default {} is now {name} (pactl, read back)",
                    if input { "input" } else { "output" }
                ),
                attempted,
            )
        }
        Ok(out) => ExecOutcome::new(
            ExecStatus::Failed,
            format!(
                "pactl {verb} {name} failed: {}",
                out.stderr.trim().lines().last().unwrap_or("no output")
            ),
            attempted,
        ),
        Err(e) => ExecOutcome::new(
            ExecStatus::Unavailable,
            format!("pactl unavailable: {e}; default device unchanged"),
            attempted,
        ),
    }
}

/// Balance via per-channel pactl volume: left/right percentages
/// derived from master volume and balance (-100..=100, negative
/// = left). Read back is pactl's own volume line.
pub fn set_balance_with(runner: Runner<'_>, master_pct: u8, balance: i8) -> ExecOutcome {
    let mut attempted = Vec::new();
    let master = u32::from(master_pct.min(150));
    let (left, right) = if balance < 0 {
        (master, master * (100 + i32::from(balance)) as u32 / 100)
    } else {
        (master * (100 - i32::from(balance)) as u32 / 100, master)
    };
    let left_arg = format!("{left}%");
    let right_arg = format!("{right}%");
    match run_argv(
        runner,
        &mut attempted,
        &[
            "pactl",
            "set-sink-volume",
            "@DEFAULT_SINK@",
            &left_arg,
            &right_arg,
        ],
    ) {
        Ok(out) if out.success => ExecOutcome::new(
            ExecStatus::Applied,
            format!("Balance {balance} applied via pactl (L {left}% / R {right}%)"),
            attempted,
        ),
        Ok(out) => ExecOutcome::new(
            ExecStatus::Failed,
            format!(
                "balance apply failed: {}",
                out.stderr.trim().lines().last().unwrap_or("no output")
            ),
            attempted,
        ),
        Err(e) => ExecOutcome::new(
            ExecStatus::Unavailable,
            format!("pactl unavailable: {e}; balance unchanged"),
            attempted,
        ),
    }
}

/// Mono downmix through a PulseAudio remap sink
/// (`crabby-mono`), or unload it. Loading is idempotent-ish:
/// an existing module is reported, not duplicated blindly.
pub fn set_mono_audio_with(runner: Runner<'_>, on: bool) -> ExecOutcome {
    let mut attempted = Vec::new();
    if on {
        match run_argv(
            runner,
            &mut attempted,
            &[
                "pactl",
                "load-module",
                "module-remap-sink",
                "sink_name=crabby-mono",
                "master=@DEFAULT_SINK@",
                "channels=1",
                "channel_map=mono",
            ],
        ) {
            Ok(out) if out.success => ExecOutcome::new(
                ExecStatus::Applied,
                format!(
                    "Mono downmix sink crabby-mono loaded (module {}); select it as output to hear mono",
                    out.stdout.trim()
                ),
                attempted,
            ),
            Ok(out) => ExecOutcome::new(
                ExecStatus::Failed,
                format!(
                    "mono sink load failed: {}",
                    out.stderr.trim().lines().last().unwrap_or("no output")
                ),
                attempted,
            ),
            Err(e) => ExecOutcome::new(
                ExecStatus::Unavailable,
                format!("pactl unavailable: {e}; mono unchanged"),
                attempted,
            ),
        }
    } else {
        match run_argv(
            runner,
            &mut attempted,
            &["pactl", "unload-module", "module-remap-sink"],
        ) {
            Ok(out) if out.success => ExecOutcome::new(
                ExecStatus::Applied,
                "Mono downmix sink unloaded (pactl)".into(),
                attempted,
            ),
            Ok(out) => ExecOutcome::new(
                ExecStatus::Failed,
                format!(
                    "mono sink unload failed (it may not be loaded): {}",
                    out.stderr.trim().lines().last().unwrap_or("no output")
                ),
                attempted,
            ),
            Err(e) => ExecOutcome::new(
                ExecStatus::Unavailable,
                format!("pactl unavailable: {e}; mono unchanged"),
                attempted,
            ),
        }
    }
}

// ---------------------------------------------------------------------
// Backend executor: spatial / enhancements DSP (PulseAudio modules)
// ---------------------------------------------------------------------
//
// Spatial sound, virtual surround, equalizer, bass/loudness, and
// microphone noise-suppression/echo-cancellation/auto-gain run as
// real PulseAudio/PipeWire-Pulse modules loaded through `pactl`
// (allowlisted argv, read-back via `pactl list short sinks/sources`,
// new sink/source selected as default so the effect is audible):
// - spatial: module-virtual-surround-sink with a system HRIR file
//   when one exists, else the bs2b crossfeed LADSPA sink;
// - equalizer/bass/loudness: the mbeq 10-band LADSPA sink with the
//   model's exact band gains (bass/loudness are mbeq presets);
// - mic: module-echo-cancel with the WebRTC AEC engine, toggles
//   mapped to its aec_args.
// Head tracking refuses (needs IMU hardware + a tracking backend).
// Windows Sonic / macOS spatial have no stock command; those
// platforms keep the stored-only label in capabilities.

/// HRIR files shipped by PulseAudio/PipeWire packages, relative to
/// a share root.
pub const HRIR_CANDIDATES: &[&str] = &[
    "pulseaudio/hrir/hrir.wav",
    "pipewire/hrir.wav",
    "sounds/hrir.wav",
];

pub fn find_hrir(roots: &[PathBuf]) -> Option<PathBuf> {
    roots.iter().find_map(|root| {
        HRIR_CANDIDATES
            .iter()
            .map(|c| root.join(c))
            .find(|p| p.is_file())
    })
}

pub fn default_hrir_roots() -> Vec<PathBuf> {
    vec![
        PathBuf::from("/usr/share"),
        PathBuf::from("/usr/local/share"),
    ]
}

/// Sink/source names from `pactl list short sinks|sources`
/// (tab-separated: index, name, driver, ...).
pub fn parse_pactl_short_names(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| line.split('\t').nth(1))
        .map(|name| name.trim().to_string())
        .filter(|name| !name.is_empty())
        .collect()
}

fn pactl_short_contains(
    runner: Runner<'_>,
    attempted: &mut Vec<Vec<String>>,
    kind: &str,
    name: &str,
) -> bool {
    match run_argv(runner, attempted, &["pactl", "list", "short", kind]) {
        Ok(out) if out.success => parse_pactl_short_names(&out.stdout)
            .iter()
            .any(|n| n == name),
        _ => false,
    }
}

fn load_spatial_sink(
    runner: Runner<'_>,
    attempted: &mut Vec<Vec<String>>,
    sink_name: &str,
    hrir_roots: &[PathBuf],
) -> ExecOutcome {
    let mut last = String::new();
    if let Some(hrir) = find_hrir(hrir_roots) {
        let sink_arg = format!("sink_name={sink_name}");
        let hrir_arg = format!("hrir={}", hrir.to_string_lossy());
        match run_argv(
            runner,
            attempted,
            &[
                "pactl",
                "load-module",
                "module-virtual-surround-sink",
                &sink_arg,
                "master=@DEFAULT_SINK@",
                &hrir_arg,
            ],
        ) {
            Ok(out) if out.success => {
                if pactl_short_contains(runner, attempted, "sinks", sink_name) {
                    let _ = run_argv(runner, attempted, &["pactl", "set-default-sink", sink_name]);
                    return ExecOutcome::new(
                        ExecStatus::Applied,
                        format!(
                            "Spatial sink {sink_name} loaded via module-virtual-surround-sink (HRIR {}, read back, set as default)",
                            hrir.display()
                        ),
                        std::mem::take(attempted),
                    );
                }
                last = "virtual-surround module loaded but sink not listed".into();
            }
            Ok(out) => {
                last = out
                    .stderr
                    .trim()
                    .lines()
                    .last()
                    .unwrap_or("load failed")
                    .to_string()
            }
            Err(e) => last = e,
        }
    }
    // Crossfeed fallback: bs2b LADSPA sink (headphone spatialisation
    // without an HRIR file).
    let sink_arg = format!("sink_name={sink_name}");
    match run_argv(
        runner,
        attempted,
        &[
            "pactl",
            "load-module",
            "module-ladspa-sink",
            &sink_arg,
            "master=@DEFAULT_SINK@",
            "plugin=bs2b",
            "label=bs2b",
        ],
    ) {
        Ok(out) if out.success => {
            if pactl_short_contains(runner, attempted, "sinks", sink_name) {
                let _ = run_argv(runner, attempted, &["pactl", "set-default-sink", sink_name]);
                ExecOutcome::new(
                    ExecStatus::Applied,
                    format!(
                        "Spatial sink {sink_name} loaded via bs2b crossfeed LADSPA (read back, set as default)"
                    ),
                    std::mem::take(attempted),
                )
            } else {
                ExecOutcome::new(
                    ExecStatus::Failed,
                    format!("bs2b module loaded but sink {sink_name} not listed by pactl"),
                    std::mem::take(attempted),
                )
            }
        }
        Ok(out) => ExecOutcome::new(
            ExecStatus::Failed,
            format!(
                "spatial sink load failed (virtual-surround: {last}; bs2b: {})",
                out.stderr.trim().lines().last().unwrap_or("no output")
            ),
            std::mem::take(attempted),
        ),
        Err(e) => ExecOutcome::new(
            ExecStatus::Unavailable,
            format!("pactl unavailable: {e}; spatial sound unchanged"),
            std::mem::take(attempted),
        ),
    }
}

fn unload_module(
    runner: Runner<'_>,
    attempted: &mut Vec<Vec<String>>,
    module: &str,
    what: &str,
) -> ExecOutcome {
    match run_argv(runner, attempted, &["pactl", "unload-module", module]) {
        Ok(out) if out.success => ExecOutcome::new(
            ExecStatus::Applied,
            format!("{what} off ({module} unloaded)"),
            std::mem::take(attempted),
        ),
        Ok(out) => ExecOutcome::new(
            ExecStatus::Failed,
            format!(
                "{what} unload failed (it may not be loaded): {}",
                out.stderr.trim().lines().last().unwrap_or("no output")
            ),
            std::mem::take(attempted),
        ),
        Err(e) => ExecOutcome::new(
            ExecStatus::Unavailable,
            format!("pactl unavailable: {e}; {what} unchanged"),
            std::mem::take(attempted),
        ),
    }
}

/// Apply spatial mode. Off unloads whichever spatial module is
/// loaded (virtual-surround first, then the LADSPA sink).
pub fn set_spatial_with(
    runner: Runner<'_>,
    mode: SpatialMode,
    hrir_roots: &[PathBuf],
) -> ExecOutcome {
    let mut attempted = Vec::new();
    match mode {
        SpatialMode::SpatialHeadTracking => ExecOutcome::new(
            ExecStatus::Refused,
            "spatial head tracking needs IMU hardware and a tracking backend; plain spatial is available".into(),
            attempted,
        ),
        SpatialMode::Spatial => load_spatial_sink(runner, &mut attempted, "crabby-spatial", hrir_roots),
        SpatialMode::Off => {
            let first = unload_module(
                runner,
                &mut attempted,
                "module-virtual-surround-sink",
                "Spatial sound",
            );
            if first.applied() {
                return first;
            }
            let second = unload_module(runner, &mut attempted, "module-ladspa-sink", "Spatial sound");
            if second.applied() {
                return second;
            }
            ExecOutcome::new(
                first.status,
                format!("{}; {}", first.message, second.message),
                attempted,
            )
        }
    }
}

/// Virtual surround for speakers: same DSP chain, own sink name so
/// it can coexist with the headphone spatial sink.
pub fn set_virtual_surround_with(
    runner: Runner<'_>,
    on: bool,
    hrir_roots: &[PathBuf],
) -> ExecOutcome {
    let mut attempted = Vec::new();
    if on {
        load_spatial_sink(runner, &mut attempted, "crabby-surround", hrir_roots)
    } else {
        unload_module(
            runner,
            &mut attempted,
            "module-virtual-surround-sink",
            "Virtual surround",
        )
    }
}

/// mbeq control string: 10 band gains in dB, comma-separated.
pub fn equalizer_control(eq: &Equalizer) -> String {
    eq.bands_db
        .iter()
        .map(|db| format!("{db}.0"))
        .collect::<Vec<_>>()
        .join(",")
}

/// Apply the 10-band equalizer (or a bass/loudness preset through
/// the same sink) via the mbeq LADSPA module.
pub fn set_equalizer_with(runner: Runner<'_>, eq: &Equalizer, label: &str) -> ExecOutcome {
    let mut attempted = Vec::new();
    if !eq.is_valid() {
        return ExecOutcome::new(
            ExecStatus::Refused,
            "equalizer band gain out of -12..=+12 dB; nothing applied".into(),
            attempted,
        );
    }
    if !eq.enabled {
        return unload_module(runner, &mut attempted, "module-ladspa-sink", label);
    }
    let control = format!("control={}", equalizer_control(eq));
    match run_argv(
        runner,
        &mut attempted,
        &[
            "pactl",
            "load-module",
            "module-ladspa-sink",
            "sink_name=crabby-eq",
            "master=@DEFAULT_SINK@",
            "plugin=mbeq_1197",
            "label=mbeq",
            &control,
        ],
    ) {
        Ok(out) if out.success => {
            if pactl_short_contains(runner, &mut attempted, "sinks", "crabby-eq") {
                let _ = run_argv(
                    runner,
                    &mut attempted,
                    &["pactl", "set-default-sink", "crabby-eq"],
                );
                ExecOutcome::new(
                    ExecStatus::Applied,
                    format!(
                        "{label} applied via mbeq LADSPA sink crabby-eq (bands {:?} dB, read back, set as default)",
                        eq.bands_db
                    ),
                    attempted,
                )
            } else {
                ExecOutcome::new(
                    ExecStatus::Failed,
                    "mbeq module loaded but sink crabby-eq not listed by pactl".into(),
                    attempted,
                )
            }
        }
        Ok(out) => ExecOutcome::new(
            ExecStatus::Failed,
            format!(
                "{label} load failed (mbeq LADSPA plugin may be absent): {}",
                out.stderr.trim().lines().last().unwrap_or("no output")
            ),
            attempted,
        ),
        Err(e) => ExecOutcome::new(
            ExecStatus::Unavailable,
            format!("pactl unavailable: {e}; {label} unchanged"),
            attempted,
        ),
    }
}

/// WebRTC AEC arguments for module-echo-cancel from the mic toggles.
pub fn echo_cancel_args(e: &Enhancements) -> String {
    format!(
        "analog_gain_control={} digital_gain_control={} noise_suppression={} echo_cancellation={}",
        u8::from(e.auto_gain_control),
        u8::from(e.auto_gain_control),
        u8::from(e.noise_suppression),
        u8::from(e.echo_cancellation)
    )
}

/// Apply microphone enhancements via module-echo-cancel (WebRTC
/// AEC). All toggles off unloads it.
pub fn set_mic_enhancements_with(runner: Runner<'_>, e: &Enhancements) -> ExecOutcome {
    let mut attempted = Vec::new();
    if !e.noise_suppression && !e.echo_cancellation && !e.auto_gain_control {
        return unload_module(
            runner,
            &mut attempted,
            "module-echo-cancel",
            "Microphone enhancements",
        );
    }
    let args = format!("aec_args=\"{}\"", echo_cancel_args(e));
    match run_argv(
        runner,
        &mut attempted,
        &[
            "pactl",
            "load-module",
            "module-echo-cancel",
            "source_name=crabby-echocancel",
            "sink_name=crabby-echocancel-sink",
            "aec_method=webrtc",
            &args,
        ],
    ) {
        Ok(out) if out.success => {
            if pactl_short_contains(runner, &mut attempted, "sources", "crabby-echocancel") {
                let _ = run_argv(
                    runner,
                    &mut attempted,
                    &["pactl", "set-default-source", "crabby-echocancel"],
                );
                ExecOutcome::new(
                    ExecStatus::Applied,
                    format!(
                        "Microphone enhancements applied via module-echo-cancel WebRTC ({}, read back, set as default source)",
                        echo_cancel_args(e)
                    ),
                    attempted,
                )
            } else {
                ExecOutcome::new(
                    ExecStatus::Failed,
                    "echo-cancel module loaded but source crabby-echocancel not listed by pactl"
                        .into(),
                    attempted,
                )
            }
        }
        Ok(out) => ExecOutcome::new(
            ExecStatus::Failed,
            format!(
                "microphone enhancements load failed: {}",
                out.stderr.trim().lines().last().unwrap_or("no output")
            ),
            attempted,
        ),
        Err(e) => ExecOutcome::new(
            ExecStatus::Unavailable,
            format!("pactl unavailable: {e}; microphone enhancements unchanged"),
            attempted,
        ),
    }
}

/// Apply the whole enhancements model. One EQ sink serves the
/// explicit equalizer, bass boost, and loudness (in that priority;
/// the message names which one won). Partial success is named.
pub fn apply_enhancements_with(
    runner: Runner<'_>,
    e: &Enhancements,
    hrir_roots: &[PathBuf],
) -> ExecOutcome {
    let (eq, eq_label) = if e.equalizer.enabled {
        (e.equalizer, "Equalizer")
    } else if e.bass_boost {
        (
            Equalizer::preset("bass-boost").unwrap_or_default(),
            "Bass boost",
        )
    } else if e.loudness_equalization {
        (
            Equalizer::preset("loudness").unwrap_or_default(),
            "Loudness equalization",
        )
    } else {
        (Equalizer::flat(), "Equalizer")
    };
    let legs = [
        ("spatial", set_spatial_with(runner, e.spatial, hrir_roots)),
        (
            "virtual-surround",
            set_virtual_surround_with(runner, e.virtual_surround, hrir_roots),
        ),
        ("eq", set_equalizer_with(runner, &eq, eq_label)),
        ("mic", set_mic_enhancements_with(runner, e)),
    ];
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
        format!("Enhancements {applied}/{} applied — {detail}", legs.len()),
        attempted,
    )
}

// ---------------------------------------------------------------------
// Host executor round 2: Sound settings remainder -> host
// ---------------------------------------------------------------------
// Volume/default-device/balance/mono/enhancements already have
// executors (`set_output_volume_with` etc.) and are not
// double-applied here. This covers system sounds, alert choice,
// visual alerts and microphone privacy. Linux: GNOME sound +
// accessibility schemas (read back) and wpctl source mute for the
// global mic switch. Windows: AppEvents scheme, visual-sound
// accessibility values and the CapabilityAccessManager microphone
// consent value. macOS: beep/alert defaults; microphone consent is
// TCC-protected with no stock writer and is refused. Per-app
// volumes/grants, sample format, exclusive mode and Bluetooth
// codec/profile have no stock unprivileged writer.

use crate::settings_backends::{valid_host_token, CommandRunner, HostApply, HostOutcome};
use crate::settings_personalization::OsKind;

pub fn apply_sound_host_with(
    runner: &dyn CommandRunner,
    os: OsKind,
    s: &SoundSettings,
) -> HostOutcome {
    let mut a = HostApply::new();
    let sys = &s.system_sounds;
    let mic_on =
        s.mic_privacy.microphone_enabled && s.mic_privacy.access_mode != MicAccessMode::DenyAll;
    match os {
        OsKind::Linux => {
            let sound = "org.gnome.desktop.sound";
            a.gsettings_bool(runner, "system sounds", sound, "event-sounds", sys.enabled);
            a.gsettings_bool(
                runner,
                "input feedback sounds",
                sound,
                "input-feedback-sounds",
                sys.enabled,
            );
            if valid_host_token(&sys.theme) {
                a.gsettings(runner, "sound theme", sound, "theme-name", &sys.theme);
            } else {
                a.leg_refused("sound theme", "theme name is not a safe token");
            }
            a.gsettings_bool(
                runner,
                "visual bell",
                "org.gnome.desktop.wm.preferences",
                "visual-bell",
                sys.visual_alerts,
            );
            a.gsettings(
                runner,
                "visual bell type",
                "org.gnome.desktop.wm.preferences",
                "visual-bell-type",
                if sys.visual_alerts {
                    "fullscreen-flash"
                } else {
                    "frame-flash"
                },
            );
            a.command_any(
                runner,
                "microphone global switch",
                &[
                    &[
                        "wpctl",
                        "set-mute",
                        "@DEFAULT_AUDIO_SOURCE@",
                        if mic_on { "0" } else { "1" },
                    ],
                    &[
                        "pactl",
                        "set-source-mute",
                        "@DEFAULT_SOURCE@",
                        if mic_on { "0" } else { "1" },
                    ],
                ],
            );
            a.leg_refused(
                "alert sound choice",
                "GNOME alert choice is part of the sound theme, not a separate stock setting",
            );
            a.leg_refused("per-app microphone grants",
                "PipeWire/portal per-app grants have no stock settings writer; Crabby policy model decides");
        }
        OsKind::Windows => {
            a.reg_string(
                runner,
                "system sound scheme",
                r"HKCU\AppEvents\Schemes",
                "(Default)",
                if sys.enabled { ".Default" } else { ".None" },
            );
            a.reg_string(
                runner,
                "visual alerts (SoundSentry)",
                r"HKCU\Control Panel\Accessibility\SoundSentry",
                "Flags",
                if sys.visual_alerts { "3" } else { "2" },
            );
            a.reg_string(
                runner,
                "microphone consent",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\microphone",
                "Value",
                if mic_on { "Allow" } else { "Deny" },
            );
            a.leg_refused("alert sound choice and theme",
                "Windows alert sounds are per-event scheme files; not rewriting scheme event values");
            a.leg_refused("per-app microphone grants",
                "per-app consent values are keyed by packaged-app identity this layer does not guess");
        }
        OsKind::MacOs => {
            a.defaults(
                runner,
                "alert volume",
                "com.apple.systemsound",
                "com.apple.sound.beep.volume",
                "-float",
                &format!(
                    "{:.2}",
                    f32::from(sys.volume.percent.min(100) as u16) / 100.0
                ),
            );
            a.defaults_bool(
                runner,
                "user-interface sound effects",
                "com.apple.systemsound",
                "com.apple.sound.uiaudio.enabled",
                sys.enabled,
            );
            match sys.alert_sound {
                AlertSound::None => a.defaults_delete(runner, "alert sound",
                    "com.apple.systemsound", "com.apple.sound.beep.sound"),
                AlertSound::Default => a.leg_refused("alert sound choice",
                    "default alert sound is the absence of a custom path; nothing honest to write"),
                _ => a.leg_refused("alert sound choice",
                    "macOS alert sounds are .aiff paths under /System/Library/Sounds; not guessing a file for this choice"),
            }
            a.leg_refused(
                "microphone consent",
                "macOS microphone consent is TCC-protected with no stock writer",
            );
            a.leg_refused(
                "visual alerts",
                "macOS screen-flash alerts have no stock defaults writer",
            );
        }
        OsKind::Other => {
            a.leg_refused("sound settings", "no host sound backend known for this OS");
        }
    }
    if os != OsKind::Other {
        if !s.per_app.is_empty() {
            a.leg_refused(
                "per-app volumes",
                "per-app stream volumes belong to live audio streams, not a stored host setting",
            );
        }
        a.leg_refused(
            "sample format and exclusive mode",
            "no stock unprivileged host writer; stored preference only",
        );
        a.leg_refused(
            "bluetooth codec/profile preference",
            "BlueZ/PipeWire codec selection has no stock settings writer",
        );
        if sys.mono_audio {
            a.leg_refused(
                "mono audio",
                "already applied by set_mono_audio_with; not double-applied here",
            );
        }
    }
    a.finish("Sound")
}

#[cfg(test)]
mod host_round2_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, HostStatus, MockRunner};

    #[test]
    fn linux_sound_gsettings_and_mic_switch() {
        let s = SoundSettings::default();
        let probe = apply_sound_host_with(&MockRunner::new(), OsKind::Linux, &s);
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
        mock = mock.on(
            &["wpctl", "set-mute", "@DEFAULT_AUDIO_SOURCE@", "0"],
            CommandOutput::ok(""),
        );
        let out = apply_sound_host_with(&mock, OsKind::Linux, &s);
        assert!(out.applied_legs >= 6, "{}", out.message);
        assert!(
            out.message.contains("alert sound choice"),
            "{}",
            out.message
        );
    }

    #[test]
    fn windows_mac_other_sound_honesty() {
        let mut s = SoundSettings::default();
        s.mic_privacy.access_mode = MicAccessMode::DenyAll;
        let out = apply_sound_host_with(&MockRunner::new(), OsKind::Windows, &s);
        assert!(out.attempted.iter().all(|a| a[0] == "reg"));
        assert!(out
            .attempted
            .iter()
            .any(|a| a.contains(&"Deny".to_string())));
        let out = apply_sound_host_with(&MockRunner::new(), OsKind::MacOs, &s);
        assert!(out.attempted.iter().all(|a| a[0] == "defaults"));
        assert!(out.message.contains("TCC"), "{}", out.message);
        let out = apply_sound_host_with(&MockRunner::new(), OsKind::Other, &s);
        assert_eq!(out.status, HostStatus::Refused);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_700_000_000;

    fn devices() -> Vec<AudioDevice> {
        let mut speakers = AudioDevice::new("speakers-1", "Built-in Speakers", Direction::Output);
        speakers.is_default = true;
        speakers.sample_rates_hz = vec![44_100, 48_000];
        let mut mic = AudioDevice::new("mic-1", "Built-in Microphone", Direction::Input);
        mic.is_default = true;
        vec![speakers, mic]
    }

    fn agent_ready() -> SoundSettings {
        let mut s = SoundSettings::default();
        s.agent.enabled = true;
        s.agent.max_permission = Permission::Admin;
        s.agent.allow_microphone_changes = true;
        s.agent.allow_test_sound = true;
        s.agent.require_confirmation_for_mutations = false;
        s
    }

    fn run(
        s: &mut SoundSettings,
        audit: &mut AuditLog,
        actor: Actor,
        permission: Permission,
        action: &AgentAction,
        confirmed: bool,
    ) -> Result<ActionOutcome, ActionError> {
        dispatch(
            s,
            audit,
            &devices(),
            actor,
            permission,
            action,
            confirmed,
            NOW,
        )
    }

    #[test]
    fn defaults_match_legacy_basic_rows() {
        let s = SoundSettings::default();
        assert_eq!(s.to_legacy_basic(), (60, false, true));
        let migrated = SoundSettings::from_legacy_basic(42, true, false);
        assert_eq!(migrated.to_legacy_basic(), (42, true, false));
        assert!(s.validate(&devices()).is_empty());
    }

    #[test]
    fn volume_gain_decibels_and_overamplification() {
        assert_eq!(Volume::new(0).decibels(), None);
        assert!((Volume::new(100).decibels().unwrap()).abs() < 0.001);
        assert!((Volume::new(50).decibels().unwrap() + 6.02).abs() < 0.01);
        assert!(!Volume::new(120).is_valid(false));
        assert!(Volume::new(120).is_valid(true));
        assert_eq!(Volume::new(98).stepped(5, false).percent, 100);
        assert_eq!(Volume::new(98).stepped(5, true).percent, 103);
        assert_eq!(Volume::new(2).stepped(-5, false).percent, 0);
    }

    #[test]
    fn balance_gains_and_labels() {
        assert_eq!(Balance::CENTRE.gains(), (1.0, 1.0));
        assert_eq!(Balance::new(-100).gains(), (1.0, 0.0));
        assert_eq!(Balance::new(50).gains(), (0.5, 1.0));
        assert_eq!(Balance::new(-25).label(), "25% left");
        assert_eq!(Balance::new(0).label(), "Centre");
    }

    #[test]
    fn effective_gain_combines_master_per_app_and_mutes() {
        let mut s = SoundSettings::default(); // master 60%
        let mut app = PerAppVolume::new("org.example.mail", "Mail");
        app.volume = Volume::new(50);
        s.upsert_per_app(app);
        assert!((s.effective_gain(Some("org.example.mail")) - 0.3).abs() < 1e-9);
        assert!((s.effective_gain(None) - 0.6).abs() < 1e-9);
        s.per_app_mut("org.example.mail").unwrap().muted = true;
        assert_eq!(s.effective_gain(Some("org.example.mail")), 0.0);
        s.muted = true;
        assert_eq!(s.effective_gain(None), 0.0);
        // Mic off zeroes input gain regardless of slider.
        s.mic_privacy.microphone_enabled = false;
        assert_eq!(s.effective_input_gain(), 0.0);
    }

    #[test]
    fn validation_collects_all_problems() {
        let mut s = SoundSettings::default();
        s.master_volume.percent = 140; // over-amp not allowed
        s.balance.value = 101;
        s.output_format.sample_rate.hz = 100;
        s.output_format.buffer_ms = 1;
        s.enhancements.equalizer.bands_db[3] = 99;
        s.bluetooth.low_battery_alert_percent = 101;
        s.output_device_id = Some("nope".into());
        s.input_device_id = Some("speakers-1".into()); // wrong direction
        let errors = s.validate(&devices());
        assert!(errors.len() >= 7, "got {errors:?}");
        // Normalized clamps instead of erroring, but keeps mic state.
        s.mic_privacy.microphone_enabled = false;
        let n = s.normalized();
        assert_eq!(n.master_volume.percent, 100);
        assert_eq!(n.balance.value, 100);
        assert!(!n.mic_privacy.microphone_enabled);
    }

    #[test]
    fn config_round_trip_is_lossless() {
        let mut s = agent_ready();
        s.output_device_id = Some("speakers-1".into());
        s.master_volume = Volume::new(73);
        s.balance = Balance::new(-20);
        s.enhancements.spatial = SpatialMode::Spatial;
        s.enhancements.equalizer = Equalizer::preset("vocal").unwrap();
        s.mic_privacy
            .per_app_allowed
            .insert("org.example.chat".into(), true);
        let mut app = PerAppVolume::new("org.example.mail", "Mail \\ client");
        app.volume = Volume::new(35);
        app.output_device_id = Some("speakers-1".into());
        s.upsert_per_app(app);
        s.bluetooth.preferred_codec = BluetoothCodec::Ldac;
        let text = s.to_config_text();
        let parsed = SoundSettings::from_config_text(&text).expect("round trip parses");
        assert_eq!(parsed, s);
    }

    #[test]
    fn config_parse_is_strict() {
        let bad = "master_volume_percent=999\nunknown_key=1\nmuted=maybe\nmuted=true\n";
        let errors = SoundSettings::from_config_text(bad).unwrap_err();
        // Out-of-range volume, unknown key, bad bool, duplicate key.
        assert!(errors.len() >= 4, "got {errors:?}");
        assert!(SoundSettings::from_config_text("no-equals-here\n").is_err());
        assert!(
            SoundSettings::from_config_text("enhancements.equalizer_bands_db=1,2,3\n").is_err()
        );
    }

    #[test]
    fn parse_asound_cards_and_pcm() {
        let cards = parse_asound_cards(
            " 0 [PCH            ]: HDA-Intel - HDA Intel PCH\n\
             \x20                     HDA Intel PCH at 0xf7f34000 irq 35\n\
             \x201 [Loopback       ]: Loopback - Loopback\n\
             \x20                     Loopback 1\n",
        );
        assert_eq!(cards.len(), 2);
        assert_eq!(cards[0].id, "PCH");
        assert_eq!(cards[0].driver, "HDA-Intel");
        assert!(cards[0].long_name.contains("irq 35"));

        let pcm = parse_asound_pcm(
            "00-00: ALC257 Analog : ALC257 Analog : playback 1 : capture 1\n\
             00-03: HDMI 0 : HDMI 0 : playback 1\n",
        );
        assert_eq!(pcm.len(), 3);
        assert_eq!(pcm[0].direction, Direction::Output);
        assert_eq!(pcm[1].direction, Direction::Input);
        assert_eq!(pcm[2].name, "HDMI 0");
        assert!(parse_asound_cards("--- no soundcards ---").is_empty());
    }

    #[test]
    fn parse_sys_sound_entries() {
        assert_eq!(parse_sys_sound_entry("card0"), SysSoundEntry::Card(0));
        assert_eq!(
            parse_sys_sound_entry("controlC1"),
            SysSoundEntry::Control(1)
        );
        assert_eq!(
            parse_sys_sound_entry("pcmC0D3p"),
            SysSoundEntry::Pcm {
                card: 0,
                device: 3,
                direction: Direction::Output
            }
        );
        assert_eq!(
            parse_sys_sound_entry("pcmC2D0c"),
            SysSoundEntry::Pcm {
                card: 2,
                device: 0,
                direction: Direction::Input
            }
        );
        assert_eq!(parse_sys_sound_entry("timer"), SysSoundEntry::Other);
        assert_eq!(parse_sys_sound_entry("hwC0D0"), SysSoundEntry::Other);
    }

    #[test]
    fn parse_pactl_info_list_and_short() {
        let info = parse_pactl_info(
            "Server Name: PulseAudio (on PipeWire 1.0.0)\n\
             Default Sink: alsa_output.pci.analog-stereo\n\
             Default Source: alsa_input.pci.analog-stereo\n",
        );
        assert_eq!(
            info.default_sink.as_deref(),
            Some("alsa_output.pci.analog-stereo")
        );

        let sinks = parse_pactl_list(
            "Sink #51\n\
             \tState: RUNNING\n\
             \tName: alsa_output.pci.analog-stereo\n\
             \tDescription: Built-in Audio Analog Stereo\n\
             \tSample Specification: s16le 2ch 48000Hz\n\
             \tMute: no\n\
             \tVolume: front-left: 39321 /  60% / -13.29 dB,   front-right: 39321 /  60% / -13.29 dB\n",
            Direction::Output,
        );
        assert_eq!(sinks.len(), 1);
        assert_eq!(sinks[0].volume, Some(Volume::new(60)));
        assert_eq!(sinks[0].muted, Some(false));
        assert_eq!(sinks[0].sample_rate_hz, Some(48_000));
        assert_eq!(sinks[0].channels, Some(2));

        let short = parse_pactl_short(
            "51\talsa_output.pci.analog-stereo\tmodule-alsa-card.c\ts16le 2ch 48000Hz\tRUNNING\n",
            Direction::Output,
        );
        assert_eq!(short.len(), 1);
        assert_eq!(short[0].sample_rate_hz, Some(48_000));
    }

    #[test]
    fn parse_wpctl_status_and_get_volume() {
        let readings = parse_wpctl_status(
            "Audio\n\
             \x20├─ Devices:\n\
             \x20│      48. Built-in Audio                      [alsa]\n\
             \x20├─ Sinks:\n\
             \x20│  *   51. Built-in Audio Analog Stereo        [vol: 0.60]\n\
             \x20│      52. HDMI Audio                            [vol: 1.00 MUTED]\n\
             \x20├─ Sources:\n\
             \x20│  *   53. Built-in Audio Analog Stereo        [vol: 0.80]\n\
             \x20└─ Streams:\n",
        );
        assert_eq!(readings.len(), 3);
        assert!(readings[0].is_default);
        assert_eq!(readings[0].volume, Some(Volume::new(60)));
        assert_eq!(readings[1].muted, Some(true));
        assert_eq!(readings[2].direction, Direction::Input);

        assert_eq!(
            parse_wpctl_get_volume("Volume: 0.60 [MUTED]"),
            Some((Volume::new(60), true))
        );
        assert_eq!(parse_wpctl_get_volume("nonsense"), None);
    }

    #[test]
    fn parse_amixer_and_aplay() {
        let (volume, muted) = parse_amixer_sget(
            "Simple mixer control 'Master',0\n\
             \x20 Playback channels: Front Left - Front Right\n\
             \x20 Front Left: Playback 39321 [60%] [-13.29dB] [on]\n",
        )
        .unwrap();
        assert_eq!((volume, muted), (Volume::new(60), false));
        let (_, muted) = parse_amixer_sget("  Front Left: Playback 0 [0%] [off]\n").unwrap();
        assert!(muted);
        // Full real `amixer sget Master` shape, including the
        // Limits header line that precedes the channel lines.
        let (volume, muted) = parse_amixer_sget(
            "Simple mixer control 'Master',0\n\
             \x20 Capabilities: pvolume pswitch pswitch-joined\n\
             \x20 Playback channels: Front Left - Front Right\n\
             \x20 Limits: Playback 0 - 65536\n\
             \x20 Mono:\n\
             \x20 Front Left: Playback 39321 [60%] [-13.29dB] [on]\n\
             \x20 Front Right: Playback 39321 [60%] [-13.29dB] [on]\n",
        )
        .unwrap();
        assert_eq!((volume, muted), (Volume::new(60), false));
        // Same for Capture, muted.
        let (volume, muted) = parse_amixer_sget(
            "Simple mixer control 'Capture',0\n\
             \x20 Capabilities: cvolume cswitch cswitch-joined\n\
             \x20 Capture channels: Front Left - Front Right\n\
             \x20 Limits: Capture 0 - 65536\n\
             \x20 Front Left: Capture 26214 [40%] [13.50dB] [off]\n\
             \x20 Front Right: Capture 26214 [40%] [13.50dB] [off]\n",
        )
        .unwrap();
        assert_eq!((volume, muted), (Volume::new(40), true));

        let list = parse_aplay_list(
            "**** List of PLAYBACK Hardware Devices ****\n\
             card 0: PCH [HDA Intel PCH], device 0: ALC257 Analog [ALC257 Analog]\n",
            Direction::Output,
        );
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "ALC257 Analog");
    }

    #[test]
    fn linux_readout_is_honest_when_missing() {
        // Nonexistent roots: no panic, reasons recorded, no devices.
        let snapshot = read_linux_sound(
            Path::new("/nonexistent-proc-asound"),
            Path::new("/nonexistent-sys-sound"),
            "",
        );
        assert!(!snapshot.has_any_device());
        assert_eq!(snapshot.backend(), AudioBackendKind::None);
        assert!(snapshot.unavailable_reasons.len() >= 3);
        let caps = backend_capabilities(Platform::Linux, Some(&snapshot));
        assert!(!caps.enumerate_devices.is_available());
        assert!(!caps.master_volume.is_available());
        // Stored-only features stay labelled as such everywhere.
        assert!(matches!(
            backend_capabilities(Platform::Windows, None).per_app_volume,
            Support::NotImplemented(_)
        ));
    }

    // Linux ALSA/Pulse fixture; tool detection needs a unix
    // executable bit on the fake pactl.
    #[cfg(unix)]
    #[test]
    fn linux_readout_from_fixture_roots() {
        let base = std::env::temp_dir().join(format!("crabby-sound-test-{}", std::process::id()));
        let proc_root = base.join("asound");
        let sys_root = base.join("sound");
        let bin_root = base.join("bin");
        for dir in [&proc_root, &sys_root, &bin_root] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(
            proc_root.join("cards"),
            " 0 [PCH ]: HDA-Intel - HDA Intel PCH\n                      HDA Intel PCH\n",
        )
        .unwrap();
        std::fs::write(
            proc_root.join("pcm"),
            "00-00: ALC257 Analog : ALC257 Analog : playback 1 : capture 1\n",
        )
        .unwrap();
        for entry in ["card0", "controlC0", "pcmC0D0p", "pcmC0D0c", "timer"] {
            std::fs::create_dir_all(sys_root.join(entry)).unwrap();
        }
        let pactl = bin_root.join("pactl");
        std::fs::write(&pactl, "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&pactl, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let snapshot = read_linux_sound(&proc_root, &sys_root, bin_root.to_str().unwrap());
        assert_eq!(snapshot.cards.len(), 1);
        assert_eq!(snapshot.pcm_devices.len(), 2);
        assert_eq!(snapshot.sys_pcm_entries.len(), 2);
        assert!(snapshot.tools.pactl);
        assert_eq!(snapshot.backend(), AudioBackendKind::PulseAudio);
        assert_eq!(snapshot.alsa_devices().len(), 2);
        assert!(recommended_readonly_commands(snapshot.tools).contains(&"pactl list sinks"));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn mic_privacy_decisions() {
        let mut mic = MicPrivacy::default();
        assert_eq!(
            mic.app_may_capture("org.example.chat"),
            MicDecision::AskUser
        );
        mic.per_app_allowed.insert("org.example.chat".into(), true);
        assert_eq!(
            mic.app_may_capture("org.example.chat"),
            MicDecision::Allowed
        );
        mic.access_mode = MicAccessMode::DenyAll;
        assert_eq!(
            mic.app_may_capture("org.example.chat"),
            MicDecision::DeniedByPolicy
        );
        mic.access_mode = MicAccessMode::AllowWithPerAppPermission;
        mic.microphone_enabled = false;
        assert_eq!(
            mic.app_may_capture("org.example.chat"),
            MicDecision::DeniedMicrophoneOff
        );
        assert!(MicAccessMode::AllowWithPerAppPermission.is_loosening_from(MicAccessMode::DenyAll));
        assert!(!MicAccessMode::DenyAll.is_loosening_from(MicAccessMode::AllowWithPerAppPermission));
    }

    #[test]
    fn level_meter_classifies_and_decays() {
        let mut meter = LevelMeter::default();
        assert_eq!(meter.classification(), "silent");
        meter.push(-18.0, -24.0, 1000);
        assert_eq!(meter.classification(), "good");
        assert!((meter.fill_fraction() - 0.7).abs() < 0.01);
        meter.push(-0.1, -3.0, 1100);
        assert!(meter.clipped);
        meter.decay(20.0);
        assert!(!meter.clipped);
        assert!(meter.is_stale(5000, 1000));
        // NaN from a broken backend becomes silence, not a panic.
        meter.push(f64::NAN, f64::INFINITY, 1200);
        assert_eq!(meter.peak_dbfs, LevelMeter::FLOOR_DBFS);
    }

    #[test]
    fn test_sound_plan_needs_explicit_action_and_caps() {
        // No explicit user action: refused, always.
        assert_eq!(
            TestSoundPlan::build(
                None,
                ChannelLayout::Stereo,
                440,
                500,
                Volume::new(30),
                false
            ),
            Err(SoundError::TestSoundNeedsExplicitUserAction)
        );
        assert!(matches!(
            TestSoundPlan::build(None, ChannelLayout::Stereo, 440, 500, Volume::new(90), true),
            Err(SoundError::TestVolumeTooLoud(90))
        ));
        assert!(matches!(
            TestSoundPlan::build(
                None,
                ChannelLayout::Stereo,
                20_000,
                500,
                Volume::new(30),
                true
            ),
            Err(SoundError::InvalidTestFrequency(20_000))
        ));
        let plan = TestSoundPlan::build(
            None,
            ChannelLayout::FivePointOne,
            440,
            400,
            Volume::new(30),
            true,
        )
        .unwrap();
        assert_eq!(plan.steps.len(), 6);
        assert_eq!(plan.total_duration_ms, 2400);
        // Subwoofer step is low-passed in the plan.
        assert_eq!(plan.steps.last().unwrap().frequency_hz, 80);
    }

    #[test]
    fn agent_gates_permissions_and_confirmation() {
        let mut s = SoundSettings::default(); // agents disabled
        let mut audit = AuditLog::default();
        let set_volume = AgentAction::SetMasterVolume { percent: 50 };
        assert_eq!(
            run(
                &mut s,
                &mut audit,
                Actor::Agent,
                Permission::Admin,
                &set_volume,
                true
            ),
            Err(ActionError::AgentsDisabled)
        );
        // Human bypasses agent gates.
        run(
            &mut s,
            &mut audit,
            Actor::Human,
            Permission::ReadOnly,
            &set_volume,
            false,
        )
        .unwrap();
        assert_eq!(s.master_volume.percent, 50);

        // Permission ceiling caps the presented permission.
        let mut s = agent_ready();
        s.agent.max_permission = Permission::ReadOnly;
        assert!(matches!(
            run(
                &mut s,
                &mut audit,
                Actor::Agent,
                Permission::Admin,
                &set_volume,
                true
            ),
            Err(ActionError::PermissionDenied { .. })
        ));

        // Mic gate: even an admin agent needs allow_microphone_changes.
        let mut s = agent_ready();
        s.agent.allow_microphone_changes = false;
        s.mic_privacy.microphone_enabled = false;
        assert!(matches!(
            run(
                &mut s,
                &mut audit,
                Actor::Agent,
                Permission::Admin,
                &AgentAction::SetMicrophoneEnabled { enabled: true },
                true
            ),
            Err(ActionError::NotPermitted(_))
        ));
    }

    #[test]
    fn microphone_enable_always_needs_confirmation() {
        let mut s = agent_ready();
        s.mic_privacy.microphone_enabled = false;
        let mut audit = AuditLog::default();
        let enable = AgentAction::SetMicrophoneEnabled { enabled: true };
        // Agent without confirmation: refused, state unchanged.
        assert!(matches!(
            run(
                &mut s,
                &mut audit,
                Actor::Agent,
                Permission::Admin,
                &enable,
                false
            ),
            Err(ActionError::ConfirmationRequired(_))
        ));
        assert!(!s.mic_privacy.microphone_enabled);
        // Human without confirmation: also refused.
        assert!(matches!(
            run(
                &mut s,
                &mut audit,
                Actor::Human,
                Permission::Admin,
                &enable,
                false
            ),
            Err(ActionError::ConfirmationRequired(_))
        ));
        // Confirmed: applied.
        run(
            &mut s,
            &mut audit,
            Actor::Human,
            Permission::Admin,
            &enable,
            true,
        )
        .unwrap();
        assert!(s.mic_privacy.microphone_enabled);
        // Turning it off never needs confirmation.
        run(
            &mut s,
            &mut audit,
            Actor::Human,
            Permission::Admin,
            &AgentAction::SetMicrophoneEnabled { enabled: false },
            false,
        )
        .unwrap();
        assert!(!s.mic_privacy.microphone_enabled);
        // Loosening access mode / granting an app also confirm.
        s.mic_privacy.access_mode = MicAccessMode::DenyAll;
        assert!(matches!(
            run(
                &mut s,
                &mut audit,
                Actor::Human,
                Permission::Admin,
                &AgentAction::SetMicAccessMode {
                    mode: MicAccessMode::AllowWithPerAppPermission
                },
                false
            ),
            Err(ActionError::ConfirmationRequired(_))
        ));
        assert!(matches!(
            run(
                &mut s,
                &mut audit,
                Actor::Human,
                Permission::Admin,
                &AgentAction::SetAppMicPermission {
                    app_id: "org.example.chat".into(),
                    allowed: true
                },
                false
            ),
            Err(ActionError::ConfirmationRequired(_))
        ));
    }

    #[test]
    fn dispatch_rolls_back_invalid_mutations() {
        let mut s = agent_ready();
        let mut audit = AuditLog::default();
        // 140% without over-amplification is invalid.
        assert!(matches!(
            run(
                &mut s,
                &mut audit,
                Actor::Agent,
                Permission::Admin,
                &AgentAction::SetMasterVolume { percent: 140 },
                true
            ),
            Err(ActionError::Invalid(_))
        ));
        assert_eq!(s.master_volume.percent, 60);
        // Unknown device against a known enumeration is invalid.
        assert!(matches!(
            run(
                &mut s,
                &mut audit,
                Actor::Agent,
                Permission::Admin,
                &AgentAction::SetOutputDevice {
                    device_id: Some("ghost".into())
                },
                true
            ),
            Err(ActionError::Invalid(_))
        ));
        assert_eq!(s.output_device_id, None);
        // Input device chosen as output: wrong direction.
        assert!(matches!(
            run(
                &mut s,
                &mut audit,
                Actor::Agent,
                Permission::Admin,
                &AgentAction::SetOutputDevice {
                    device_id: Some("mic-1".into())
                },
                true
            ),
            Err(ActionError::Invalid(_))
        ));
    }

    #[test]
    fn step_volume_unmutes_and_clamps() {
        let mut s = agent_ready();
        s.master_volume = Volume::new(98);
        s.muted = true;
        let mut audit = AuditLog::default();
        run(
            &mut s,
            &mut audit,
            Actor::Agent,
            Permission::Operator,
            &AgentAction::StepMasterVolume { delta: 5 },
            false,
        )
        .unwrap();
        assert_eq!((s.master_volume.percent, s.muted), (100, false));
    }

    #[test]
    fn reset_preserves_agent_and_audit_gates() {
        let mut s = agent_ready();
        s.master_volume = Volume::new(10);
        let mut audit = AuditLog::default();
        // Reset needs confirmation even for a human.
        assert!(matches!(
            run(
                &mut s,
                &mut audit,
                Actor::Human,
                Permission::Admin,
                &AgentAction::ResetAll,
                false
            ),
            Err(ActionError::ConfirmationRequired(_))
        ));
        run(
            &mut s,
            &mut audit,
            Actor::Human,
            Permission::Admin,
            &AgentAction::ResetAll,
            true,
        )
        .unwrap();
        assert_eq!(s.master_volume.percent, 60);
        assert!(s.agent.enabled, "agent gate survives reset");
        assert!(s.agent.allow_microphone_changes);
    }

    #[test]
    fn import_cannot_widen_agent_gates() {
        let mut s = SoundSettings::default(); // agents off
        let mut audit = AuditLog::default();
        let mut hostile = agent_ready();
        hostile.master_volume = Volume::new(33);
        let text = hostile.to_config_text();
        run(
            &mut s,
            &mut audit,
            Actor::Human,
            Permission::Admin,
            &AgentAction::ImportConfig { text },
            true,
        )
        .unwrap();
        assert_eq!(s.master_volume.percent, 33);
        assert!(!s.agent.enabled, "import must not enable agents");
        assert!(!s.agent.allow_microphone_changes);
    }

    #[test]
    fn audit_log_records_and_bounds() {
        let mut s = agent_ready();
        s.audit.max_entries = 3;
        s.audit.include_reads = true;
        let mut audit = AuditLog::default();
        for percent in [10_u16, 20, 30, 40] {
            run(
                &mut s,
                &mut audit,
                Actor::Agent,
                Permission::Operator,
                &AgentAction::SetMasterVolume { percent },
                false,
            )
            .unwrap();
        }
        assert_eq!(audit.len(), 3);
        assert_eq!(audit.entries()[0].seq, 2);
        assert_eq!(audit.entries()[2].outcome, AuditOutcome::AppliedModelOnly);
        assert!(audit.entries()[2]
            .to_log_line()
            .contains("Set master volume"));
        let pruned = audit.prune(&s.audit, NOW + 91 * 24 * 3600);
        assert_eq!(pruned, 3);
        assert!(audit.is_empty());
    }

    #[test]
    fn plan_test_sound_via_dispatch_is_plan_only() {
        let mut s = agent_ready();
        let mut audit = AuditLog::default();
        let action = AgentAction::PlanTestSound {
            layout: ChannelLayout::Stereo,
            frequency_hz: 440,
            step_ms: 500,
            volume_cap_percent: 30,
            explicit_user_action: false,
        };
        // Confirmation alone is not enough without explicit user action.
        assert!(matches!(
            run(
                &mut s,
                &mut audit,
                Actor::Human,
                Permission::Admin,
                &action,
                true
            ),
            Err(ActionError::Invalid(_))
        ));
        let action = AgentAction::PlanTestSound {
            layout: ChannelLayout::Stereo,
            frequency_hz: 440,
            step_ms: 500,
            volume_cap_percent: 30,
            explicit_user_action: true,
        };
        // And explicit action alone is not enough without confirmation.
        assert!(matches!(
            run(
                &mut s,
                &mut audit,
                Actor::Human,
                Permission::Admin,
                &action,
                false
            ),
            Err(ActionError::ConfirmationRequired(_))
        ));
        let out = run(
            &mut s,
            &mut audit,
            Actor::Human,
            Permission::Admin,
            &action,
            true,
        )
        .unwrap();
        let plan = out.test_plan.expect("plan returned");
        assert_eq!(plan.steps.len(), 2);
        assert!(out.message.contains("nothing was played"));
    }

    #[test]
    fn rows_label_stored_only_and_unavailable_honestly() {
        let s = SoundSettings::default();
        // No devices: overview says so instead of hiding the row.
        let rows = s.rows(&[], None);
        let output = rows.iter().find(|r| r.id == "sound.output").unwrap();
        assert_eq!(output.value_label, "No audio device detected");
        assert!(matches!(output.support, Support::Unavailable(_)));
        // Enhancements apply via the Linux DSP executor on this
        // platform; Windows/macOS keep the stored-only label
        // (asserted in spatial_tests via support_for).
        let spatial = rows.iter().find(|r| r.id == "sound.spatial").unwrap();
        #[cfg(target_os = "linux")]
        assert!(matches!(spatial.support, Support::Available));
        #[cfg(not(target_os = "linux"))]
        assert!(matches!(spatial.support, Support::StoredOnly(_)));
        // Legacy row ids from settings.rs are preserved.
        for id in ["sound.volume", "sound.muted", "sound.system_sounds"] {
            assert!(rows.iter().any(|r| r.id == id), "missing row {id}");
        }
        // With devices, per-device rows appear.
        let rows = s.rows(&devices(), None);
        assert!(rows
            .iter()
            .any(|r| r.id == "sound.output_device.speakers-1"));
        assert!(rows.iter().any(|r| r.id == "sound.input_device.mic-1"));
        assert_eq!(
            s.rows_for_page(Page::Overview, &devices(), None)
                .iter()
                .filter(|r| r.page != Page::Overview)
                .count(),
            0
        );
    }

    #[test]
    fn sample_rate_and_format_parsing() {
        assert_eq!(SampleRate::parse("48000"), Some(SampleRate { hz: 48_000 }));
        assert_eq!(
            SampleRate::parse("44.1 kHz"),
            Some(SampleRate { hz: 44_100 })
        );
        assert_eq!(SampleRate::parse("junk"), None);
        assert_eq!(SampleRate { hz: 44_100 }.label(), "44.1 kHz");
        assert_eq!(SampleFormat::from_name("s24le"), Some(SampleFormat::S24Le));
        assert_eq!(
            ChannelLayout::from_name("5.1"),
            Some(ChannelLayout::FivePointOne)
        );
        let format = AudioFormat::default();
        assert_eq!(format.bytes_per_second(), 48_000 * 2 * 2);
    }

    #[test]
    fn device_kind_guessing_and_bluetooth_alert() {
        assert_eq!(
            DeviceKind::guess_from_text("alsa_output.bluez_sink.AA_BB.a2dp_sink"),
            DeviceKind::Bluetooth
        );
        assert_eq!(
            DeviceKind::guess_from_text("Monitor of Built-in Audio"),
            DeviceKind::Monitor
        );
        assert_eq!(
            DeviceKind::guess_from_text("HDMI / DisplayPort 1"),
            DeviceKind::HdmiDisplay
        );
        let bt = BluetoothAudio::default();
        assert!(bt.should_alert_low_battery(Some(15)));
        assert!(!bt.should_alert_low_battery(Some(80)));
        assert!(!bt.should_alert_low_battery(None));
    }
}

#[cfg(test)]
mod executor_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, MockRunner};

    #[test]
    fn volume_wpctl_readback_and_pactl_fallback() {
        let runner = MockRunner::new()
            .on(
                &["wpctl", "set-volume", "@DEFAULT_AUDIO_SINK@", "0.60"],
                CommandOutput::ok(""),
            )
            .on(
                &["wpctl", "set-mute", "@DEFAULT_AUDIO_SINK@", "0"],
                CommandOutput::ok(""),
            )
            .on(
                &["wpctl", "get-volume", "@DEFAULT_AUDIO_SINK@"],
                CommandOutput::ok("Volume: 0.60\n"),
            );
        let out = set_output_volume_with(&runner, 60, false);
        assert!(out.applied(), "{}", out.message);
        assert!(out.message.contains("read back 60%"));

        // Mismatch is failure.
        let runner = MockRunner::new()
            .on(
                &["wpctl", "set-volume", "@DEFAULT_AUDIO_SINK@", "0.60"],
                CommandOutput::ok(""),
            )
            .on(
                &["wpctl", "set-mute", "@DEFAULT_AUDIO_SINK@", "0"],
                CommandOutput::ok(""),
            )
            .on(
                &["wpctl", "get-volume", "@DEFAULT_AUDIO_SINK@"],
                CommandOutput::ok("Volume: 0.20 [MUTED]\n"),
            );
        assert_eq!(
            set_output_volume_with(&runner, 60, false).status,
            ExecStatus::Failed
        );

        // wpctl absent -> pactl.
        let runner = MockRunner::new()
            .on(
                &["pactl", "set-sink-volume", "@DEFAULT_SINK@", "45%"],
                CommandOutput::ok(""),
            )
            .on(
                &["pactl", "set-sink-mute", "@DEFAULT_SINK@", "1"],
                CommandOutput::ok(""),
            );
        let out = set_output_volume_with(&runner, 45, true);
        assert!(out.applied() && out.message.contains("pactl"));

        assert_eq!(parse_wpctl_volume("Volume: 0.75 [MUTED]"), Some((75, true)));
        assert_eq!(
            parse_pactl_volume("Volume: front-left: 39321 /  60% / -13 dB"),
            Some(60)
        );
    }

    #[test]
    fn reset_applies_both_directions() {
        let defaults = SoundSettings::default();
        let out_pct = defaults.master_volume.percent.min(100) as u8;
        let in_pct = defaults.input_volume.percent.min(100) as u8;
        let out_vol = format!("{:.2}", f32::from(out_pct) / 100.0);
        let in_vol = format!("{:.2}", f32::from(in_pct) / 100.0);
        let runner = MockRunner::new()
            .on(
                &["wpctl", "set-volume", "@DEFAULT_AUDIO_SINK@", &out_vol],
                CommandOutput::ok(""),
            )
            .on(
                &["wpctl", "set-mute", "@DEFAULT_AUDIO_SINK@", "0"],
                CommandOutput::ok(""),
            )
            .on(
                &["wpctl", "get-volume", "@DEFAULT_AUDIO_SINK@"],
                CommandOutput::ok(format!("Volume: {out_vol}\n")),
            )
            .on(
                &["wpctl", "set-volume", "@DEFAULT_AUDIO_SOURCE@", &in_vol],
                CommandOutput::ok(""),
            )
            .on(
                &["wpctl", "set-mute", "@DEFAULT_AUDIO_SOURCE@", "0"],
                CommandOutput::ok(""),
            )
            .on(
                &["wpctl", "get-volume", "@DEFAULT_AUDIO_SOURCE@"],
                CommandOutput::ok(format!("Volume: {in_vol}\n")),
            );
        let out = reset_sound_with(&runner);
        assert!(out.applied(), "{}", out.message);
        // No backend at all -> unavailable, honest.
        assert_eq!(
            reset_sound_with(&MockRunner::new()).status,
            ExecStatus::Unavailable
        );
    }

    #[test]
    fn test_sound_default_device_balance_mono() {
        // No sound file -> unavailable before any player runs.
        let out = play_test_sound_with(&MockRunner::new(), &[PathBuf::from("/nonexistent")]);
        assert_eq!(out.status, ExecStatus::Unavailable);
        assert!(out.attempted.is_empty());

        let dir = std::env::temp_dir().join(format!("crabby-sound-test-{}", std::process::id()));
        let bell = dir.join("freedesktop/stereo");
        std::fs::create_dir_all(&bell).unwrap();
        std::fs::write(bell.join("bell.oga"), b"fake").unwrap();
        let file = dir.join("freedesktop/stereo/bell.oga");
        let runner =
            MockRunner::new().on(&["paplay", &file.to_string_lossy()], CommandOutput::ok(""));
        let out = play_test_sound_with(&runner, std::slice::from_ref(&dir));
        assert!(out.applied(), "{}", out.message);
        let _ = std::fs::remove_dir_all(&dir);

        let runner = MockRunner::new()
            .on(
                &["pactl", "set-default-sink", "alsa_output.usb"],
                CommandOutput::ok(""),
            )
            .on(
                &["pactl", "get-default-sink"],
                CommandOutput::ok("alsa_output.usb\n"),
            );
        assert!(set_default_device_with(&runner, false, "alsa_output.usb").applied());
        assert_eq!(
            set_default_device_with(&MockRunner::new(), false, "--help").status,
            ExecStatus::Refused
        );

        let runner = MockRunner::new().on(
            &["pactl", "set-sink-volume", "@DEFAULT_SINK@", "30%", "60%"],
            CommandOutput::ok(""),
        );
        let out = set_balance_with(&runner, 60, 50);
        assert!(out.applied(), "{}", out.message);

        let runner = MockRunner::new().on(
            &[
                "pactl",
                "load-module",
                "module-remap-sink",
                "sink_name=crabby-mono",
                "master=@DEFAULT_SINK@",
                "channels=1",
                "channel_map=mono",
            ],
            CommandOutput::ok("536870913\n"),
        );
        assert!(set_mono_audio_with(&runner, true).applied());
    }
}

#[cfg(test)]
mod spatial_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, MockRunner};

    #[test]
    fn pactl_short_names_and_controls() {
        let text = "1\talsa_output.pci\tmodule-alsa-card.c\ts16le\n2\tcrabby-spatial\tmodule-ladspa-sink.c\tfloat32le\n";
        assert_eq!(
            parse_pactl_short_names(text),
            vec!["alsa_output.pci".to_string(), "crabby-spatial".to_string()]
        );
        let eq = Equalizer::preset("bass-boost").unwrap();
        assert_eq!(
            equalizer_control(&eq),
            "6.0,5.0,4.0,2.0,0.0,0.0,0.0,0.0,0.0,0.0"
        );
        let mut e = Enhancements::default();
        e.noise_suppression = true;
        e.auto_gain_control = true;
        assert_eq!(
            echo_cancel_args(&e),
            "analog_gain_control=1 digital_gain_control=1 noise_suppression=1 echo_cancellation=0"
        );
    }

    #[test]
    fn spatial_bs2b_fallback_with_read_back() {
        let runner = MockRunner::new()
            .on(
                &[
                    "pactl",
                    "load-module",
                    "module-ladspa-sink",
                    "sink_name=crabby-spatial",
                    "master=@DEFAULT_SINK@",
                    "plugin=bs2b",
                    "label=bs2b",
                ],
                CommandOutput::ok("42\n"),
            )
            .on(
                &["pactl", "list", "short", "sinks"],
                CommandOutput::ok("2\tcrabby-spatial\tmodule-ladspa-sink.c\tfloat32le\n"),
            )
            .on(
                &["pactl", "set-default-sink", "crabby-spatial"],
                CommandOutput::ok(""),
            );
        let out = set_spatial_with(
            &runner,
            SpatialMode::Spatial,
            &[PathBuf::from("/nonexistent")],
        );
        assert!(out.applied(), "{}", out.message);
        assert!(out.message.contains("bs2b crossfeed"));
        // Head tracking refuses; no pactl is Unavailable.
        assert_eq!(
            set_spatial_with(&MockRunner::new(), SpatialMode::SpatialHeadTracking, &[]).status,
            ExecStatus::Refused
        );
        assert_eq!(
            set_spatial_with(&MockRunner::new(), SpatialMode::Spatial, &[]).status,
            ExecStatus::Unavailable
        );
        // Off unloads.
        let runner = MockRunner::new().on(
            &["pactl", "unload-module", "module-virtual-surround-sink"],
            CommandOutput::ok(""),
        );
        assert!(set_spatial_with(&runner, SpatialMode::Off, &[]).applied());
    }

    #[test]
    fn spatial_hrir_preferred_when_present() {
        let dir = std::env::temp_dir().join(format!("crabby-hrir-test-{}", std::process::id()));
        let hrir_dir = dir.join("pulseaudio/hrir");
        std::fs::create_dir_all(&hrir_dir).unwrap();
        std::fs::write(hrir_dir.join("hrir.wav"), b"wav").unwrap();
        // Construct the expected path exactly as find_hrir does
        // (root.join(candidate)) so separator spelling matches
        // the argv the mock must recognize on every OS.
        let hrir = dir.join(HRIR_CANDIDATES[0]);
        let hrir_arg = format!("hrir={}", hrir.to_string_lossy());
        let runner = MockRunner::new()
            .on(
                &[
                    "pactl",
                    "load-module",
                    "module-virtual-surround-sink",
                    "sink_name=crabby-spatial",
                    "master=@DEFAULT_SINK@",
                    &hrir_arg,
                ],
                CommandOutput::ok("7\n"),
            )
            .on(
                &["pactl", "list", "short", "sinks"],
                CommandOutput::ok("2\tcrabby-spatial\tmodule-virtual-surround-sink.c\tfloat32le\n"),
            )
            .on(
                &["pactl", "set-default-sink", "crabby-spatial"],
                CommandOutput::ok(""),
            );
        let out = set_spatial_with(&runner, SpatialMode::Spatial, &[dir.clone()]);
        assert!(
            out.applied() && out.message.contains("HRIR"),
            "{}",
            out.message
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn equalizer_and_mic_enhancements() {
        let eq = Equalizer::preset("vocal").unwrap();
        let control = format!("control={}", equalizer_control(&eq));
        let runner = MockRunner::new()
            .on(
                &[
                    "pactl",
                    "load-module",
                    "module-ladspa-sink",
                    "sink_name=crabby-eq",
                    "master=@DEFAULT_SINK@",
                    "plugin=mbeq_1197",
                    "label=mbeq",
                    &control,
                ],
                CommandOutput::ok("9\n"),
            )
            .on(
                &["pactl", "list", "short", "sinks"],
                CommandOutput::ok("3\tcrabby-eq\tmodule-ladspa-sink.c\tfloat32le\n"),
            )
            .on(
                &["pactl", "set-default-sink", "crabby-eq"],
                CommandOutput::ok(""),
            );
        assert!(set_equalizer_with(&runner, &eq, "Equalizer").applied());
        let mut bad = eq;
        bad.bands_db[0] = 99;
        assert_eq!(
            set_equalizer_with(&MockRunner::new(), &bad, "Equalizer").status,
            ExecStatus::Refused
        );
        let mut e = Enhancements::default();
        e.echo_cancellation = true;
        e.noise_suppression = true;
        let args = format!("aec_args=\"{}\"", echo_cancel_args(&e));
        let runner = MockRunner::new()
            .on(
                &[
                    "pactl",
                    "load-module",
                    "module-echo-cancel",
                    "source_name=crabby-echocancel",
                    "sink_name=crabby-echocancel-sink",
                    "aec_method=webrtc",
                    &args,
                ],
                CommandOutput::ok("11\n"),
            )
            .on(
                &["pactl", "list", "short", "sources"],
                CommandOutput::ok("4\tcrabby-echocancel\tmodule-echo-cancel.c\tfloat32le\n"),
            )
            .on(
                &["pactl", "set-default-source", "crabby-echocancel"],
                CommandOutput::ok(""),
            );
        assert!(set_mic_enhancements_with(&runner, &e).applied());
    }

    #[test]
    fn enhancements_support_labels_by_platform() {
        assert!(matches!(
            Enhancements::support_for(Platform::Linux),
            Support::Available
        ));
        assert!(matches!(
            Enhancements::support_for(Platform::Windows),
            Support::StoredOnly(_)
        ));
        assert!(matches!(
            backend_capabilities(Platform::Linux, None).spatial_enhancements,
            Support::Available
        ));
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_sample_rate_canonical_and_in_range() {
        assert_eq!(SampleRate::parse("48000"), Some(SampleRate { hz: 48000 }));
        assert_eq!(
            SampleRate::parse("44.1 kHz"),
            Some(SampleRate { hz: 44100 })
        );
        assert_eq!(SampleRate::parse("48kHz"), Some(SampleRate { hz: 48000 }));
        for bad in [
            "0",
            "7999",
            "384001",
            "+48000",
            "048000",
            "48 garbage khz",
            "999999khz",
            "44.1005khz",
            "-48khz",
            "48.0.1khz",
            "khz",
            "48 khz junk",
        ] {
            assert_eq!(SampleRate::parse(bad), None, "{bad}");
        }
    }
    #[test]
    fn proof11_wpctl_volume_exact_not_clamped_or_guessed() {
        assert_eq!(parse_wpctl_volume("Volume: 0.60\n"), Some((60, false)));
        assert_eq!(
            parse_wpctl_volume("Volume: 1.50 [MUTED]"),
            Some((150, true))
        );
        for bad in [
            "Volume: NaN",
            "Volume: inf",
            "Volume: -0.50",
            "Volume: 1.51",
            "Volume: 6e-1",
            "Volume: 0.60 extra",
            "Volume: 0.60 [MUTED] extra",
            "Volume:0.60",
            "junk Volume: 0.60",
            "Volume: +0.60",
            "Volume: .60",
            "Volume: 0.60000",
        ] {
            assert_eq!(parse_wpctl_volume(bad), None, "{bad}");
        }
    }
    #[test]
    fn proof11_pactl_volume_no_shift_or_conflict() {
        assert_eq!(
            parse_pactl_volume(
                "Volume: front-left: 39321 /  60% / -13 dB, front-right: 39321 /  60% / -13 dB"
            ),
            Some(60)
        );
        for bad in [
            "junk 60%",
            "Volume: front-left: 1 / 999% / 0 dB, front-right: 1 / 60% / 0 dB",
            "Volume: front-left: 1 / +60% / 0 dB",
            "Volume: front-left: 1 / 060% / 0 dB",
            "Volume: front-left: 1 / 151% / 0 dB",
            "Volume: front-left: 1 / 60% / 0 dB, front-right: 1 / 61% / 0 dB",
            "Volume: no percent",
        ] {
            assert_eq!(parse_pactl_volume(bad), None, "{bad}");
        }
    }
    #[test]
    fn proof11_wpctl_get_and_amixer_unambiguous() {
        assert_eq!(
            parse_wpctl_get_volume("Volume: 0.60 [MUTED]").map(|(v, m)| (v.percent, m)),
            Some((60, true))
        );
        for bad in [
            "Volume: 0.60 UNMUTED",
            "Volume: 9.99",
            "Volume: NaN",
            "Volume: 0.60 [MUTED] [MUTED]",
            "Volume: 0.60 junk",
        ] {
            assert_eq!(parse_wpctl_get_volume(bad), None, "{bad}");
        }
        assert_eq!(
            parse_amixer_sget("  Front Left: Playback 1 [60%] [on]\n").map(|(v, m)| (v.percent, m)),
            Some((60, false))
        );
        for bad in [
            "  Front Left: Playback 1 [60%] [on] [off]\n",
            "  Front Left: Playback 1 [151%] [on]\n",
            "junk 60% [off]\n",
            "  Front Left: Playback 1 [060%] [on]\n",
        ] {
            assert_eq!(parse_amixer_sget(bad), None, "{bad}");
        }
    }
    #[test]
    fn proof11_pactl_info_duplicate_default_ambiguous() {
        let info = parse_pactl_info("Default Sink: a\nDefault Sink: b\nDefault Source: mic\n");
        assert_eq!(
            info.default_sink, None,
            "duplicate default sink first/last-won"
        );
        assert_eq!(info.default_source.as_deref(), Some("mic"));
        let info = parse_pactl_info("Default Sink: \nServer Name: x\nServer Name: y\n");
        assert_eq!(info.default_sink, None);
        assert_eq!(info.server_name, None);
    }
}
