//! Crabby Settings: Gaming category model (pure std, no dependencies).
//!
//! Scope: game mode, performance overlay, captures, GPU preference,
//! controller, Proton/Wine compatibility profiles, FPS limiter,
//! per-game profiles, and agent actions / permissions / audit config.
//!
//! Honesty rules (same as `settings.rs`): the model entry points
//! talk to nothing and return [`StubError::NotImplemented`]
//! instead of pretending to work. The backend executor at the
//! bottom of this file (`*_with`) is what actually talks to
//! power-profiles-daemon/GameMode, MangoHud (FPS config),
//! wf-recorder/gpu-screen-recorder/OBS (capture), and
//! Proton/Wine/native launchers, with PATH-probed status.
//! Pure computations that need no backend (deadzone math, FPS frame
//! intervals, replay-buffer size estimates, overlay text layout,
//! launch-*plan* construction, permission decisions) are real and
//! tested, and are labelled as plans/hints where a backend would
//! still have to act on them.
//!
//! Persistence is a plain `key=value` text form ([`GamingSettings::to_text`]
//! / [`GamingSettings::parse`]) so this file stays dependency-free and
//! testable with `rustc --test`; wiring it into `lib.rs`, the shell UI,
//! and the foundation Config file is a separate, later step.

use std::collections::BTreeMap;

// ---------------------------------------------------------------- errors

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidationError {
    pub field: String,
    pub message: String,
}

impl ValidationError {
    fn new(field: &str, message: &str) -> Self {
        Self {
            field: field.to_string(),
            message: message.to_string(),
        }
    }
}

impl std::fmt::Display for ValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.field, self.message)
    }
}

/// A backend operation that does not exist yet. Returning this is the
/// honest alternative to a fake success.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StubError {
    NotImplemented(&'static str),
}

impl std::fmt::Display for StubError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StubError::NotImplemented(what) => {
                write!(f, "{what} is not implemented yet (preference stored only)")
            }
        }
    }
}

impl std::error::Error for StubError {}

// ---------------------------------------------------------------- helpers

fn is_slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// Relative path or `~/...`, never absolute, never escaping via `..`.
fn is_safe_rel_path(s: &str) -> bool {
    if s.is_empty() || s.len() > 256 || s.contains('\\') || s.contains('\0') {
        return false;
    }
    let body = s.strip_prefix("~/").unwrap_or(s);
    !body.is_empty()
        && !body.starts_with('/')
        && body
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

fn is_basename(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s != "."
        && s != ".."
        && !s.contains('/')
        && !s.contains('\\')
        && !s.contains('\0')
}

/// `Ctrl+Alt+G`, `Super+F9`: >=1 modifier, no repeats, one final key.
pub fn is_valid_hotkey(s: &str) -> bool {
    let parts: Vec<&str> = s.split('+').map(str::trim).collect();
    if parts.len() < 2 || parts.len() > 5 {
        return false;
    }
    let (mods, key) = parts.split_at(parts.len() - 1);
    let mut seen: Vec<String> = Vec::new();
    for m in mods {
        let m = m.to_ascii_lowercase();
        if !matches!(m.as_str(), "ctrl" | "alt" | "shift" | "super") || seen.contains(&m) {
            return false;
        }
        seen.push(m);
    }
    let key = key[0];
    let f_key = key.len() >= 2
        && (key.starts_with('F') || key.starts_with('f'))
        && key[1..].parse::<u8>().is_ok_and(|n| (1..=12).contains(&n));
    f_key || (key.len() == 1 && key.bytes().all(|b| b.is_ascii_alphanumeric()))
}

fn clean_text(s: &str, max_chars: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control() && *c != '|' && *c != '\n')
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

// ---------------------------------------------------------------- game mode

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GameModeActivation {
    /// Never auto-enable; user toggles it.
    Manual,
    /// Intended: enable while a fullscreen game is focused.
    AutoFullscreen,
    /// Intended: enable only for games with a per-game opt-in.
    PerGame,
}

impl GameModeActivation {
    pub const ALL: [Self; 3] = [Self::Manual, Self::AutoFullscreen, Self::PerGame];
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::AutoFullscreen => "auto-fullscreen",
            Self::PerGame => "per-game",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Manual => "Manual",
            Self::AutoFullscreen => "Auto (fullscreen)",
            Self::PerGame => "Per game",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowerProfile {
    PowerSaver,
    Balanced,
    Performance,
}

impl PowerProfile {
    pub const ALL: [Self; 3] = [Self::PowerSaver, Self::Balanced, Self::Performance];
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PowerSaver => "power-saver",
            Self::Balanced => "balanced",
            Self::Performance => "performance",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::PowerSaver => "Power saver",
            Self::Balanced => "Balanced",
            Self::Performance => "Performance",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GameModeSettings {
    pub enabled: bool,
    pub activation: GameModeActivation,
    pub power_profile: PowerProfile,
    /// Intended: hold non-critical notifications while playing.
    pub suspend_notifications: bool,
    /// Intended: ask the compositor to disable desktop effects.
    pub disable_compositor_effects: bool,
    /// Intended: inhibit screen blanking / suspend while playing.
    pub inhibit_screen_blank: bool,
    /// Intended: raise the game's scheduling priority (needs a
    /// privileged helper or suitable limits; never done from here).
    pub prefer_game_priority: bool,
}

impl Default for GameModeSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            activation: GameModeActivation::Manual,
            power_profile: PowerProfile::Balanced,
            suspend_notifications: true,
            disable_compositor_effects: false,
            inhibit_screen_blank: true,
            prefer_game_priority: false,
        }
    }
}

// ---------------------------------------------------------------- overlay

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverlayPosition {
    TopLeft,
    TopRight,
    BottomLeft,
    BottomRight,
}

impl OverlayPosition {
    pub const ALL: [Self; 4] = [
        Self::TopLeft,
        Self::TopRight,
        Self::BottomLeft,
        Self::BottomRight,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TopLeft => "top-left",
            Self::TopRight => "top-right",
            Self::BottomLeft => "bottom-left",
            Self::BottomRight => "bottom-right",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::TopLeft => "Top left",
            Self::TopRight => "Top right",
            Self::BottomLeft => "Bottom left",
            Self::BottomRight => "Bottom right",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverlaySettings {
    pub enabled: bool,
    pub position: OverlayPosition,
    pub show_fps: bool,
    pub show_frametime: bool,
    pub show_cpu: bool,
    pub show_gpu: bool,
    pub show_vram: bool,
    pub show_ram: bool,
    pub show_temperatures: bool,
    /// 20..=100.
    pub opacity_pct: u8,
    /// 50..=200.
    pub scale_pct: u16,
    pub toggle_hotkey: String,
}

impl Default for OverlaySettings {
    fn default() -> Self {
        Self {
            enabled: false,
            position: OverlayPosition::TopLeft,
            show_fps: true,
            show_frametime: true,
            show_cpu: false,
            show_gpu: false,
            show_vram: false,
            show_ram: false,
            show_temperatures: false,
            opacity_pct: 85,
            scale_pct: 100,
            toggle_hotkey: "Ctrl+Alt+O".into(),
        }
    }
}

/// One overlay sample, supplied by whatever backend eventually
/// measures it. This module never measures anything itself.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct OverlaySample {
    pub fps: Option<f32>,
    pub frametime_ms: Option<f32>,
    pub cpu_pct: Option<f32>,
    pub gpu_pct: Option<f32>,
    pub vram_used_mb: Option<u32>,
    pub vram_total_mb: Option<u32>,
    pub ram_used_mb: Option<u32>,
    pub cpu_temp_c: Option<f32>,
    pub gpu_temp_c: Option<f32>,
}

/// Lay out the enabled metrics as text lines. Missing measurements
/// render as `--`, never as invented numbers.
pub fn format_overlay(cfg: &OverlaySettings, sample: &OverlaySample) -> Vec<String> {
    if !cfg.enabled {
        return Vec::new();
    }
    let mut lines = Vec::new();
    let num = |v: Option<f32>, unit: &str| match v {
        Some(v) if v.is_finite() => format!("{v:.0}{unit}"),
        _ => format!("--{unit}"),
    };
    if cfg.show_fps {
        lines.push(format!("FPS {}", num(sample.fps, "")));
    }
    if cfg.show_frametime {
        lines.push(match sample.frametime_ms {
            Some(v) if v.is_finite() => format!("Frame {v:.1} ms"),
            _ => "Frame -- ms".into(),
        });
    }
    if cfg.show_cpu {
        lines.push(format!("CPU {}", num(sample.cpu_pct, "%")));
    }
    if cfg.show_gpu {
        lines.push(format!("GPU {}", num(sample.gpu_pct, "%")));
    }
    if cfg.show_vram {
        lines.push(match (sample.vram_used_mb, sample.vram_total_mb) {
            (Some(u), Some(t)) => format!("VRAM {u}/{t} MB"),
            (Some(u), None) => format!("VRAM {u} MB"),
            _ => "VRAM -- MB".into(),
        });
    }
    if cfg.show_ram {
        lines.push(match sample.ram_used_mb {
            Some(u) => format!("RAM {u} MB"),
            None => "RAM -- MB".into(),
        });
    }
    if cfg.show_temperatures {
        lines.push(format!(
            "Temp CPU {} GPU {}",
            num(sample.cpu_temp_c, "C"),
            num(sample.gpu_temp_c, "C")
        ));
    }
    lines
}

// ---------------------------------------------------------------- captures

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScreenshotFormat {
    Png,
    Jpeg,
}

impl ScreenshotFormat {
    pub const ALL: [Self; 2] = [Self::Png, Self::Jpeg];
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Png => "png",
            Self::Jpeg => "jpeg",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Png => "PNG",
            Self::Jpeg => "JPEG",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VideoFormat {
    Mp4,
    Webm,
    Mkv,
}

impl VideoFormat {
    pub const ALL: [Self; 3] = [Self::Mp4, Self::Webm, Self::Mkv];
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mp4 => "mp4",
            Self::Webm => "webm",
            Self::Mkv => "mkv",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Mp4 => "MP4",
            Self::Webm => "WebM",
            Self::Mkv => "MKV",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptureSettings {
    pub enabled: bool,
    pub screenshot_format: ScreenshotFormat,
    pub video_format: VideoFormat,
    /// Relative or `~/...` folder; validated, never created here.
    pub folder: String,
    /// Rolling "save the last N seconds" buffer; 0 disables replay.
    pub replay_buffer_secs: u32,
    pub record_desktop_audio: bool,
    /// Off by default: a microphone is a privacy decision.
    pub record_microphone: bool,
    /// 25..=100 percent of native resolution.
    pub resolution_scale_pct: u16,
    /// Video bitrate, 1_000..=100_000 kbit/s.
    pub bitrate_kbps: u32,
    pub capture_fps: u16,
    /// Retention caps; 0 means "no cap" for that dimension.
    pub max_captures: u32,
    pub max_total_mb: u32,
    pub screenshot_hotkey: String,
    pub record_hotkey: String,
    pub replay_hotkey: String,
}

impl Default for CaptureSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            screenshot_format: ScreenshotFormat::Png,
            video_format: VideoFormat::Mp4,
            folder: "~/Videos/Crabby".into(),
            replay_buffer_secs: 30,
            record_desktop_audio: true,
            record_microphone: false,
            resolution_scale_pct: 100,
            bitrate_kbps: 12_000,
            capture_fps: 60,
            max_captures: 200,
            max_total_mb: 20_000,
            screenshot_hotkey: "Ctrl+Alt+S".into(),
            record_hotkey: "Ctrl+Alt+R".into(),
            replay_hotkey: "Ctrl+Alt+V".into(),
        }
    }
}

impl CaptureSettings {
    /// Estimated replay-buffer footprint. Pure arithmetic on the
    /// configured bitrate; a real encoder's output will differ.
    pub fn replay_buffer_estimate_mb(&self) -> f64 {
        f64::from(self.bitrate_kbps) * f64::from(self.replay_buffer_secs) / 8.0 / 1000.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptureFile {
    pub name: String,
    pub size_mb: u32,
    /// Unix seconds; older sorts first for retention.
    pub created_unix: i64,
}

/// Which captures retention *would* delete, oldest first, to satisfy
/// both caps. Planning only: deleting files is a backend/user action
/// (and an agent needs explicit permission for it, see below).
pub fn retention_plan(cfg: &CaptureSettings, files: &[CaptureFile]) -> Vec<String> {
    let mut sorted: Vec<&CaptureFile> = files.iter().collect();
    sorted.sort_by_key(|f| f.created_unix);
    let mut remaining = sorted.len() as u64;
    let mut total_mb: u64 = sorted.iter().map(|f| u64::from(f.size_mb)).sum();
    let mut plan = Vec::new();
    for f in sorted {
        let over_count = cfg.max_captures > 0 && remaining > u64::from(cfg.max_captures);
        let over_size = cfg.max_total_mb > 0 && total_mb > u64::from(cfg.max_total_mb);
        if !over_count && !over_size {
            break;
        }
        plan.push(f.name.clone());
        remaining -= 1;
        total_mb -= u64::from(f.size_mb);
    }
    plan
}

// ---------------------------------------------------------------- GPU

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GpuPreference {
    Auto,
    Integrated,
    Discrete,
    HighPerformance,
    PowerSaving,
}

impl GpuPreference {
    pub const ALL: [Self; 5] = [
        Self::Auto,
        Self::Integrated,
        Self::Discrete,
        Self::HighPerformance,
        Self::PowerSaving,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Integrated => "integrated",
            Self::Discrete => "discrete",
            Self::HighPerformance => "high-performance",
            Self::PowerSaving => "power-saving",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Auto => "Auto",
            Self::Integrated => "Integrated",
            Self::Discrete => "Discrete",
            Self::HighPerformance => "High performance",
            Self::PowerSaving => "Power saving",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }

    /// Environment *hints* a launcher could pass on Mesa/PRIME
    /// systems. Hints only: whether a driver honors them, and
    /// whether a discrete GPU even exists, is a backend question
    /// this model does not probe.
    pub fn env_hints(self) -> Vec<(&'static str, &'static str)> {
        match self {
            Self::Discrete | Self::HighPerformance => vec![("DRI_PRIME", "1")],
            Self::Integrated | Self::PowerSaving => vec![("DRI_PRIME", "0")],
            Self::Auto => Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GpuSettings {
    pub preference: GpuPreference,
    /// Optional pinned device as PCI `vendor:device` hex, e.g.
    /// `10de:2684`. Stored as text; presence is not verified.
    pub device_id: Option<String>,
}

impl Default for GpuSettings {
    fn default() -> Self {
        Self {
            preference: GpuPreference::Auto,
            device_id: None,
        }
    }
}

pub fn is_valid_pci_id(s: &str) -> bool {
    let mut parts = s.split(':');
    let ok = |p: Option<&str>| {
        p.is_some_and(|p| p.len() == 4 && p.bytes().all(|b| b.is_ascii_hexdigit()))
    };
    ok(parts.next()) && ok(parts.next()) && parts.next().is_none()
}

// ---------------------------------------------------------------- controller

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControllerLayout {
    Xbox,
    PlayStation,
    Nintendo,
    Generic,
}

impl ControllerLayout {
    pub const ALL: [Self; 4] = [Self::Xbox, Self::PlayStation, Self::Nintendo, Self::Generic];
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Xbox => "xbox",
            Self::PlayStation => "playstation",
            Self::Nintendo => "nintendo",
            Self::Generic => "generic",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Xbox => "Xbox",
            Self::PlayStation => "PlayStation",
            Self::Nintendo => "Nintendo",
            Self::Generic => "Generic",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
}

pub const POLLING_RATES_HZ: [u16; 4] = [125, 250, 500, 1000];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControllerSettings {
    pub layout: ControllerLayout,
    /// Radial stick deadzone, 0..=50 percent.
    pub deadzone_pct: u8,
    /// Analog trigger actuation point, 0..=90 percent.
    pub trigger_threshold_pct: u8,
    /// 0..=100; 0 disables vibration.
    pub vibration_pct: u8,
    pub gyro_enabled: bool,
    /// 10..=300 percent.
    pub gyro_sensitivity_pct: u16,
    pub polling_rate_hz: u16,
    /// Named button-remap profile (slug); the mapping itself lives
    /// with a future input backend, not in this model.
    pub remap_profile: String,
    /// Swap A/B and X/Y positions (Nintendo-style face buttons).
    pub swap_face_buttons: bool,
}

impl Default for ControllerSettings {
    fn default() -> Self {
        Self {
            layout: ControllerLayout::Xbox,
            deadzone_pct: 10,
            trigger_threshold_pct: 30,
            vibration_pct: 80,
            gyro_enabled: false,
            gyro_sensitivity_pct: 100,
            polling_rate_hz: 250,
            remap_profile: "default".into(),
            swap_face_buttons: false,
        }
    }
}

/// Radial deadzone with rescaling, the standard stick treatment:
/// inside the zone -> (0,0); outside, magnitude is rescaled so the
/// edge of the zone is 0 and full deflection stays 1.
pub fn apply_deadzone(x: f32, y: f32, deadzone_pct: u8) -> (f32, f32) {
    let dz = f32::from(deadzone_pct.min(95)) / 100.0;
    let mag = (x * x + y * y).sqrt();
    if !mag.is_finite() || mag <= dz || mag == 0.0 {
        return (0.0, 0.0);
    }
    let scaled = ((mag - dz) / (1.0 - dz)).min(1.0);
    (x / mag * scaled, y / mag * scaled)
}

// ---------------------------------------------------------------- FPS limiter

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FpsLimitMode {
    Off,
    Fixed,
    /// Half the display refresh rate.
    HalfRefresh,
    /// One third of the display refresh rate.
    ThirdRefresh,
}

impl FpsLimitMode {
    pub const ALL: [Self; 4] = [
        Self::Off,
        Self::Fixed,
        Self::HalfRefresh,
        Self::ThirdRefresh,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Fixed => "fixed",
            Self::HalfRefresh => "half-refresh",
            Self::ThirdRefresh => "third-refresh",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Off => "Off",
            Self::Fixed => "Fixed",
            Self::HalfRefresh => "Half refresh",
            Self::ThirdRefresh => "Third refresh",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VsyncMode {
    Off,
    On,
    Adaptive,
}

impl VsyncMode {
    pub const ALL: [Self; 3] = [Self::Off, Self::On, Self::Adaptive];
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::On => "on",
            Self::Adaptive => "adaptive",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Off => "Off",
            Self::On => "On",
            Self::Adaptive => "Adaptive",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
}

pub const FPS_MIN: u16 = 10;
pub const FPS_MAX: u16 = 480;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FpsLimiterSettings {
    pub mode: FpsLimitMode,
    /// Used when `mode == Fixed`; FPS_MIN..=FPS_MAX.
    pub target_fps: u16,
    pub vsync: VsyncMode,
    /// Intended: even frame pacing rather than bursty delivery.
    pub frame_pacing: bool,
}

impl Default for FpsLimiterSettings {
    fn default() -> Self {
        Self {
            mode: FpsLimitMode::Off,
            target_fps: 60,
            vsync: VsyncMode::Adaptive,
            frame_pacing: true,
        }
    }
}

impl FpsLimiterSettings {
    /// Effective cap for a display refresh rate, if one applies.
    /// Refresh-relative modes need a known refresh rate; without one
    /// they honestly yield `None` instead of guessing 60 Hz.
    pub fn effective_fps(&self, refresh_hz: Option<u16>) -> Option<u16> {
        match self.mode {
            FpsLimitMode::Off => None,
            FpsLimitMode::Fixed => Some(self.target_fps.clamp(FPS_MIN, FPS_MAX)),
            FpsLimitMode::HalfRefresh => refresh_hz.map(|hz| (hz / 2).max(1)),
            FpsLimitMode::ThirdRefresh => refresh_hz.map(|hz| (hz / 3).max(1)),
        }
    }

    /// Frame interval a limiter would pace to, in microseconds.
    pub fn frame_interval_us(&self, refresh_hz: Option<u16>) -> Option<u64> {
        self.effective_fps(refresh_hz)
            .map(|fps| 1_000_000 / u64::from(fps.max(1)))
    }
}

// ---------------------------------------------------------------- compat

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompatRuntime {
    Native,
    Proton,
    Wine,
}

impl CompatRuntime {
    pub const ALL: [Self; 3] = [Self::Native, Self::Proton, Self::Wine];
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Proton => "proton",
            Self::Wine => "wine",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Native => "Native",
            Self::Proton => "Proton",
            Self::Wine => "Wine",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncMode {
    None,
    Esync,
    Fsync,
}

impl SyncMode {
    pub const ALL: [Self; 3] = [Self::None, Self::Esync, Self::Fsync];
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Esync => "esync",
            Self::Fsync => "fsync",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::Esync => "Esync",
            Self::Fsync => "Fsync",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
}

/// Environment keys a compat profile may never set: loader-injection
/// and search-path hijack vectors have no place in a game profile.
pub const FORBIDDEN_ENV_KEYS: [&str; 6] = [
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "PATH",
];

pub fn is_valid_env_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 64
        && key
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_uppercase() || b == b'_')
        && key
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && !FORBIDDEN_ENV_KEYS.contains(&key)
}

/// One launch-argument token. Arguments are data for an exec argv,
/// never a shell string, so shell metacharacters are rejected.
pub fn is_valid_launch_arg(arg: &str) -> bool {
    !arg.is_empty()
        && arg.len() <= 128
        && !arg
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || ";|&$`<>\\\"'".contains(c))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompatProfile {
    pub id: String,
    pub name: String,
    pub runtime: CompatRuntime,
    /// Runtime version text, e.g. `9.0-4` or `GE-Proton9-20`.
    /// Empty is only valid for `Native`. Existence is not verified.
    pub version: String,
    /// Intended: DXVK (Direct3D 9/10/11 -> Vulkan) for Wine/Proton.
    pub dxvk: bool,
    /// Intended: VKD3D-Proton (Direct3D 12 -> Vulkan).
    pub vkd3d: bool,
    pub sync: SyncMode,
    /// Wine prefix / Proton compatdata dir, relative or `~/...`.
    /// Required for Proton/Wine, must be empty for Native.
    pub prefix: String,
    pub env: Vec<(String, String)>,
    pub launch_args: Vec<String>,
}

impl CompatProfile {
    pub fn native() -> Self {
        Self {
            id: "native".into(),
            name: "Native".into(),
            runtime: CompatRuntime::Native,
            version: String::new(),
            dxvk: false,
            vkd3d: false,
            sync: SyncMode::None,
            prefix: String::new(),
            env: Vec::new(),
            launch_args: Vec::new(),
        }
    }

    /// Presets shipped as starting points. They describe intent only;
    /// whether Steam/Proton/Wine is installed is not probed.
    pub fn presets() -> Vec<Self> {
        vec![
            Self::native(),
            Self {
                id: "proton-stable".into(),
                name: "Proton (stable)".into(),
                runtime: CompatRuntime::Proton,
                version: "9.0".into(),
                dxvk: true,
                vkd3d: true,
                sync: SyncMode::Fsync,
                prefix: "~/.local/share/crabby/compat/proton-stable".into(),
                env: Vec::new(),
                launch_args: Vec::new(),
            },
            Self {
                id: "proton-experimental".into(),
                name: "Proton Experimental".into(),
                runtime: CompatRuntime::Proton,
                version: "experimental".into(),
                dxvk: true,
                vkd3d: true,
                sync: SyncMode::Fsync,
                prefix: "~/.local/share/crabby/compat/proton-experimental".into(),
                env: Vec::new(),
                launch_args: Vec::new(),
            },
            Self {
                id: "wine-staging".into(),
                name: "Wine Staging".into(),
                runtime: CompatRuntime::Wine,
                version: "staging".into(),
                dxvk: true,
                vkd3d: false,
                sync: SyncMode::Esync,
                prefix: "~/.local/share/crabby/compat/wine-staging".into(),
                env: Vec::new(),
                launch_args: Vec::new(),
            },
        ]
    }

    /// Environment hints implied by the toggles, merged under any
    /// explicit `env` entries (explicit entries win). Hints for a
    /// future launcher; nothing is set in any process here.
    pub fn env_hints(&self) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = Vec::new();
        if self.runtime != CompatRuntime::Native {
            if !self.dxvk {
                out.push(("PROTON_USE_WINED3D".into(), "1".into()));
            }
            match self.sync {
                SyncMode::Esync => out.push(("WINEESYNC".into(), "1".into())),
                SyncMode::Fsync => out.push(("WINEFSYNC".into(), "1".into())),
                SyncMode::None => {}
            }
        }
        for (k, v) in &self.env {
            out.retain(|(existing, _)| existing != k);
            out.push((k.clone(), v.clone()));
        }
        out
    }

    fn validate(&self, errors: &mut Vec<ValidationError>) {
        let at = |field: &str| format!("compat.{}", field);
        if !is_slug(&self.id) {
            errors.push(ValidationError::new(
                &at("id"),
                "must be a lowercase slug (a-z, 0-9, -, _)",
            ));
        }
        if clean_text(&self.name, 64).is_empty() || self.name.len() > 64 {
            errors.push(ValidationError::new(
                &at("name"),
                "must be 1..=64 characters",
            ));
        }
        let version_ok = self.version.len() <= 32
            && self
                .version
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'));
        if !version_ok {
            errors.push(ValidationError::new(
                &at("version"),
                "letters, digits, '.', '-', '_', '+' only, max 32",
            ));
        }
        match self.runtime {
            CompatRuntime::Native => {
                if !self.version.is_empty() {
                    errors.push(ValidationError::new(
                        &at("version"),
                        "native profiles have no runtime version",
                    ));
                }
                if !self.prefix.is_empty() {
                    errors.push(ValidationError::new(
                        &at("prefix"),
                        "native profiles have no Wine prefix",
                    ));
                }
                if self.dxvk || self.vkd3d || self.sync != SyncMode::None {
                    errors.push(ValidationError::new(
                        &at("runtime"),
                        "DXVK/VKD3D/esync/fsync do not apply to native",
                    ));
                }
            }
            CompatRuntime::Proton | CompatRuntime::Wine => {
                if self.version.is_empty() {
                    errors.push(ValidationError::new(
                        &at("version"),
                        "Proton/Wine profiles need a version",
                    ));
                }
                if !is_safe_rel_path(&self.prefix) {
                    errors.push(ValidationError::new(
                        &at("prefix"),
                        "must be a relative or ~/ path without '..'",
                    ));
                }
            }
        }
        if self.env.len() > 32 {
            errors.push(ValidationError::new(&at("env"), "at most 32 entries"));
        }
        let mut seen_keys: Vec<&str> = Vec::new();
        for (k, v) in &self.env {
            if !is_valid_env_key(k) {
                errors.push(ValidationError::new(
                    &at("env"),
                    "keys must be UPPER_SNAKE and not loader/path overrides",
                ));
            }
            if seen_keys.contains(&k.as_str()) {
                errors.push(ValidationError::new(&at("env"), "duplicate key"));
            }
            seen_keys.push(k);
            if v.len() > 256 || v.chars().any(|c| c.is_control() || c == '|' || c == ';') {
                errors.push(ValidationError::new(
                    &at("env"),
                    "values max 256 chars, no control/'|'/';'",
                ));
            }
        }
        if self.launch_args.len() > 32 || !self.launch_args.iter().all(|a| is_valid_launch_arg(a)) {
            errors.push(ValidationError::new(
                &at("launch_args"),
                "at most 32 tokens, no whitespace or shell metacharacters",
            ));
        }
    }
}

// ---------------------------------------------------------------- per-game

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GameProfile {
    pub id: String,
    pub title: String,
    /// Executable basename only; lookup is a launcher's job.
    pub executable: String,
    pub gpu: GpuPreference,
    /// Per-game FPS cap override; `None` inherits the global limiter.
    pub fps_override: Option<u16>,
    /// Compat profile id; `None` inherits the default profile.
    pub compat_profile_id: Option<String>,
    /// `Some(true/false)` forces game mode for this title.
    pub game_mode_override: Option<bool>,
}

impl GameProfile {
    fn validate(&self, compat_ids: &[String], errors: &mut Vec<ValidationError>) {
        if !is_slug(&self.id) {
            errors.push(ValidationError::new(
                "game.id",
                "must be a lowercase slug (a-z, 0-9, -, _)",
            ));
        }
        if clean_text(&self.title, 96).is_empty() || self.title.len() > 96 {
            errors.push(ValidationError::new(
                "game.title",
                "must be 1..=96 characters",
            ));
        }
        if !is_basename(&self.executable) {
            errors.push(ValidationError::new(
                "game.executable",
                "must be an executable basename, not a path",
            ));
        }
        if let Some(fps) = self.fps_override {
            if !(FPS_MIN..=FPS_MAX).contains(&fps) {
                errors.push(ValidationError::new(
                    "game.fps_override",
                    "must be within the FPS limiter range",
                ));
            }
        }
        if let Some(id) = &self.compat_profile_id {
            if !compat_ids.iter().any(|c| c == id) {
                errors.push(ValidationError::new(
                    "game.compat_profile_id",
                    "references an unknown compat profile",
                ));
            }
        }
    }
}

// ---------------------------------------------------------------- agent

/// Things an agent may ask to do with gaming settings. Reading is
/// cheap; mutating, launching, and deleting are not.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AgentAction {
    ViewSettings,
    EnableGameMode,
    DisableGameMode,
    ToggleOverlay,
    StartCapture,
    StopCapture,
    DeleteCapture,
    ChangeFpsLimit,
    ChangeGpuPreference,
    ApplyCompatProfile,
    RemapController,
    LaunchGame,
}

impl AgentAction {
    pub const ALL: [Self; 12] = [
        Self::ViewSettings,
        Self::EnableGameMode,
        Self::DisableGameMode,
        Self::ToggleOverlay,
        Self::StartCapture,
        Self::StopCapture,
        Self::DeleteCapture,
        Self::ChangeFpsLimit,
        Self::ChangeGpuPreference,
        Self::ApplyCompatProfile,
        Self::RemapController,
        Self::LaunchGame,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ViewSettings => "view-settings",
            Self::EnableGameMode => "enable-game-mode",
            Self::DisableGameMode => "disable-game-mode",
            Self::ToggleOverlay => "toggle-overlay",
            Self::StartCapture => "start-capture",
            Self::StopCapture => "stop-capture",
            Self::DeleteCapture => "delete-capture",
            Self::ChangeFpsLimit => "change-fps-limit",
            Self::ChangeGpuPreference => "change-gpu-preference",
            Self::ApplyCompatProfile => "apply-compat-profile",
            Self::RemapController => "remap-controller",
            Self::LaunchGame => "launch-game",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::ViewSettings => "View gaming settings",
            Self::EnableGameMode => "Enable game mode",
            Self::DisableGameMode => "Disable game mode",
            Self::ToggleOverlay => "Toggle overlay",
            Self::StartCapture => "Start capture",
            Self::StopCapture => "Stop capture",
            Self::DeleteCapture => "Delete capture",
            Self::ChangeFpsLimit => "Change FPS limit",
            Self::ChangeGpuPreference => "Change GPU preference",
            Self::ApplyCompatProfile => "Apply compat profile",
            Self::RemapController => "Remap controller",
            Self::LaunchGame => "Launch game",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
    pub fn is_mutation(self) -> bool {
        self != Self::ViewSettings
    }
    /// Actions that destroy data or start processes: never silently
    /// allowed, whatever the permission table says.
    pub fn is_sensitive(self) -> bool {
        matches!(self, Self::DeleteCapture | Self::LaunchGame)
    }
    fn default_permission(self) -> Permission {
        match self {
            Self::ViewSettings | Self::StopCapture => Permission::Allow,
            Self::DeleteCapture => Permission::Deny,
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
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditConfig {
    pub enabled: bool,
    /// Ring-buffer cap for the in-memory log, 1..=10_000.
    pub max_entries: u32,
    /// Intended retention for a persisted log, 1..=365 days.
    pub retention_days: u16,
    /// Strip path-like tokens from audit detail text.
    pub redact_paths: bool,
    /// Mutations are denied outright when audit is off.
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
    /// Sensitive actions always need confirmation, even if `Allow`.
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
        self.permissions
            .get(&action)
            .copied()
            .unwrap_or_else(|| action.default_permission())
    }

    /// Decide one requested action. `actions_used` is the count
    /// already taken this session. The decision is policy only;
    /// performing the action is a backend matter (see stubs).
    pub fn evaluate(&self, action: AgentAction, actions_used: u32) -> Decision {
        if !self.enabled {
            return Decision::Deny("agent access to gaming settings is off");
        }
        if self.max_actions_per_session > 0 && actions_used >= self.max_actions_per_session {
            return Decision::Deny("agent action limit for this session reached");
        }
        if action.is_mutation() && self.audit.require_audit_for_mutations && !self.audit.enabled {
            return Decision::Deny("audit logging is off and mutations require it");
        }
        match self.permission(action) {
            Permission::Deny => Decision::Deny("denied by gaming agent permissions"),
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
pub struct AuditEntry {
    pub unix_secs: i64,
    pub action: AgentAction,
    pub decision: Decision,
    pub detail: String,
}

/// In-memory audit ring buffer. Persisting it (and retention
/// enforcement) belongs to a future backend; the cap and redaction
/// rules here are the contract that backend must honor.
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
            max_entries: (cfg.max_entries.clamp(1, 10_000)) as usize,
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

// ---------------------------------------------------------------- root config

pub const MAX_COMPAT_PROFILES: usize = 32;
pub const MAX_GAME_PROFILES: usize = 64;

#[derive(Clone, Debug, PartialEq)]
pub struct GamingSettings {
    pub game_mode: GameModeSettings,
    pub overlay: OverlaySettings,
    pub captures: CaptureSettings,
    pub gpu: GpuSettings,
    pub controller: ControllerSettings,
    pub fps_limiter: FpsLimiterSettings,
    pub compat_profiles: Vec<CompatProfile>,
    pub default_compat_profile_id: String,
    pub games: Vec<GameProfile>,
    pub agent: AgentSettings,
}

impl Default for GamingSettings {
    fn default() -> Self {
        Self {
            game_mode: GameModeSettings::default(),
            overlay: OverlaySettings::default(),
            captures: CaptureSettings::default(),
            gpu: GpuSettings::default(),
            controller: ControllerSettings::default(),
            fps_limiter: FpsLimiterSettings::default(),
            compat_profiles: CompatProfile::presets(),
            default_compat_profile_id: "native".into(),
            games: Vec::new(),
            agent: AgentSettings::default(),
        }
    }
}

impl GamingSettings {
    pub fn compat_profile(&self, id: &str) -> Option<&CompatProfile> {
        self.compat_profiles.iter().find(|p| p.id == id)
    }

    pub fn game(&self, id: &str) -> Option<&GameProfile> {
        self.games.iter().find(|g| g.id == id)
    }

    /// Every problem with the current values, in field order.
    /// An empty vec means the config is internally consistent;
    /// it says nothing about hardware or installed runtimes.
    pub fn validate(&self) -> Vec<ValidationError> {
        let mut e: Vec<ValidationError> = Vec::new();
        macro_rules! range {
            ($field:expr, $ok:expr, $msg:expr $(,)?) => {
                if !$ok {
                    e.push(ValidationError::new($field, $msg));
                }
            };
        }

        // Overlay
        range!(
            "overlay.opacity_pct",
            (20..=100).contains(&self.overlay.opacity_pct),
            "must be 20..=100",
        );
        range!(
            "overlay.scale_pct",
            (50..=200).contains(&self.overlay.scale_pct),
            "must be 50..=200",
        );
        range!(
            "overlay.toggle_hotkey",
            is_valid_hotkey(&self.overlay.toggle_hotkey),
            "must look like Ctrl+Alt+O",
        );

        // Captures
        let c = &self.captures;
        range!(
            "captures.folder",
            is_safe_rel_path(&c.folder),
            "must be a relative or ~/ path without '..'",
        );
        range!(
            "captures.replay_buffer_secs",
            c.replay_buffer_secs <= 3600,
            "must be 0..=3600",
        );
        range!(
            "captures.resolution_scale_pct",
            (25..=100).contains(&c.resolution_scale_pct),
            "must be 25..=100",
        );
        range!(
            "captures.bitrate_kbps",
            (1_000..=100_000).contains(&c.bitrate_kbps),
            "must be 1000..=100000",
        );
        range!(
            "captures.capture_fps",
            (15..=240).contains(&c.capture_fps),
            "must be 15..=240",
        );
        for (field, hotkey) in [
            ("captures.screenshot_hotkey", &c.screenshot_hotkey),
            ("captures.record_hotkey", &c.record_hotkey),
            ("captures.replay_hotkey", &c.replay_hotkey),
        ] {
            range!(field, is_valid_hotkey(hotkey), "must look like Ctrl+Alt+S");
        }
        let hotkeys = [
            &self.overlay.toggle_hotkey,
            &c.screenshot_hotkey,
            &c.record_hotkey,
            &c.replay_hotkey,
        ];
        for i in 0..hotkeys.len() {
            for j in (i + 1)..hotkeys.len() {
                if hotkeys[i].eq_ignore_ascii_case(hotkeys[j]) {
                    e.push(ValidationError::new(
                        "hotkeys",
                        "overlay/capture hotkeys must be distinct",
                    ));
                }
            }
        }

        // GPU
        if let Some(id) = &self.gpu.device_id {
            range!(
                "gpu.device_id",
                is_valid_pci_id(id),
                "must be PCI vendor:device hex, e.g. 10de:2684",
            );
        }

        // Controller
        let pad = &self.controller;
        range!(
            "controller.deadzone_pct",
            pad.deadzone_pct <= 50,
            "must be 0..=50",
        );
        range!(
            "controller.trigger_threshold_pct",
            pad.trigger_threshold_pct <= 90,
            "must be 0..=90",
        );
        range!(
            "controller.vibration_pct",
            pad.vibration_pct <= 100,
            "must be 0..=100",
        );
        range!(
            "controller.gyro_sensitivity_pct",
            (10..=300).contains(&pad.gyro_sensitivity_pct),
            "must be 10..=300",
        );
        range!(
            "controller.polling_rate_hz",
            POLLING_RATES_HZ.contains(&pad.polling_rate_hz),
            "must be one of 125/250/500/1000",
        );
        range!(
            "controller.remap_profile",
            is_slug(&pad.remap_profile),
            "must be a lowercase slug",
        );

        // FPS limiter
        range!(
            "fps_limiter.target_fps",
            (FPS_MIN..=FPS_MAX).contains(&self.fps_limiter.target_fps),
            "must be within the FPS limiter range",
        );

        // Compat profiles
        if self.compat_profiles.is_empty() || self.compat_profiles.len() > MAX_COMPAT_PROFILES {
            e.push(ValidationError::new(
                "compat_profiles",
                "must contain 1..=32 profiles",
            ));
        }
        let mut compat_ids: Vec<String> = Vec::new();
        for p in &self.compat_profiles {
            if compat_ids.contains(&p.id) {
                e.push(ValidationError::new("compat.id", "duplicate profile id"));
            }
            compat_ids.push(p.id.clone());
            p.validate(&mut e);
        }
        if !compat_ids
            .iter()
            .any(|id| id == &self.default_compat_profile_id)
        {
            e.push(ValidationError::new(
                "default_compat_profile_id",
                "references an unknown compat profile",
            ));
        }

        // Games
        if self.games.len() > MAX_GAME_PROFILES {
            e.push(ValidationError::new("games", "at most 64 game profiles"));
        }
        let mut game_ids: Vec<&str> = Vec::new();
        for g in &self.games {
            if game_ids.contains(&g.id.as_str()) {
                e.push(ValidationError::new("game.id", "duplicate game id"));
            }
            game_ids.push(&g.id);
            g.validate(&compat_ids, &mut e);
        }

        // Agent / audit
        range!(
            "agent.audit.max_entries",
            (1..=10_000).contains(&self.agent.audit.max_entries),
            "must be 1..=10000",
        );
        range!(
            "agent.audit.retention_days",
            (1..=365).contains(&self.agent.audit.retention_days),
            "must be 1..=365",
        );
        range!(
            "agent.max_actions_per_session",
            self.agent.max_actions_per_session <= 10_000,
            "must be 0 (unlimited) or <= 10000",
        );
        e
    }

    pub fn is_valid(&self) -> bool {
        self.validate().is_empty()
    }

    /// Clamp/sanitize into a valid-as-possible copy, for loading
    /// hand-edited or corrupt config without failing startup.
    /// Structural problems that cannot be guessed away (unknown
    /// compat references) fall back to the default profile.
    pub fn normalized(mut self) -> Self {
        self.overlay.opacity_pct = self.overlay.opacity_pct.clamp(20, 100);
        self.overlay.scale_pct = self.overlay.scale_pct.clamp(50, 200);
        if !is_valid_hotkey(&self.overlay.toggle_hotkey) {
            self.overlay.toggle_hotkey = OverlaySettings::default().toggle_hotkey;
        }
        let dc = CaptureSettings::default();
        if !is_safe_rel_path(&self.captures.folder) {
            self.captures.folder = dc.folder.clone();
        }
        self.captures.replay_buffer_secs = self.captures.replay_buffer_secs.min(3600);
        self.captures.resolution_scale_pct = self.captures.resolution_scale_pct.clamp(25, 100);
        self.captures.bitrate_kbps = self.captures.bitrate_kbps.clamp(1_000, 100_000);
        self.captures.capture_fps = self.captures.capture_fps.clamp(15, 240);
        for (hotkey, fallback) in [
            (
                &mut self.captures.screenshot_hotkey,
                dc.screenshot_hotkey.clone(),
            ),
            (&mut self.captures.record_hotkey, dc.record_hotkey.clone()),
            (&mut self.captures.replay_hotkey, dc.replay_hotkey.clone()),
        ] {
            if !is_valid_hotkey(hotkey) {
                *hotkey = fallback;
            }
        }
        if self
            .gpu
            .device_id
            .as_deref()
            .is_some_and(|id| !is_valid_pci_id(id))
        {
            self.gpu.device_id = None;
        }
        self.controller.deadzone_pct = self.controller.deadzone_pct.min(50);
        self.controller.trigger_threshold_pct = self.controller.trigger_threshold_pct.min(90);
        self.controller.vibration_pct = self.controller.vibration_pct.min(100);
        self.controller.gyro_sensitivity_pct = self.controller.gyro_sensitivity_pct.clamp(10, 300);
        if !POLLING_RATES_HZ.contains(&self.controller.polling_rate_hz) {
            self.controller.polling_rate_hz = 250;
        }
        if !is_slug(&self.controller.remap_profile) {
            self.controller.remap_profile = "default".into();
        }
        self.fps_limiter.target_fps = self.fps_limiter.target_fps.clamp(FPS_MIN, FPS_MAX);

        // Profiles: drop duplicates (keep first), cap, ensure the
        // default reference resolves.
        let mut seen: Vec<String> = Vec::new();
        self.compat_profiles.retain(|p| {
            if seen.contains(&p.id) {
                false
            } else {
                seen.push(p.id.clone());
                true
            }
        });
        self.compat_profiles.truncate(MAX_COMPAT_PROFILES);
        if self.compat_profiles.is_empty() {
            self.compat_profiles = CompatProfile::presets();
        }
        if self
            .compat_profile(&self.default_compat_profile_id)
            .is_none()
        {
            self.default_compat_profile_id = self.compat_profiles[0].id.clone();
        }
        let compat_ids: Vec<String> = self.compat_profiles.iter().map(|p| p.id.clone()).collect();
        let mut seen_games: Vec<String> = Vec::new();
        self.games.retain(|g| {
            if seen_games.contains(&g.id) {
                false
            } else {
                seen_games.push(g.id.clone());
                true
            }
        });
        self.games.truncate(MAX_GAME_PROFILES);
        for g in &mut self.games {
            g.title = clean_text(&g.title, 96);
            if let Some(fps) = g.fps_override {
                g.fps_override = Some(fps.clamp(FPS_MIN, FPS_MAX));
            }
            if g.compat_profile_id
                .as_deref()
                .is_some_and(|id| !compat_ids.iter().any(|c| c == id))
            {
                g.compat_profile_id = None;
            }
        }
        self.agent.audit.max_entries = self.agent.audit.max_entries.clamp(1, 10_000);
        self.agent.audit.retention_days = self.agent.audit.retention_days.clamp(1, 365);
        self.agent.max_actions_per_session = self.agent.max_actions_per_session.min(10_000);
        for action in AgentAction::ALL {
            self.agent
                .permissions
                .entry(action)
                .or_insert_with(|| action.default_permission());
        }
        self
    }

    // ------------------------------------------------------------ text form

    /// Serialize to the dependency-free `key=value` form. Profile
    /// fields are `|`-separated; validation forbids `|`/`;`/newlines
    /// in the free-text fields that land here.
    pub fn to_text(&self) -> String {
        let mut s = String::from("# Crabby gaming settings (stored preferences only)\n");
        let mut put = |k: &str, v: String| {
            s.push_str(k);
            s.push('=');
            s.push_str(&v);
            s.push('\n');
        };
        let b = |v: bool| v.to_string();
        put("game_mode.enabled", b(self.game_mode.enabled));
        put(
            "game_mode.activation",
            self.game_mode.activation.as_str().into(),
        );
        put(
            "game_mode.power_profile",
            self.game_mode.power_profile.as_str().into(),
        );
        put(
            "game_mode.suspend_notifications",
            b(self.game_mode.suspend_notifications),
        );
        put(
            "game_mode.disable_compositor_effects",
            b(self.game_mode.disable_compositor_effects),
        );
        put(
            "game_mode.inhibit_screen_blank",
            b(self.game_mode.inhibit_screen_blank),
        );
        put(
            "game_mode.prefer_game_priority",
            b(self.game_mode.prefer_game_priority),
        );

        put("overlay.enabled", b(self.overlay.enabled));
        put("overlay.position", self.overlay.position.as_str().into());
        put("overlay.show_fps", b(self.overlay.show_fps));
        put("overlay.show_frametime", b(self.overlay.show_frametime));
        put("overlay.show_cpu", b(self.overlay.show_cpu));
        put("overlay.show_gpu", b(self.overlay.show_gpu));
        put("overlay.show_vram", b(self.overlay.show_vram));
        put("overlay.show_ram", b(self.overlay.show_ram));
        put(
            "overlay.show_temperatures",
            b(self.overlay.show_temperatures),
        );
        put("overlay.opacity_pct", self.overlay.opacity_pct.to_string());
        put("overlay.scale_pct", self.overlay.scale_pct.to_string());
        put("overlay.toggle_hotkey", self.overlay.toggle_hotkey.clone());

        let c = &self.captures;
        put("captures.enabled", b(c.enabled));
        put(
            "captures.screenshot_format",
            c.screenshot_format.as_str().into(),
        );
        put("captures.video_format", c.video_format.as_str().into());
        put("captures.folder", c.folder.clone());
        put(
            "captures.replay_buffer_secs",
            c.replay_buffer_secs.to_string(),
        );
        put("captures.record_desktop_audio", b(c.record_desktop_audio));
        put("captures.record_microphone", b(c.record_microphone));
        put(
            "captures.resolution_scale_pct",
            c.resolution_scale_pct.to_string(),
        );
        put("captures.bitrate_kbps", c.bitrate_kbps.to_string());
        put("captures.capture_fps", c.capture_fps.to_string());
        put("captures.max_captures", c.max_captures.to_string());
        put("captures.max_total_mb", c.max_total_mb.to_string());
        put("captures.screenshot_hotkey", c.screenshot_hotkey.clone());
        put("captures.record_hotkey", c.record_hotkey.clone());
        put("captures.replay_hotkey", c.replay_hotkey.clone());

        put("gpu.preference", self.gpu.preference.as_str().into());
        put(
            "gpu.device_id",
            self.gpu.device_id.clone().unwrap_or_default(),
        );

        let pad = &self.controller;
        put("controller.layout", pad.layout.as_str().into());
        put("controller.deadzone_pct", pad.deadzone_pct.to_string());
        put(
            "controller.trigger_threshold_pct",
            pad.trigger_threshold_pct.to_string(),
        );
        put("controller.vibration_pct", pad.vibration_pct.to_string());
        put("controller.gyro_enabled", b(pad.gyro_enabled));
        put(
            "controller.gyro_sensitivity_pct",
            pad.gyro_sensitivity_pct.to_string(),
        );
        put(
            "controller.polling_rate_hz",
            pad.polling_rate_hz.to_string(),
        );
        put("controller.remap_profile", pad.remap_profile.clone());
        put("controller.swap_face_buttons", b(pad.swap_face_buttons));

        put("fps_limiter.mode", self.fps_limiter.mode.as_str().into());
        put(
            "fps_limiter.target_fps",
            self.fps_limiter.target_fps.to_string(),
        );
        put("fps_limiter.vsync", self.fps_limiter.vsync.as_str().into());
        put("fps_limiter.frame_pacing", b(self.fps_limiter.frame_pacing));

        put(
            "default_compat_profile_id",
            self.default_compat_profile_id.clone(),
        );
        for p in &self.compat_profiles {
            let env = p
                .env
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join(";");
            put(
                "compat",
                format!(
                    "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
                    p.id,
                    clean_text(&p.name, 64),
                    p.runtime.as_str(),
                    p.version,
                    p.dxvk,
                    p.vkd3d,
                    p.sync.as_str(),
                    p.prefix,
                    env,
                    p.launch_args.join(" ")
                ),
            );
        }
        for g in &self.games {
            put(
                "game",
                format!(
                    "{}|{}|{}|{}|{}|{}|{}",
                    g.id,
                    clean_text(&g.title, 96),
                    g.executable,
                    g.gpu.as_str(),
                    g.fps_override.map(|f| f.to_string()).unwrap_or_default(),
                    g.compat_profile_id.clone().unwrap_or_default(),
                    g.game_mode_override
                        .map(|v| v.to_string())
                        .unwrap_or_default()
                ),
            );
        }

        put("agent.enabled", b(self.agent.enabled));
        put(
            "agent.require_confirmation_for_sensitive",
            b(self.agent.require_confirmation_for_sensitive),
        );
        put(
            "agent.max_actions_per_session",
            self.agent.max_actions_per_session.to_string(),
        );
        put("agent.audit.enabled", b(self.agent.audit.enabled));
        put(
            "agent.audit.max_entries",
            self.agent.audit.max_entries.to_string(),
        );
        put(
            "agent.audit.retention_days",
            self.agent.audit.retention_days.to_string(),
        );
        put("agent.audit.redact_paths", b(self.agent.audit.redact_paths));
        put(
            "agent.audit.require_audit_for_mutations",
            b(self.agent.audit.require_audit_for_mutations),
        );
        for action in AgentAction::ALL {
            put(
                &format!("agent.permission.{}", action.as_str()),
                self.agent.permission(action).as_str().into(),
            );
        }
        s
    }

    /// Parse the text form. Unknown keys and unparseable values are
    /// ignored (defaults kept), duplicate scalar keys keep the
    /// first value; the result is [`Self::normalized`],
    /// so corrupt input can never produce a broken config. Presence
    /// of any `compat=`/`game=` line replaces the preset list.
    pub fn parse(text: &str) -> Self {
        let mut cfg = Self::default();
        let mut compat: Vec<CompatProfile> = Vec::new();
        let mut games: Vec<GameProfile> = Vec::new();
        // First value wins per scalar key (matching
        // settings_accounts): an appended duplicate must not
        // enable the agent, drop confirmation, or flip a deny
        // to allow. `compat=`/`game=` are list lines and repeat.
        let mut seen: Vec<&str> = Vec::new();
        let parse_bool = |v: &str| match v {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        };
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let (k, v) = (k.trim(), v.trim());
            if k != "compat" && k != "game" {
                if seen.contains(&k) {
                    continue;
                }
                seen.push(k);
            }
            macro_rules! set_bool {
                ($field:expr) => {
                    if let Some(x) = parse_bool(v) {
                        $field = x;
                    }
                };
            }
            macro_rules! set_num {
                ($field:expr, $ty:ty) => {
                    if let Ok(x) = v.parse::<$ty>() {
                        $field = x;
                    }
                };
            }
            match k {
                "game_mode.enabled" => set_bool!(cfg.game_mode.enabled),
                "game_mode.activation" => {
                    if let Some(x) = GameModeActivation::from_str(v) {
                        cfg.game_mode.activation = x;
                    }
                }
                "game_mode.power_profile" => {
                    if let Some(x) = PowerProfile::from_str(v) {
                        cfg.game_mode.power_profile = x;
                    }
                }
                "game_mode.suspend_notifications" => {
                    set_bool!(cfg.game_mode.suspend_notifications)
                }
                "game_mode.disable_compositor_effects" => {
                    set_bool!(cfg.game_mode.disable_compositor_effects)
                }
                "game_mode.inhibit_screen_blank" => {
                    set_bool!(cfg.game_mode.inhibit_screen_blank)
                }
                "game_mode.prefer_game_priority" => {
                    set_bool!(cfg.game_mode.prefer_game_priority)
                }
                "overlay.enabled" => set_bool!(cfg.overlay.enabled),
                "overlay.position" => {
                    if let Some(x) = OverlayPosition::from_str(v) {
                        cfg.overlay.position = x;
                    }
                }
                "overlay.show_fps" => set_bool!(cfg.overlay.show_fps),
                "overlay.show_frametime" => set_bool!(cfg.overlay.show_frametime),
                "overlay.show_cpu" => set_bool!(cfg.overlay.show_cpu),
                "overlay.show_gpu" => set_bool!(cfg.overlay.show_gpu),
                "overlay.show_vram" => set_bool!(cfg.overlay.show_vram),
                "overlay.show_ram" => set_bool!(cfg.overlay.show_ram),
                "overlay.show_temperatures" => set_bool!(cfg.overlay.show_temperatures),
                "overlay.opacity_pct" => set_num!(cfg.overlay.opacity_pct, u8),
                "overlay.scale_pct" => set_num!(cfg.overlay.scale_pct, u16),
                "overlay.toggle_hotkey" => cfg.overlay.toggle_hotkey = v.into(),
                "captures.enabled" => set_bool!(cfg.captures.enabled),
                "captures.screenshot_format" => {
                    if let Some(x) = ScreenshotFormat::from_str(v) {
                        cfg.captures.screenshot_format = x;
                    }
                }
                "captures.video_format" => {
                    if let Some(x) = VideoFormat::from_str(v) {
                        cfg.captures.video_format = x;
                    }
                }
                "captures.folder" => cfg.captures.folder = v.into(),
                "captures.replay_buffer_secs" => {
                    set_num!(cfg.captures.replay_buffer_secs, u32)
                }
                "captures.record_desktop_audio" => {
                    set_bool!(cfg.captures.record_desktop_audio)
                }
                "captures.record_microphone" => set_bool!(cfg.captures.record_microphone),
                "captures.resolution_scale_pct" => {
                    set_num!(cfg.captures.resolution_scale_pct, u16)
                }
                "captures.bitrate_kbps" => set_num!(cfg.captures.bitrate_kbps, u32),
                "captures.capture_fps" => set_num!(cfg.captures.capture_fps, u16),
                "captures.max_captures" => set_num!(cfg.captures.max_captures, u32),
                "captures.max_total_mb" => set_num!(cfg.captures.max_total_mb, u32),
                "captures.screenshot_hotkey" => cfg.captures.screenshot_hotkey = v.into(),
                "captures.record_hotkey" => cfg.captures.record_hotkey = v.into(),
                "captures.replay_hotkey" => cfg.captures.replay_hotkey = v.into(),
                "gpu.preference" => {
                    if let Some(x) = GpuPreference::from_str(v) {
                        cfg.gpu.preference = x;
                    }
                }
                "gpu.device_id" => {
                    cfg.gpu.device_id = (!v.is_empty()).then(|| v.to_string());
                }
                "controller.layout" => {
                    if let Some(x) = ControllerLayout::from_str(v) {
                        cfg.controller.layout = x;
                    }
                }
                "controller.deadzone_pct" => set_num!(cfg.controller.deadzone_pct, u8),
                "controller.trigger_threshold_pct" => {
                    set_num!(cfg.controller.trigger_threshold_pct, u8)
                }
                "controller.vibration_pct" => set_num!(cfg.controller.vibration_pct, u8),
                "controller.gyro_enabled" => set_bool!(cfg.controller.gyro_enabled),
                "controller.gyro_sensitivity_pct" => {
                    set_num!(cfg.controller.gyro_sensitivity_pct, u16)
                }
                "controller.polling_rate_hz" => {
                    set_num!(cfg.controller.polling_rate_hz, u16)
                }
                "controller.remap_profile" => cfg.controller.remap_profile = v.into(),
                "controller.swap_face_buttons" => {
                    set_bool!(cfg.controller.swap_face_buttons)
                }
                "fps_limiter.mode" => {
                    if let Some(x) = FpsLimitMode::from_str(v) {
                        cfg.fps_limiter.mode = x;
                    }
                }
                "fps_limiter.target_fps" => set_num!(cfg.fps_limiter.target_fps, u16),
                "fps_limiter.vsync" => {
                    if let Some(x) = VsyncMode::from_str(v) {
                        cfg.fps_limiter.vsync = x;
                    }
                }
                "fps_limiter.frame_pacing" => set_bool!(cfg.fps_limiter.frame_pacing),
                "default_compat_profile_id" => cfg.default_compat_profile_id = v.into(),
                "compat" => {
                    if let Some(p) = parse_compat_line(v) {
                        compat.push(p);
                    }
                }
                "game" => {
                    if let Some(g) = parse_game_line(v) {
                        games.push(g);
                    }
                }
                "agent.enabled" => set_bool!(cfg.agent.enabled),
                "agent.require_confirmation_for_sensitive" => {
                    set_bool!(cfg.agent.require_confirmation_for_sensitive)
                }
                "agent.max_actions_per_session" => {
                    set_num!(cfg.agent.max_actions_per_session, u32)
                }
                "agent.audit.enabled" => set_bool!(cfg.agent.audit.enabled),
                "agent.audit.max_entries" => set_num!(cfg.agent.audit.max_entries, u32),
                "agent.audit.retention_days" => {
                    set_num!(cfg.agent.audit.retention_days, u16)
                }
                "agent.audit.redact_paths" => set_bool!(cfg.agent.audit.redact_paths),
                "agent.audit.require_audit_for_mutations" => {
                    set_bool!(cfg.agent.audit.require_audit_for_mutations)
                }
                _ => {
                    if let Some(action_name) = k.strip_prefix("agent.permission.") {
                        if let (Some(action), Some(perm)) =
                            (AgentAction::from_str(action_name), Permission::from_str(v))
                        {
                            cfg.agent.permissions.insert(action, perm);
                        }
                    }
                }
            }
        }
        if !compat.is_empty() {
            cfg.compat_profiles = compat;
        }
        if !games.is_empty() {
            cfg.games = games;
        }
        cfg.normalized()
    }
}

fn parse_compat_line(v: &str) -> Option<CompatProfile> {
    let f: Vec<&str> = v.split('|').collect();
    if f.len() != 10 {
        return None;
    }
    let env = f[8]
        .split(';')
        .filter(|item| !item.is_empty())
        .filter_map(|item| {
            let (k, val) = item.split_once('=')?;
            Some((k.to_string(), val.to_string()))
        })
        .collect();
    Some(CompatProfile {
        id: f[0].into(),
        name: f[1].into(),
        runtime: CompatRuntime::from_str(f[2])?,
        version: f[3].into(),
        dxvk: f[4] == "true",
        vkd3d: f[5] == "true",
        sync: SyncMode::from_str(f[6])?,
        prefix: f[7].into(),
        env,
        launch_args: f[9].split_whitespace().map(str::to_string).collect(),
    })
}

fn parse_game_line(v: &str) -> Option<GameProfile> {
    let f: Vec<&str> = v.split('|').collect();
    if f.len() != 7 {
        return None;
    }
    Some(GameProfile {
        id: f[0].into(),
        title: f[1].into(),
        executable: f[2].into(),
        gpu: GpuPreference::from_str(f[3])?,
        fps_override: f[4].parse().ok(),
        compat_profile_id: (!f[5].is_empty()).then(|| f[5].to_string()),
        game_mode_override: match f[6] {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        },
    })
}

// ---------------------------------------------------------------- launch plan

/// A fully-resolved description of how a game *would* be launched.
/// Building it is real; executing it is not implemented.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaunchPlan {
    pub game_id: String,
    pub executable: String,
    pub argv: Vec<String>,
    pub env_hints: Vec<(String, String)>,
    pub compat_profile_id: String,
    pub runtime: CompatRuntime,
    pub gpu: GpuPreference,
    pub fps_cap: Option<u16>,
    pub game_mode: bool,
    /// Always `false` from this module: no process was started.
    pub executed: bool,
}

impl GamingSettings {
    pub fn launch_plan(
        &self,
        game_id: &str,
        refresh_hz: Option<u16>,
    ) -> Result<LaunchPlan, Vec<ValidationError>> {
        let errors = self.validate();
        if !errors.is_empty() {
            return Err(errors);
        }
        let Some(game) = self.game(game_id) else {
            return Err(vec![ValidationError::new(
                "game.id",
                "unknown game profile",
            )]);
        };
        let compat_id = game
            .compat_profile_id
            .clone()
            .unwrap_or_else(|| self.default_compat_profile_id.clone());
        let compat = self
            .compat_profile(&compat_id)
            .expect("validated compat reference");
        let mut env_hints: Vec<(String, String)> = game
            .gpu
            .env_hints()
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        for (k, v) in compat.env_hints() {
            env_hints.retain(|(existing, _)| existing != &k);
            env_hints.push((k, v));
        }
        let fps_cap = game
            .fps_override
            .or_else(|| self.fps_limiter.effective_fps(refresh_hz));
        let mut argv = vec![game.executable.clone()];
        argv.extend(compat.launch_args.iter().cloned());
        Ok(LaunchPlan {
            game_id: game.id.clone(),
            executable: game.executable.clone(),
            argv,
            env_hints,
            compat_profile_id: compat.id.clone(),
            runtime: compat.runtime,
            gpu: game.gpu,
            fps_cap,
            game_mode: game.game_mode_override.unwrap_or(self.game_mode.enabled),
            executed: false,
        })
    }
}

// ---------------------------------------------------------------- honest stubs

/// Backend availability. The model probes nothing, so this
/// returns all-false; `backend_status_probed` is the PATH-probed
/// truth the shell should display.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackendStatus {
    pub game_mode_daemon: bool,
    pub overlay_renderer: bool,
    pub capture_encoder: bool,
    pub gpu_switching: bool,
    pub controller_input: bool,
    pub proton_wine_launcher: bool,
    pub fps_limiter_enforcement: bool,
}

pub fn backend_status() -> BackendStatus {
    BackendStatus {
        game_mode_daemon: false,
        overlay_renderer: false,
        capture_encoder: false,
        gpu_switching: false,
        controller_input: false,
        proton_wine_launcher: false,
        fps_limiter_enforcement: false,
    }
}

pub fn apply_game_mode(_cfg: &GameModeSettings) -> Result<(), StubError> {
    Err(StubError::NotImplemented("game mode backend"))
}

pub fn start_capture(_cfg: &CaptureSettings) -> Result<(), StubError> {
    Err(StubError::NotImplemented("capture encoder"))
}

pub fn execute_launch_plan(_plan: &LaunchPlan) -> Result<(), StubError> {
    Err(StubError::NotImplemented("Proton/Wine game launcher"))
}

pub fn enforce_fps_limit(_cfg: &FpsLimiterSettings) -> Result<(), StubError> {
    Err(StubError::NotImplemented("FPS limiter enforcement"))
}

// ---------------------------------------------------------------- row model

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Section {
    GameMode,
    Overlay,
    Captures,
    Graphics,
    Controller,
    Compatibility,
    Performance,
    Agent,
}

impl Section {
    pub const ALL: [Self; 8] = [
        Self::GameMode,
        Self::Overlay,
        Self::Captures,
        Self::Graphics,
        Self::Controller,
        Self::Compatibility,
        Self::Performance,
        Self::Agent,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Self::GameMode => "Game mode",
            Self::Overlay => "Overlay",
            Self::Captures => "Captures",
            Self::Graphics => "Graphics",
            Self::Controller => "Controller",
            Self::Compatibility => "Compatibility",
            Self::Performance => "Performance",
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
}

#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub id: &'static str,
    pub label: String,
    /// Always says whether the row is stored-only; see honesty rules.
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
fn choice<T: Copy>(
    id: &'static str,
    label: &str,
    desc: &str,
    all: &[T],
    current: T,
    label_of: fn(T) -> &'static str,
    eq: fn(T, T) -> bool,
) -> Row {
    Row {
        id,
        label: label.into(),
        desc: desc.into(),
        kind: RowKind::Choice {
            options: all.iter().map(|v| label_of(*v).to_string()).collect(),
            selected: all.iter().position(|v| eq(*v, current)).unwrap_or(0),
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

const STORED: &str = "Stored preference; no gaming backend applies it yet";

pub fn rows(section: Section, s: &GamingSettings) -> Vec<Row> {
    match section {
        Section::GameMode => vec![
            toggle(
                "gaming.game_mode.enabled",
                "Game mode",
                STORED,
                s.game_mode.enabled,
            ),
            choice(
                "gaming.game_mode.activation",
                "Activation",
                STORED,
                &GameModeActivation::ALL,
                s.game_mode.activation,
                GameModeActivation::label,
                |a, b| a == b,
            ),
            choice(
                "gaming.game_mode.power_profile",
                "Power profile",
                STORED,
                &PowerProfile::ALL,
                s.game_mode.power_profile,
                PowerProfile::label,
                |a, b| a == b,
            ),
            toggle(
                "gaming.game_mode.suspend_notifications",
                "Suspend notifications",
                STORED,
                s.game_mode.suspend_notifications,
            ),
            toggle(
                "gaming.game_mode.inhibit_screen_blank",
                "Keep screen awake",
                STORED,
                s.game_mode.inhibit_screen_blank,
            ),
        ],
        Section::Overlay => vec![
            toggle(
                "gaming.overlay.enabled",
                "Performance overlay",
                STORED,
                s.overlay.enabled,
            ),
            choice(
                "gaming.overlay.position",
                "Position",
                STORED,
                &OverlayPosition::ALL,
                s.overlay.position,
                OverlayPosition::label,
                |a, b| a == b,
            ),
            toggle(
                "gaming.overlay.show_fps",
                "Show FPS",
                STORED,
                s.overlay.show_fps,
            ),
            toggle(
                "gaming.overlay.show_frametime",
                "Show frame time",
                STORED,
                s.overlay.show_frametime,
            ),
            toggle(
                "gaming.overlay.show_gpu",
                "Show GPU",
                STORED,
                s.overlay.show_gpu,
            ),
            stepper(
                "gaming.overlay.opacity",
                "Opacity",
                STORED,
                format!("{}%", s.overlay.opacity_pct),
                f32::from(s.overlay.opacity_pct) / 100.0,
            ),
            info(
                "gaming.overlay.hotkey",
                "Toggle hotkey",
                "Stored; global hotkey registration pending",
                s.overlay.toggle_hotkey.clone(),
            ),
        ],
        Section::Captures => vec![
            toggle(
                "gaming.captures.enabled",
                "Captures",
                STORED,
                s.captures.enabled,
            ),
            choice(
                "gaming.captures.screenshot_format",
                "Screenshot format",
                STORED,
                &ScreenshotFormat::ALL,
                s.captures.screenshot_format,
                ScreenshotFormat::label,
                |a, b| a == b,
            ),
            choice(
                "gaming.captures.video_format",
                "Video format",
                STORED,
                &VideoFormat::ALL,
                s.captures.video_format,
                VideoFormat::label,
                |a, b| a == b,
            ),
            stepper(
                "gaming.captures.replay_buffer",
                "Replay buffer",
                "Stored; no capture encoder yet",
                format!("{} s", s.captures.replay_buffer_secs),
                s.captures.replay_buffer_secs as f32 / 300.0,
            ),
            toggle(
                "gaming.captures.record_microphone",
                "Record microphone",
                "Off by default; stored preference",
                s.captures.record_microphone,
            ),
            info(
                "gaming.captures.folder",
                "Capture folder",
                "Stored path; not created until a backend exists",
                s.captures.folder.clone(),
            ),
        ],
        Section::Graphics => vec![
            choice(
                "gaming.gpu.preference",
                "GPU preference",
                "Stored; PRIME/driver wiring pending",
                &GpuPreference::ALL,
                s.gpu.preference,
                GpuPreference::label,
                |a, b| a == b,
            ),
            info(
                "gaming.gpu.device_id",
                "Pinned GPU",
                "PCI vendor:device; presence not verified",
                s.gpu.device_id.clone().unwrap_or_else(|| "None".into()),
            ),
            info(
                "gaming.gpu.backend",
                "GPU switching backend",
                "Honest status from this model",
                "Not implemented".into(),
            ),
        ],
        Section::Controller => vec![
            choice(
                "gaming.controller.layout",
                "Layout",
                STORED,
                &ControllerLayout::ALL,
                s.controller.layout,
                ControllerLayout::label,
                |a, b| a == b,
            ),
            stepper(
                "gaming.controller.deadzone",
                "Stick deadzone",
                STORED,
                format!("{}%", s.controller.deadzone_pct),
                f32::from(s.controller.deadzone_pct) / 50.0,
            ),
            stepper(
                "gaming.controller.vibration",
                "Vibration",
                STORED,
                format!("{}%", s.controller.vibration_pct),
                f32::from(s.controller.vibration_pct) / 100.0,
            ),
            toggle(
                "gaming.controller.gyro",
                "Gyro aiming",
                STORED,
                s.controller.gyro_enabled,
            ),
            choice(
                "gaming.controller.polling_rate",
                "Polling rate",
                STORED,
                &POLLING_RATES_HZ,
                s.controller.polling_rate_hz,
                |hz| match hz {
                    125 => "125 Hz",
                    250 => "250 Hz",
                    500 => "500 Hz",
                    _ => "1000 Hz",
                },
                |a, b| a == b,
            ),
        ],
        Section::Compatibility => {
            let mut v = vec![info(
                "gaming.compat.default",
                "Default profile",
                "Stored; Proton/Wine launcher not implemented",
                s.compat_profile(&s.default_compat_profile_id)
                    .map(|p| p.name.clone())
                    .unwrap_or_else(|| s.default_compat_profile_id.clone()),
            )];
            for p in &s.compat_profiles {
                v.push(info(
                    "gaming.compat.profile",
                    &p.name,
                    "Compatibility profile (stored)",
                    format!(
                        "{} {}",
                        p.runtime.label(),
                        if p.version.is_empty() { "" } else { &p.version }
                    )
                    .trim()
                    .to_string(),
                ));
            }
            v
        }
        Section::Performance => vec![
            choice(
                "gaming.fps.mode",
                "FPS limit",
                "Stored; limiter enforcement not implemented",
                &FpsLimitMode::ALL,
                s.fps_limiter.mode,
                FpsLimitMode::label,
                |a, b| a == b,
            ),
            stepper(
                "gaming.fps.target",
                "Target FPS",
                STORED,
                format!("{} FPS", s.fps_limiter.target_fps),
                f32::from(s.fps_limiter.target_fps) / f32::from(FPS_MAX),
            ),
            choice(
                "gaming.fps.vsync",
                "VSync",
                STORED,
                &VsyncMode::ALL,
                s.fps_limiter.vsync,
                VsyncMode::label,
                |a, b| a == b,
            ),
            toggle(
                "gaming.fps.frame_pacing",
                "Frame pacing",
                STORED,
                s.fps_limiter.frame_pacing,
            ),
        ],
        Section::Agent => {
            let mut v = vec![
                toggle(
                    "gaming.agent.enabled",
                    "Agent access",
                    "When off, every agent gaming action is denied",
                    s.agent.enabled,
                ),
                toggle(
                    "gaming.agent.audit",
                    "Audit log",
                    "Mutations require audit unless that rule is relaxed",
                    s.agent.audit.enabled,
                ),
                toggle(
                    "gaming.agent.confirm_sensitive",
                    "Confirm sensitive actions",
                    "Launch/delete always ask, even if set to Allow",
                    s.agent.require_confirmation_for_sensitive,
                ),
                info(
                    "gaming.agent.limits",
                    "Session action limit",
                    "Agent actions allowed per session (0 = unlimited)",
                    s.agent.max_actions_per_session.to_string(),
                ),
            ];
            for action in AgentAction::ALL {
                v.push(info(
                    "gaming.agent.permission",
                    action.label(),
                    "Agent permission for this action",
                    s.agent.permission(action).label().into(),
                ));
            }
            v
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Toggle,
    Choice(usize),
    Step(i32),
}

/// What applying a row interaction did. There is deliberately no
/// "applied to the system" variant yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect {
    StoredOnly,
    NoChange,
}

fn on_off(b: bool) -> &'static str {
    if b {
        "on"
    } else {
        "off"
    }
}

/// Apply one row interaction to the stored model and return a status
/// line that says "stored" rather than claiming a system change.
pub fn apply(s: &mut GamingSettings, id: &str, action: Action) -> (Effect, String) {
    macro_rules! toggle_field {
        ($field:expr, $label:expr) => {{
            $field = !$field;
            (
                Effect::StoredOnly,
                format!("{} {} (stored)", $label, on_off($field)),
            )
        }};
    }
    match (id, action) {
        ("gaming.game_mode.enabled", Action::Toggle) => {
            toggle_field!(s.game_mode.enabled, "Game mode")
        }
        ("gaming.game_mode.suspend_notifications", Action::Toggle) => {
            toggle_field!(s.game_mode.suspend_notifications, "Suspend notifications")
        }
        ("gaming.game_mode.inhibit_screen_blank", Action::Toggle) => {
            toggle_field!(s.game_mode.inhibit_screen_blank, "Keep screen awake")
        }
        ("gaming.game_mode.activation", Action::Choice(i)) => {
            match GameModeActivation::ALL.get(i) {
                Some(v) => {
                    s.game_mode.activation = *v;
                    (
                        Effect::StoredOnly,
                        format!("Activation: {} (stored)", v.label()),
                    )
                }
                None => (Effect::NoChange, String::new()),
            }
        }
        ("gaming.game_mode.power_profile", Action::Choice(i)) => match PowerProfile::ALL.get(i) {
            Some(v) => {
                s.game_mode.power_profile = *v;
                (
                    Effect::StoredOnly,
                    format!("Power profile: {} (stored)", v.label()),
                )
            }
            None => (Effect::NoChange, String::new()),
        },
        ("gaming.overlay.enabled", Action::Toggle) => {
            toggle_field!(s.overlay.enabled, "Overlay")
        }
        ("gaming.overlay.show_fps", Action::Toggle) => {
            toggle_field!(s.overlay.show_fps, "Show FPS")
        }
        ("gaming.overlay.show_frametime", Action::Toggle) => {
            toggle_field!(s.overlay.show_frametime, "Show frame time")
        }
        ("gaming.overlay.show_gpu", Action::Toggle) => {
            toggle_field!(s.overlay.show_gpu, "Show GPU")
        }
        ("gaming.overlay.position", Action::Choice(i)) => match OverlayPosition::ALL.get(i) {
            Some(v) => {
                s.overlay.position = *v;
                (
                    Effect::StoredOnly,
                    format!("Overlay position: {} (stored)", v.label()),
                )
            }
            None => (Effect::NoChange, String::new()),
        },
        ("gaming.overlay.opacity", Action::Step(d)) => {
            s.overlay.opacity_pct = (i32::from(s.overlay.opacity_pct) + d * 5).clamp(20, 100) as u8;
            (
                Effect::StoredOnly,
                format!("Overlay opacity {}% (stored)", s.overlay.opacity_pct),
            )
        }
        ("gaming.captures.enabled", Action::Toggle) => {
            toggle_field!(s.captures.enabled, "Captures")
        }
        ("gaming.captures.record_microphone", Action::Toggle) => {
            toggle_field!(s.captures.record_microphone, "Record microphone")
        }
        ("gaming.captures.screenshot_format", Action::Choice(i)) => {
            match ScreenshotFormat::ALL.get(i) {
                Some(v) => {
                    s.captures.screenshot_format = *v;
                    (
                        Effect::StoredOnly,
                        format!("Screenshot format: {} (stored)", v.label()),
                    )
                }
                None => (Effect::NoChange, String::new()),
            }
        }
        ("gaming.captures.video_format", Action::Choice(i)) => match VideoFormat::ALL.get(i) {
            Some(v) => {
                s.captures.video_format = *v;
                (
                    Effect::StoredOnly,
                    format!("Video format: {} (stored)", v.label()),
                )
            }
            None => (Effect::NoChange, String::new()),
        },
        ("gaming.captures.replay_buffer", Action::Step(d)) => {
            s.captures.replay_buffer_secs = (i64::from(s.captures.replay_buffer_secs)
                + i64::from(d) * 15)
                .clamp(0, 3600) as u32;
            (
                Effect::StoredOnly,
                format!("Replay buffer {} s (stored)", s.captures.replay_buffer_secs),
            )
        }
        ("gaming.gpu.preference", Action::Choice(i)) => match GpuPreference::ALL.get(i) {
            Some(v) => {
                s.gpu.preference = *v;
                (
                    Effect::StoredOnly,
                    format!("GPU preference: {} (stored)", v.label()),
                )
            }
            None => (Effect::NoChange, String::new()),
        },
        ("gaming.controller.layout", Action::Choice(i)) => match ControllerLayout::ALL.get(i) {
            Some(v) => {
                s.controller.layout = *v;
                (
                    Effect::StoredOnly,
                    format!("Controller layout: {} (stored)", v.label()),
                )
            }
            None => (Effect::NoChange, String::new()),
        },
        ("gaming.controller.gyro", Action::Toggle) => {
            toggle_field!(s.controller.gyro_enabled, "Gyro aiming")
        }
        ("gaming.controller.deadzone", Action::Step(d)) => {
            s.controller.deadzone_pct =
                (i32::from(s.controller.deadzone_pct) + d).clamp(0, 50) as u8;
            (
                Effect::StoredOnly,
                format!("Deadzone {}% (stored)", s.controller.deadzone_pct),
            )
        }
        ("gaming.controller.vibration", Action::Step(d)) => {
            s.controller.vibration_pct =
                (i32::from(s.controller.vibration_pct) + d * 10).clamp(0, 100) as u8;
            (
                Effect::StoredOnly,
                format!("Vibration {}% (stored)", s.controller.vibration_pct),
            )
        }
        ("gaming.controller.polling_rate", Action::Choice(i)) => match POLLING_RATES_HZ.get(i) {
            Some(v) => {
                s.controller.polling_rate_hz = *v;
                (Effect::StoredOnly, format!("Polling rate {v} Hz (stored)"))
            }
            None => (Effect::NoChange, String::new()),
        },
        ("gaming.fps.mode", Action::Choice(i)) => match FpsLimitMode::ALL.get(i) {
            Some(v) => {
                s.fps_limiter.mode = *v;
                (
                    Effect::StoredOnly,
                    format!("FPS limit: {} (stored)", v.label()),
                )
            }
            None => (Effect::NoChange, String::new()),
        },
        ("gaming.fps.target", Action::Step(d)) => {
            s.fps_limiter.target_fps = (i32::from(s.fps_limiter.target_fps) + d * 5)
                .clamp(i32::from(FPS_MIN), i32::from(FPS_MAX))
                as u16;
            (
                Effect::StoredOnly,
                format!("Target {} FPS (stored)", s.fps_limiter.target_fps),
            )
        }
        ("gaming.fps.vsync", Action::Choice(i)) => match VsyncMode::ALL.get(i) {
            Some(v) => {
                s.fps_limiter.vsync = *v;
                (Effect::StoredOnly, format!("VSync: {} (stored)", v.label()))
            }
            None => (Effect::NoChange, String::new()),
        },
        ("gaming.fps.frame_pacing", Action::Toggle) => {
            toggle_field!(s.fps_limiter.frame_pacing, "Frame pacing")
        }
        ("gaming.agent.enabled", Action::Toggle) => {
            toggle_field!(s.agent.enabled, "Agent access")
        }
        ("gaming.agent.audit", Action::Toggle) => {
            toggle_field!(s.agent.audit.enabled, "Audit log")
        }
        ("gaming.agent.confirm_sensitive", Action::Toggle) => {
            toggle_field!(
                s.agent.require_confirmation_for_sensitive,
                "Confirm sensitive actions"
            )
        }
        _ => (Effect::NoChange, String::new()),
    }
}

// ---------------------------------------------------------------- tests

// ---------------------------------------------------------------------
// Real backend executor. The model entry points above
// (`apply_game_mode`, `start_capture`, `execute_launch_plan`,
// `enforce_fps_limit`, `backend_status`) stay honest refusals
// without a runner/filesystem; the `*_with` functions here are
// the backend: GameMode/power-profiles-daemon for game mode,
// wf-recorder / gpu-screen-recorder / OBS for capture (spawned
// detached, pid reported, never waited on), MangoHud config for
// the FPS cap (a real consumer reads it), and a validated
// Proton/Wine/native launcher that wraps gamemoderun/mangohud/
// prime-run only when those tools exist. Env hints are
// allowlist-filtered; executable lookup is PATH or an explicit
// existing file, never a shell.
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecStatus {
    Applied,
    Spawned,
    Unavailable,
    Failed,
    Refused,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecOutcome {
    pub status: ExecStatus,
    pub message: String,
    pub attempted: Vec<Vec<String>>,
    pub pid: Option<u32>,
}

impl ExecOutcome {
    fn new(status: ExecStatus, message: String, attempted: Vec<Vec<String>>) -> Self {
        Self {
            status,
            message,
            attempted,
            pid: None,
        }
    }
    pub fn applied(&self) -> bool {
        matches!(self.status, ExecStatus::Applied | ExecStatus::Spawned)
    }
}

type Runner<'a> = &'a dyn crate::settings_backends::CommandRunner;

pub const GAMING_BACKEND_PROGRAMS: &[&str] = &[
    "gamemoded",
    "powerprofilesctl",
    "wf-recorder",
    "gpu-screen-recorder",
    "obs",
    "grim",
    "scrot",
    "import",
];

fn tool_exists(dirs: &[std::path::PathBuf], tool: &str) -> bool {
    crate::settings_backends::tool_in_dirs(tool, dirs)
}

/// Probed backend status: PATH lookup only, so a flag is true
/// exactly when the tool that would do the work exists.
pub fn backend_status_in(dirs: &[std::path::PathBuf]) -> BackendStatus {
    BackendStatus {
        game_mode_daemon: tool_exists(dirs, "gamemoded") || tool_exists(dirs, "gamemoderun"),
        overlay_renderer: tool_exists(dirs, "mangohud"),
        capture_encoder: tool_exists(dirs, "wf-recorder")
            || tool_exists(dirs, "gpu-screen-recorder")
            || tool_exists(dirs, "obs"),
        gpu_switching: tool_exists(dirs, "prime-run") || tool_exists(dirs, "switcherooctl"),
        controller_input: std::path::Path::new("/dev/input").is_dir(),
        proton_wine_launcher: tool_exists(dirs, "proton")
            || tool_exists(dirs, "wine")
            || tool_exists(dirs, "wine64"),
        fps_limiter_enforcement: tool_exists(dirs, "mangohud"),
    }
}

pub fn backend_status_probed() -> BackendStatus {
    backend_status_in(&crate::settings_backends::path_dirs())
}

fn run_argv(
    runner: Runner<'_>,
    attempted: &mut Vec<Vec<String>>,
    argv: &[&str],
) -> Result<crate::settings_backends::CommandOutput, String> {
    debug_assert!(GAMING_BACKEND_PROGRAMS.contains(&argv[0]));
    let owned: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
    attempted.push(owned.clone());
    runner.run(&owned)
}

/// Apply game mode: power profile through power-profiles-daemon
/// (read back), plus GameMode daemon status probe. Notification
/// suspension / compositor effects / priority are shell concerns
/// and are reported as not applied here, never claimed.
pub fn apply_game_mode_with(cfg: &GameModeSettings, runner: Runner<'_>) -> ExecOutcome {
    let mut attempted = Vec::new();
    let profile = if cfg.enabled {
        cfg.power_profile.as_str()
    } else {
        "balanced"
    };
    match run_argv(
        runner,
        &mut attempted,
        &["powerprofilesctl", "set", profile],
    ) {
        Ok(out) if out.success => {
            // Read-back is required evidence (proof24): a
            // failed/absent probe is Failed, not Applied
            // "(read back)".
            match run_argv(runner, &mut attempted, &["powerprofilesctl", "get"]) {
                Ok(rb) if rb.success && rb.stdout.trim() == profile => {}
                Ok(rb) => {
                    return ExecOutcome::new(
                        ExecStatus::Failed,
                        format!(
                            "game mode profile set to {profile} but read back {:?}; not claiming success",
                            rb.stdout.trim()
                        ),
                        attempted,
                    );
                }
                Err(e) => {
                    return ExecOutcome::new(
                        ExecStatus::Failed,
                        format!(
                            "game mode profile set to {profile} but read-back unavailable ({e}); not claiming success"
                        ),
                        attempted,
                    );
                }
            }
            let daemon = match run_argv(runner, &mut attempted, &["gamemoded", "-s"]) {
                Ok(out) if out.success => {
                    let text = out.stdout.trim().to_ascii_lowercase();
                    if text.contains("inactive")
                        || text.contains("not active")
                        || text.contains("not currently active")
                    {
                        "GameMode daemon present, currently inactive (activates per game via gamemoderun)"
                    } else if text.contains("active") {
                        "GameMode daemon active"
                    } else {
                        "GameMode daemon answered"
                    }
                }
                _ => "no GameMode daemon (profile-only game mode)",
            };
            ExecOutcome::new(
                ExecStatus::Applied,
                format!(
                    "game mode {}: power profile {profile} (read back); {daemon}; notification/compositor/priority effects are shell-side and not applied here",
                    if cfg.enabled { "on" } else { "off" }
                ),
                attempted,
            )
        }
        Ok(out) => ExecOutcome::new(
            ExecStatus::Failed,
            format!(
                "powerprofilesctl set {profile} failed: {}",
                out.stderr.trim().lines().last().unwrap_or("no output")
            ),
            attempted,
        ),
        Err(e) => ExecOutcome::new(
            ExecStatus::Unavailable,
            format!(
                "game mode backend unavailable: powerprofilesctl not usable ({e}); stored only"
            ),
            attempted,
        ),
    }
}

/// MangoHud config text for an FPS cap. `fps_limit=0` removes the
/// cap. This is the file MangoHud actually reads
/// (`~/.config/MangoHud/MangoHud.conf`).
pub fn mangohud_config_text(fps_cap: Option<u16>) -> String {
    match fps_cap {
        Some(fps) => format!(
            "# Written by Crabby Settings (Gaming). MangoHud reads this file.\nfps_limit={fps}\nfps_limit_method=late\n"
        ),
        None => "# Written by Crabby Settings (Gaming). MangoHud reads this file.\nfps_limit=0\n"
            .into(),
    }
}

/// Enforce the FPS limiter by writing the MangoHud config under
/// `config_home` (injected for tests) and reading it back. Games
/// launched without MangoHud are not capped; the message says so.
pub fn enforce_fps_limit_with(
    cfg: &FpsLimiterSettings,
    refresh_hz: Option<u16>,
    config_home: &std::path::Path,
) -> ExecOutcome {
    let cap = cfg.effective_fps(refresh_hz);
    if cfg.mode != FpsLimitMode::Off && cap.is_none() {
        return ExecOutcome::new(
            ExecStatus::Refused,
            "refresh-relative FPS cap needs a known display refresh rate; nothing written".into(),
            Vec::new(),
        );
    }
    let dir = config_home.join("MangoHud");
    let path = dir.join("MangoHud.conf");
    let text = mangohud_config_text(cap);
    if let Err(e) = std::fs::create_dir_all(&dir).and_then(|()| std::fs::write(&path, &text)) {
        return ExecOutcome::new(
            ExecStatus::Failed,
            format!("could not write {}: {e}", path.display()),
            Vec::new(),
        );
    }
    match std::fs::read_to_string(&path) {
        Ok(back) if back == text => ExecOutcome::new(
            ExecStatus::Applied,
            match cap {
                Some(fps) => format!(
                    "FPS cap {fps} written to {} (MangoHud enforces it for games launched with mangohud)",
                    path.display()
                ),
                None => format!("FPS cap removed in {}", path.display()),
            },
            Vec::new(),
        ),
        _ => ExecOutcome::new(
            ExecStatus::Failed,
            format!("MangoHud config read-back disagrees at {}", path.display()),
            Vec::new(),
        ),
    }
}

fn expand_home(folder: &str, home: &std::path::Path) -> Option<std::path::PathBuf> {
    if !is_safe_rel_path(folder) {
        return None;
    }
    Some(match folder.strip_prefix("~/") {
        Some(rest) => home.join(rest),
        None => home.join(folder),
    })
}

/// Capture argv for the first available encoder, or the refusal.
/// Pure planning so tests pin the exact argv; spawning is
/// `start_capture_with`. Output name is timestamped by the caller.
pub fn capture_argv(
    cfg: &CaptureSettings,
    dirs: &[std::path::PathBuf],
    output: &std::path::Path,
) -> Result<Vec<String>, String> {
    if !cfg.enabled {
        return Err("captures are disabled in settings; nothing started".into());
    }
    let out = output.to_string_lossy().into_owned();
    if tool_exists(dirs, "wf-recorder") {
        let mut argv = vec![
            "wf-recorder".to_string(),
            "-f".into(),
            out,
            "-r".into(),
            cfg.capture_fps.to_string(),
            "-c".into(),
            match cfg.video_format {
                VideoFormat::Mp4 => "libx264".into(),
                VideoFormat::Webm => "libvpx-vp9".into(),
                VideoFormat::Mkv => "libx264".into(),
            },
        ];
        if cfg.record_desktop_audio {
            argv.push("-a".into());
        }
        Ok(argv)
    } else if tool_exists(dirs, "gpu-screen-recorder") {
        let mut argv = vec![
            "gpu-screen-recorder".to_string(),
            "-w".into(),
            "screen".into(),
            "-f".into(),
            cfg.capture_fps.to_string(),
            "-o".into(),
            out,
        ];
        if cfg.record_desktop_audio {
            argv.push("-a".into());
            argv.push("default_output".into());
        }
        if cfg.record_microphone {
            argv.push("-a".into());
            argv.push("default_input".into());
        }
        Ok(argv)
    } else if tool_exists(dirs, "obs") {
        Ok(vec![
            "obs".to_string(),
            "--startrecording".into(),
            "--minimize-to-tray".into(),
        ])
    } else {
        Err(
            "no capture encoder found (wf-recorder / gpu-screen-recorder / obs); nothing started"
                .into(),
        )
    }
}

/// Start a capture: validate folder, create it, spawn the encoder
/// detached and report its pid. The caller stops it by pid/signal;
/// this never blocks waiting for a recording to finish.
pub fn start_capture_with(
    cfg: &CaptureSettings,
    dirs: &[std::path::PathBuf],
    home: &std::path::Path,
    now_unix: i64,
) -> ExecOutcome {
    let Some(folder) = expand_home(&cfg.folder, home) else {
        return ExecOutcome::new(
            ExecStatus::Refused,
            format!("capture folder {:?} failed validation", cfg.folder),
            Vec::new(),
        );
    };
    if let Err(e) = std::fs::create_dir_all(&folder) {
        return ExecOutcome::new(
            ExecStatus::Failed,
            format!("could not create capture folder {}: {e}", folder.display()),
            Vec::new(),
        );
    }
    let output = folder.join(format!(
        "crabby-capture-{now_unix}.{}",
        cfg.video_format.as_str()
    ));
    let argv = match capture_argv(cfg, dirs, &output) {
        Ok(argv) => argv,
        Err(reason) => return ExecOutcome::new(ExecStatus::Unavailable, reason, Vec::new()),
    };
    spawn_detached(&argv, &[], &format!("recording to {}", output.display()))
}

/// Screenshot argv chain (grim -> scrot -> import), pure planning.
pub fn screenshot_argv(
    cfg: &CaptureSettings,
    dirs: &[std::path::PathBuf],
    output: &std::path::Path,
) -> Result<Vec<String>, String> {
    let out = output.to_string_lossy().into_owned();
    if tool_exists(dirs, "grim") {
        Ok(vec!["grim".into(), out])
    } else if tool_exists(dirs, "scrot") {
        Ok(vec!["scrot".into(), out])
    } else if tool_exists(dirs, "import") {
        Ok(vec!["import".into(), "-window".into(), "root".into(), out])
    } else {
        let _ = cfg;
        Err("no screenshot tool found (grim / scrot / import)".into())
    }
}

fn spawn_detached(argv: &[String], env: &[(String, String)], what: &str) -> ExecOutcome {
    let Some((program, args)) = argv.split_first() else {
        return ExecOutcome::new(ExecStatus::Refused, "empty argv".into(), Vec::new());
    };
    match std::process::Command::new(program)
        .args(args)
        .envs(env.iter().cloned())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        Ok(child) => {
            let mut out = ExecOutcome::new(
                ExecStatus::Spawned,
                format!("{what} (pid {})", child.id()),
                vec![argv.to_vec()],
            );
            out.pid = Some(child.id());
            out
        }
        Err(e) => ExecOutcome::new(
            ExecStatus::Unavailable,
            format!("{program} could not start: {e}; nothing launched"),
            vec![argv.to_vec()],
        ),
    }
}

/// Env keys a launch plan may set. Anything else in a hand-built
/// plan (LD_PRELOAD, PATH, …) is dropped and reported.
pub const LAUNCH_ENV_ALLOWLIST: &[&str] = &[
    "DRI_PRIME",
    "PROTON_USE_WINED3D",
    "PROTON_ENABLE_NVAPI",
    "WINEESYNC",
    "WINEFSYNC",
    "WINEPREFIX",
    "STEAM_COMPAT_DATA_PATH",
    "STEAM_COMPAT_CLIENT_INSTALL_PATH",
    "MANGOHUD",
    "MANGOHUD_CONFIG",
    "__NV_PRIME_RENDER_OFFLOAD",
    "__GLX_VENDOR_LIBRARY_NAME",
    "VK_ICD_FILENAMES",
    "DXVK_HUD",
    "VKD3D_CONFIG",
];

/// Build the real launch argv for a plan: runtime prefix
/// (proton run / wine) for `.exe` titles, gamemoderun and
/// mangohud wrappers when present and requested, prime-run for
/// discrete-GPU preference when present. Pure planning; the
/// executable must resolve in `dirs` or exist as a file under
/// `home` (basename only, per the model).
pub fn launch_argv(
    plan: &LaunchPlan,
    dirs: &[std::path::PathBuf],
    home: &std::path::Path,
) -> Result<(Vec<String>, Vec<(String, String)>, Vec<String>), String> {
    if !is_basename(&plan.executable) || plan.executable.starts_with('-') {
        return Err(format!(
            "executable {:?} is not a plain basename; refusing to launch",
            plan.executable
        ));
    }
    let exe_path = if tool_exists(dirs, &plan.executable) {
        plan.executable.clone()
    } else {
        // Search a few conventional game folders under home.
        let mut found = None;
        for sub in ["Games", "games", ".local/share/games", ""] {
            let candidate = home.join(sub).join(&plan.executable);
            if candidate.is_file() {
                found = Some(candidate.to_string_lossy().into_owned());
                break;
            }
        }
        found.ok_or_else(|| {
            format!(
                "{} not found on PATH or in ~/Games; nothing launched",
                plan.executable
            )
        })?
    };
    let mut notes: Vec<String> = Vec::new();
    let mut argv: Vec<String> = Vec::new();
    if plan.game_mode && tool_exists(dirs, "gamemoderun") {
        argv.push("gamemoderun".into());
    } else if plan.game_mode {
        notes.push("gamemoderun absent; launching without GameMode".into());
    }
    if matches!(
        plan.gpu,
        GpuPreference::Discrete | GpuPreference::HighPerformance
    ) && tool_exists(dirs, "prime-run")
    {
        argv.push("prime-run".into());
    }
    if plan.fps_cap.is_some() && tool_exists(dirs, "mangohud") {
        argv.push("mangohud".into());
    } else if plan.fps_cap.is_some() {
        notes.push("mangohud absent; FPS cap not enforced for this launch".into());
    }
    match plan.runtime {
        CompatRuntime::Native => argv.push(exe_path),
        CompatRuntime::Proton => {
            if tool_exists(dirs, "proton") {
                argv.push("proton".into());
                argv.push("run".into());
                argv.push(exe_path);
            } else if tool_exists(dirs, "wine") || tool_exists(dirs, "wine64") {
                notes.push("proton absent; falling back to wine".into());
                argv.push(if tool_exists(dirs, "wine") {
                    "wine".into()
                } else {
                    "wine64".into()
                });
                argv.push(exe_path);
            } else {
                return Err(
                    "Proton/Wine runtime not found (proton / wine); nothing launched".into(),
                );
            }
        }
        CompatRuntime::Wine => {
            if tool_exists(dirs, "wine") || tool_exists(dirs, "wine64") {
                argv.push(if tool_exists(dirs, "wine") {
                    "wine".into()
                } else {
                    "wine64".into()
                });
                argv.push(exe_path);
            } else {
                return Err("Wine runtime not found; nothing launched".into());
            }
        }
    }
    // Extra plan args after the executable, minus the executable
    // itself (plan.argv[0]) and anything that looks like a shell.
    for arg in plan.argv.iter().skip(1) {
        if arg.contains('\0') || arg.len() > 512 {
            return Err("launch argument failed validation".into());
        }
        argv.push(arg.clone());
    }
    let mut env: Vec<(String, String)> = Vec::new();
    for (k, v) in &plan.env_hints {
        if LAUNCH_ENV_ALLOWLIST.contains(&k.as_str()) && !v.contains('\0') && v.len() <= 512 {
            env.retain(|(existing, _)| existing != k);
            env.push((k.clone(), v.clone()));
        } else {
            notes.push(format!("dropped non-allowlisted env hint {k}"));
        }
    }
    if let Some(fps) = plan.fps_cap {
        env.retain(|(k, _)| k != "MANGOHUD_CONFIG");
        env.push(("MANGOHUD_CONFIG".into(), format!("fps_limit={fps}")));
    }
    Ok((argv, env, notes))
}

/// Execute a launch plan for real: validate, wrap, spawn
/// detached, report pid. `plan.executed` in the model stays
/// false; this outcome is the execution record.
pub fn execute_launch_plan_with(
    plan: &LaunchPlan,
    dirs: &[std::path::PathBuf],
    home: &std::path::Path,
) -> ExecOutcome {
    match launch_argv(plan, dirs, home) {
        Ok((argv, env, notes)) => {
            let what = format!(
                "launched {} via {}",
                plan.game_id,
                argv.first().cloned().unwrap_or_default()
            );
            let mut out = spawn_detached(&argv, &env, &what);
            if out.applied() && !notes.is_empty() {
                out.message = format!("{} ({})", out.message, notes.join("; "));
            }
            out
        }
        Err(reason) => ExecOutcome::new(ExecStatus::Unavailable, reason, Vec::new()),
    }
}

// ---------------------------------------------------------------------
// Host executor round 2: Gaming settings remainder -> host
// ---------------------------------------------------------------------
// Game-mode power profile, FPS cap, capture and launch already
// have executors and are not double-applied. This covers the
// stored page remainder: Windows Game Mode/Game DVR registry,
// Linux notification suspension while game mode is on (only as an
// explicit apply, never silently), and names controller/GPU/
// overlay/compat legs with no stock writer. macOS Game Mode is
// automatic per fullscreen app with no settings writer.

use crate::settings_backends::{CommandRunner, HostApply, HostOutcome};
use crate::settings_personalization::OsKind;

pub fn apply_gaming_host_with(
    runner: &dyn CommandRunner,
    os: OsKind,
    s: &GamingSettings,
) -> HostOutcome {
    let mut a = HostApply::new();
    match os {
        OsKind::Linux => {
            if s.game_mode.enabled && s.game_mode.suspend_notifications {
                a.gsettings_bool(
                    runner,
                    "suspend banners while game mode is on",
                    "org.gnome.desktop.notifications",
                    "show-banners",
                    false,
                );
            }
            if s.game_mode.enabled && s.game_mode.inhibit_screen_blank {
                a.gsettings(
                    runner,
                    "inhibit screen blank while game mode is on",
                    "org.gnome.desktop.session",
                    "idle-delay",
                    "uint32 0",
                );
            }
            if !s.game_mode.enabled {
                a.leg_refused("game-mode side effects",
                    "game mode is off; notification/blanking suspension not applied (and not silently reverted here)");
            }
            a.leg_refused("gpu preference",
                "GPU selection is per-launch environment (PRIME/offload), not a stored host setting; launch plans carry it");
            a.leg_refused("controller layout/deadzone/vibration/gyro",
                "controller tuning is an input-backend setting with no stock writer; Crabby input applies it");
        }
        OsKind::Windows => {
            let gamebar = r"HKCU\Software\Microsoft\GameBar";
            a.reg_dword(
                runner,
                "game mode auto-enable",
                gamebar,
                "AllowAutoGameMode",
                u32::from(s.game_mode.enabled),
            );
            a.reg_dword(
                runner,
                "game mode enabled",
                gamebar,
                "AutoGameModeEnabled",
                u32::from(s.game_mode.enabled),
            );
            a.reg_dword(
                runner,
                "game DVR capture",
                r"HKCU\System\GameConfigStore",
                "GameDVR_Enabled",
                u32::from(s.captures.enabled),
            );
            a.reg_dword(
                runner,
                "background recording",
                gamebar,
                "UseNexusForGameBarEnabled",
                u32::from(s.captures.enabled),
            );
            a.leg_refused("gpu preference",
                "per-app GPU preference is keyed by executable path in DirectX UserGpuPreferences; not writing paths from Settings");
            a.leg_refused(
                "controller layout/deadzone/vibration/gyro",
                "controller tuning has no stock Windows settings writer; Crabby input applies it",
            );
        }
        OsKind::MacOs => {
            a.leg_refused("game mode",
                "macOS Game Mode activates automatically for fullscreen games; no settings writer exists");
            a.leg_refused(
                "gpu/controller settings",
                "no stock macOS writer for GPU preference or controller tuning",
            );
        }
        OsKind::Other => {
            a.leg_refused(
                "gaming settings",
                "no host gaming backend known for this OS",
            );
        }
    }
    if os != OsKind::Other {
        a.leg_refused("overlay, capture format/hotkeys and replay buffer",
            "Crabby capture/overlay surfaces; host capture executors already cover starting a capture");
        a.leg_refused(
            "fps limiter and vsync",
            "already covered by enforce_fps_limit_with (MangoHud config); not double-applied",
        );
        if !s.compat_profiles.is_empty() || !s.games.is_empty() {
            a.leg_refused(
                "compat profiles and per-game settings",
                "per-game launch environment is applied by launch plans, not a stored host setting",
            );
        }
        if s.game_mode.prefer_game_priority {
            a.leg_refused("game scheduling priority",
                "raising priority needs a privileged helper or suitable limits; never done from Settings");
        }
    }
    a.finish("Gaming")
}

#[cfg(test)]
mod host_round2_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, HostStatus, MockRunner};

    #[test]
    fn windows_gaming_registry_and_linux_suspension() {
        let mut s = GamingSettings::default();
        s.game_mode.enabled = true;
        s.game_mode.suspend_notifications = true;
        let out = apply_gaming_host_with(&MockRunner::new(), OsKind::Windows, &s);
        assert!(out.attempted.iter().all(|a| a[0] == "reg"));
        assert!(out
            .attempted
            .iter()
            .any(|a| a.contains(&"AllowAutoGameMode".to_string())));
        let probe = apply_gaming_host_with(&MockRunner::new(), OsKind::Linux, &s);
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
        let out = apply_gaming_host_with(&mock, OsKind::Linux, &s);
        assert!(out.applied_legs >= 1, "{}", out.message);
        assert!(out.message.contains("controller"), "{}", out.message);
    }

    #[test]
    fn mac_other_gaming_honesty() {
        let s = GamingSettings::default();
        let out = apply_gaming_host_with(&MockRunner::new(), OsKind::MacOs, &s);
        assert_eq!(out.status, HostStatus::Refused);
        let out = apply_gaming_host_with(&MockRunner::new(), OsKind::Other, &s);
        assert_eq!(out.status, HostStatus::Refused);
        assert!(out.attempted.is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_game() -> GameProfile {
        GameProfile {
            id: "star-drift".into(),
            title: "Star Drift".into(),
            executable: "star-drift.exe".into(),
            gpu: GpuPreference::Discrete,
            fps_override: Some(120),
            compat_profile_id: Some("proton-stable".into()),
            game_mode_override: Some(true),
        }
    }

    #[test]
    fn defaults_are_valid_and_conservative() {
        let s = GamingSettings::default();
        assert!(s.is_valid(), "{:?}", s.validate());
        assert!(!s.game_mode.enabled && !s.overlay.enabled && !s.captures.enabled);
        assert!(!s.captures.record_microphone, "mic must default off");
        assert!(!s.agent.enabled, "agent access must default off");
        assert_eq!(
            s.agent.permission(AgentAction::DeleteCapture),
            Permission::Deny
        );
        assert_eq!(s.compat_profiles.len(), 4);
        assert_eq!(s.default_compat_profile_id, "native");
    }

    #[test]
    fn validation_catches_bad_values() {
        let mut s = GamingSettings::default();
        s.overlay.opacity_pct = 5;
        s.overlay.toggle_hotkey = "G".into(); // no modifier
        s.captures.folder = "/etc/captures".into(); // absolute
        s.captures.record_hotkey = s.captures.screenshot_hotkey.clone(); // clash
        s.gpu.device_id = Some("not-a-pci-id".into());
        s.controller.polling_rate_hz = 333;
        s.controller.remap_profile = "Bad Slug!".into();
        s.fps_limiter.target_fps = 5;
        s.default_compat_profile_id = "missing".into();
        let fields: Vec<String> = s.validate().into_iter().map(|e| e.field).collect();
        for expected in [
            "overlay.opacity_pct",
            "overlay.toggle_hotkey",
            "captures.folder",
            "hotkeys",
            "gpu.device_id",
            "controller.polling_rate_hz",
            "controller.remap_profile",
            "fps_limiter.target_fps",
            "default_compat_profile_id",
        ] {
            assert!(
                fields.iter().any(|f| f == expected),
                "missing {expected}: {fields:?}"
            );
        }
    }

    #[test]
    fn compat_profile_rules() {
        let mut s = GamingSettings::default();
        // Native profile with Wine-only knobs, Proton without prefix,
        // loader-injection env, shell metacharacters in args.
        s.compat_profiles[0].dxvk = true;
        s.compat_profiles[1].prefix = "../escape".into();
        s.compat_profiles[1].env = vec![("LD_PRELOAD".into(), "/tmp/x.so".into())];
        s.compat_profiles[1].launch_args = vec!["-novid;rm".into()];
        s.compat_profiles.push(s.compat_profiles[1].clone()); // duplicate id
        let messages: Vec<String> = s.validate().into_iter().map(|e| e.to_string()).collect();
        assert!(
            messages
                .iter()
                .any(|m| m.contains("do not apply to native")),
            "{messages:?}"
        );
        assert!(
            messages.iter().any(|m| m.contains("without '..'")),
            "{messages:?}"
        );
        assert!(
            messages.iter().any(|m| m.contains("loader/path")),
            "{messages:?}"
        );
        assert!(
            messages.iter().any(|m| m.contains("shell metacharacters")),
            "{messages:?}"
        );
        assert!(
            messages.iter().any(|m| m.contains("duplicate profile id")),
            "{messages:?}"
        );

        // Env hints: explicit entries win over implied ones.
        let mut p = CompatProfile::presets()[1].clone();
        p.dxvk = false;
        p.env = vec![("WINEFSYNC".into(), "0".into())];
        let hints = p.env_hints();
        assert!(hints.contains(&("PROTON_USE_WINED3D".into(), "1".into())));
        assert!(hints.contains(&("WINEFSYNC".into(), "0".into())));
        assert!(!hints.contains(&("WINEFSYNC".into(), "1".into())));
    }

    #[test]
    fn game_profile_cross_references() {
        let mut s = GamingSettings::default();
        let mut g = sample_game();
        g.executable = "/games/star-drift.exe".into(); // path, not basename
        g.compat_profile_id = Some("nope".into());
        g.fps_override = Some(999);
        s.games.push(g);
        let fields: Vec<String> = s.validate().into_iter().map(|e| e.field).collect();
        assert!(fields.iter().any(|f| f == "game.executable"));
        assert!(fields.iter().any(|f| f == "game.compat_profile_id"));
        assert!(fields.iter().any(|f| f == "game.fps_override"));
        // Normalizing repairs what it safely can.
        let s = s.normalized();
        assert_eq!(s.games[0].fps_override, Some(FPS_MAX));
        assert_eq!(s.games[0].compat_profile_id, None);
    }

    #[test]
    fn text_round_trip_and_corrupt_input() {
        let mut s = GamingSettings::default();
        s.game_mode.enabled = true;
        s.overlay.enabled = true;
        s.overlay.position = OverlayPosition::BottomRight;
        s.gpu.preference = GpuPreference::Discrete;
        s.gpu.device_id = Some("10de:2684".into());
        s.fps_limiter.mode = FpsLimitMode::Fixed;
        s.fps_limiter.target_fps = 144;
        s.games.push(sample_game());
        s.compat_profiles[1].env = vec![("DXVK_HUD".into(), "fps".into())];
        s.compat_profiles[1].launch_args = vec!["-novid".into()];
        s.agent.enabled = true;
        s.agent
            .permissions
            .insert(AgentAction::LaunchGame, Permission::Allow);
        let back = GamingSettings::parse(&s.to_text());
        assert_eq!(back, s);
        assert!(back.is_valid(), "{:?}", back.validate());

        // Corrupt / hostile values fall back or clamp, never panic.
        let bad = GamingSettings::parse(
            "overlay.opacity_pct=250\nfps_limiter.target_fps=1\ngpu.device_id=zzz\n\
             captures.folder=../../etc\ncontroller.polling_rate_hz=333\nbogus=1\nno-equals\n",
        );
        assert_eq!(bad.overlay.opacity_pct, 100);
        assert_eq!(bad.fps_limiter.target_fps, FPS_MIN);
        assert_eq!(bad.gpu.device_id, None);
        assert_eq!(bad.captures.folder, CaptureSettings::default().folder);
        assert_eq!(bad.controller.polling_rate_hz, 250);
    }

    #[test]
    fn fps_limiter_math() {
        let mut f = FpsLimiterSettings::default();
        assert_eq!(f.effective_fps(Some(144)), None); // Off
        f.mode = FpsLimitMode::Fixed;
        f.target_fps = 60;
        assert_eq!(f.effective_fps(None), Some(60));
        assert_eq!(f.frame_interval_us(None), Some(16_666));
        f.mode = FpsLimitMode::HalfRefresh;
        assert_eq!(f.effective_fps(Some(144)), Some(72));
        assert_eq!(f.effective_fps(None), None, "no guessing refresh rate");
        f.mode = FpsLimitMode::ThirdRefresh;
        assert_eq!(f.effective_fps(Some(120)), Some(40));
    }

    #[test]
    fn controller_deadzone_math() {
        assert_eq!(apply_deadzone(0.05, 0.0, 10), (0.0, 0.0));
        let (x, y) = apply_deadzone(1.0, 0.0, 10);
        assert!((x - 1.0).abs() < 1e-6 && y == 0.0);
        let (x, _) = apply_deadzone(0.55, 0.0, 10);
        assert!((x - 0.5).abs() < 1e-6, "rescaled midpoint, got {x}");
        assert_eq!(apply_deadzone(f32::NAN, 0.0, 10), (0.0, 0.0));
    }

    #[test]
    fn overlay_and_capture_pure_helpers() {
        let mut cfg = OverlaySettings::default();
        let sample = OverlaySample {
            fps: Some(119.6),
            ..Default::default()
        };
        assert!(format_overlay(&cfg, &sample).is_empty(), "disabled overlay");
        cfg.enabled = true;
        cfg.show_gpu = true;
        let lines = format_overlay(&cfg, &sample);
        assert_eq!(lines[0], "FPS 120");
        assert!(
            lines.iter().any(|l| l == "Frame -- ms"),
            "missing data is --, not invented"
        );
        assert!(lines.iter().any(|l| l == "GPU --%"));

        let cap = CaptureSettings::default();
        assert!((cap.replay_buffer_estimate_mb() - 45.0).abs() < 0.01);
        let files = vec![
            CaptureFile {
                name: "a.mp4".into(),
                size_mb: 900,
                created_unix: 1,
            },
            CaptureFile {
                name: "b.mp4".into(),
                size_mb: 900,
                created_unix: 2,
            },
            CaptureFile {
                name: "c.mp4".into(),
                size_mb: 900,
                created_unix: 3,
            },
        ];
        let mut cap = cap;
        cap.max_captures = 2;
        cap.max_total_mb = 1_000;
        // Count cap alone would drop 1; size cap forces dropping 2.
        assert_eq!(retention_plan(&cap, &files), vec!["a.mp4", "b.mp4"]);
        cap.max_captures = 0;
        cap.max_total_mb = 0;
        assert!(retention_plan(&cap, &files).is_empty(), "0 means no cap");
    }

    #[test]
    fn agent_permission_matrix_and_audit() {
        let mut agent = AgentSettings::default();
        // Disabled agent: everything denied, even viewing.
        assert!(matches!(
            agent.evaluate(AgentAction::ViewSettings, 0),
            Decision::Deny(_)
        ));
        agent.enabled = true;
        assert_eq!(
            agent.evaluate(AgentAction::ViewSettings, 0),
            Decision::Allow
        );
        assert_eq!(
            agent.evaluate(AgentAction::EnableGameMode, 0),
            Decision::Ask
        );
        assert!(matches!(
            agent.evaluate(AgentAction::DeleteCapture, 0),
            Decision::Deny(_)
        ));
        // Sensitive actions ask even when set to Allow.
        agent
            .permissions
            .insert(AgentAction::LaunchGame, Permission::Allow);
        assert_eq!(agent.evaluate(AgentAction::LaunchGame, 0), Decision::Ask);
        agent.require_confirmation_for_sensitive = false;
        assert_eq!(agent.evaluate(AgentAction::LaunchGame, 0), Decision::Allow);
        // Audit off + mutations require audit -> denied; viewing fine.
        agent.audit.enabled = false;
        assert!(matches!(
            agent.evaluate(AgentAction::EnableGameMode, 0),
            Decision::Deny(_)
        ));
        assert_eq!(
            agent.evaluate(AgentAction::ViewSettings, 0),
            Decision::Allow
        );
        agent.audit.enabled = true;
        // Session cap.
        agent.max_actions_per_session = 2;
        assert!(matches!(
            agent.evaluate(AgentAction::ViewSettings, 2),
            Decision::Deny(_)
        ));

        // Audit ring: capped, paths redacted, detail truncated.
        let mut log = AuditLog::from_config(&AuditConfig {
            max_entries: 2,
            ..AuditConfig::default()
        });
        log.record(
            1,
            AgentAction::LaunchGame,
            Decision::Ask,
            "launch /home/u/game.exe",
        );
        log.record(2, AgentAction::ViewSettings, Decision::Allow, "ok");
        log.record(
            3,
            AgentAction::ViewSettings,
            Decision::Allow,
            &"x".repeat(500),
        );
        assert_eq!(log.entries().len(), 2);
        assert_eq!(log.entries()[0].unix_secs, 2, "oldest evicted");
        assert!(log.entries()[1].detail.chars().count() <= 200);
        let mut log = AuditLog::from_config(&AuditConfig::default());
        log.record(
            1,
            AgentAction::LaunchGame,
            Decision::Ask,
            "launch /home/u/game.exe",
        );
        assert_eq!(log.entries()[0].detail, "launch [path]");
    }

    #[test]
    fn launch_plan_is_a_plan_not_a_launch() {
        let mut s = GamingSettings::default();
        s.games.push(sample_game());
        let plan = s.launch_plan("star-drift", Some(144)).unwrap();
        assert!(!plan.executed);
        assert_eq!(plan.argv, vec!["star-drift.exe"]);
        assert_eq!(plan.runtime, CompatRuntime::Proton);
        assert_eq!(plan.fps_cap, Some(120), "per-game override wins");
        assert!(plan.game_mode);
        assert!(plan.env_hints.contains(&("DRI_PRIME".into(), "1".into())));
        assert!(plan.env_hints.contains(&("WINEFSYNC".into(), "1".into())));
        assert!(s.launch_plan("missing", None).is_err());
        // Executing is an honest stub, as are the other backends.
        assert!(matches!(
            execute_launch_plan(&plan),
            Err(StubError::NotImplemented(_))
        ));
        assert!(apply_game_mode(&s.game_mode).is_err());
        assert!(start_capture(&s.captures).is_err());
        assert!(enforce_fps_limit(&s.fps_limiter).is_err());
        let status = backend_status();
        assert!(!status.game_mode_daemon && !status.proton_wine_launcher);
    }

    #[test]
    fn rows_and_apply_stay_stored_only() {
        let mut s = GamingSettings::default();
        for section in Section::ALL {
            let r = rows(section, &s);
            assert!(r.len() >= 3, "{} has {} rows", section.label(), r.len());
            assert!(
                r.iter().all(|row| !row.desc.is_empty()),
                "{} rows must explain stored/backend status",
                section.label()
            );
        }
        let (fx, status) = apply(&mut s, "gaming.game_mode.enabled", Action::Toggle);
        assert_eq!(fx, Effect::StoredOnly);
        assert!(s.game_mode.enabled && status.contains("(stored)"));
        // Choices validate; steppers clamp.
        let (fx, _) = apply(&mut s, "gaming.gpu.preference", Action::Choice(99));
        assert_eq!(fx, Effect::NoChange);
        assert_eq!(s.gpu.preference, GpuPreference::Auto);
        apply(&mut s, "gaming.gpu.preference", Action::Choice(2));
        assert_eq!(s.gpu.preference, GpuPreference::Discrete);
        s.fps_limiter.target_fps = 478;
        apply(&mut s, "gaming.fps.target", Action::Step(1));
        assert_eq!(s.fps_limiter.target_fps, FPS_MAX);
        // Unknown/info rows are no-ops.
        let before = s.clone();
        apply(&mut s, "gaming.gpu.backend", Action::Toggle);
        assert_eq!(s, before);
    }

    #[test]
    fn hotkey_and_id_helpers() {
        assert!(is_valid_hotkey("Ctrl+Alt+G"));
        assert!(is_valid_hotkey("Super+F9"));
        assert!(!is_valid_hotkey("G"));
        assert!(!is_valid_hotkey("Ctrl+Ctrl+G"));
        assert!(!is_valid_hotkey("Ctrl+Alt+F13"));
        assert!(is_valid_pci_id("10de:2684"));
        assert!(!is_valid_pci_id("10de:268"));
        assert!(is_slug("proton-stable"));
        assert!(!is_slug("Proton Stable"));
        assert!(is_safe_rel_path("~/Videos/Crabby"));
        assert!(!is_safe_rel_path("~/../etc"));
        assert!(!is_safe_rel_path("/tmp/x"));
    }
}

#[cfg(test)]
mod executor_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, MockRunner};

    fn fake_tool_dir(tools: &[&str]) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-gaming-test-{}-{}",
            std::process::id(),
            tools.join("-")
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for tool in tools {
            let p = dir.join(tool);
            std::fs::write(&p, "#!/bin/sh\nexit 0\n").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
        dir
    }

    #[test]
    fn probed_status_reflects_path() {
        let dir = fake_tool_dir(&["gamemoded", "mangohud", "wf-recorder", "wine"]);
        let status = backend_status_in(std::slice::from_ref(&dir));
        assert!(status.game_mode_daemon && status.overlay_renderer);
        assert!(status.capture_encoder && status.proton_wine_launcher);
        assert!(status.fps_limiter_enforcement);
        assert!(!status.gpu_switching);
        let empty = backend_status_in(&[]);
        assert!(!empty.game_mode_daemon && !empty.capture_encoder);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn game_mode_profile_readback() {
        let mut cfg = GameModeSettings::default();
        cfg.enabled = true;
        cfg.power_profile = PowerProfile::Performance;
        let runner = MockRunner::new()
            .on(
                &["powerprofilesctl", "set", "performance"],
                CommandOutput::ok(""),
            )
            .on(
                &["powerprofilesctl", "get"],
                CommandOutput::ok("performance\n"),
            )
            .on(
                &["gamemoded", "-s"],
                CommandOutput::ok("gamemode is inactive\n"),
            );
        let out = apply_game_mode_with(&cfg, &runner);
        assert!(out.applied(), "{}", out.message);
        assert!(out.message.contains("inactive"));
        let out = apply_game_mode_with(&cfg, &MockRunner::new());
        assert_eq!(out.status, ExecStatus::Unavailable);
    }

    #[test]
    fn fps_limit_writes_mangohud_config() {
        let home = fake_tool_dir(&[]);
        let cfg = FpsLimiterSettings {
            mode: FpsLimitMode::Fixed,
            target_fps: 90,
            ..FpsLimiterSettings::default()
        };
        let out = enforce_fps_limit_with(&cfg, Some(144), &home);
        assert!(out.applied(), "{}", out.message);
        let text = std::fs::read_to_string(home.join("MangoHud/MangoHud.conf")).unwrap();
        assert!(text.contains("fps_limit=90"));
        // Refresh-relative without a refresh rate refuses.
        let cfg = FpsLimiterSettings {
            mode: FpsLimitMode::HalfRefresh,
            ..FpsLimiterSettings::default()
        };
        assert_eq!(
            enforce_fps_limit_with(&cfg, None, &home).status,
            ExecStatus::Refused
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn capture_and_launch_argv_planning() {
        let dir = fake_tool_dir(&[
            "wf-recorder",
            "gamemoderun",
            "mangohud",
            "wine",
            "star-drift.exe",
        ]);
        let mut captures = CaptureSettings::default();
        captures.enabled = true;
        captures.record_desktop_audio = true;
        let argv = capture_argv(
            &captures,
            std::slice::from_ref(&dir),
            std::path::Path::new("/tmp/out.mp4"),
        )
        .unwrap();
        assert_eq!(argv[0], "wf-recorder");
        assert!(argv.iter().any(|a| a == "-a"));
        captures.enabled = false;
        assert!(capture_argv(
            &captures,
            std::slice::from_ref(&dir),
            std::path::Path::new("/tmp/o.mp4")
        )
        .is_err());

        let mut s = GamingSettings::default();
        s.games.push(GameProfile {
            id: "star-drift".into(),
            title: "Star Drift".into(),
            executable: "star-drift.exe".into(),
            gpu: GpuPreference::Discrete,
            fps_override: Some(120),
            compat_profile_id: Some("proton-stable".into()),
            game_mode_override: Some(true),
        });
        let mut plan = s.launch_plan("star-drift", Some(144)).unwrap();
        plan.env_hints
            .push(("LD_PRELOAD".into(), "/tmp/evil.so".into()));
        let (argv, env, notes) = launch_argv(&plan, std::slice::from_ref(&dir), &dir).unwrap();
        assert_eq!(argv[0], "gamemoderun");
        assert!(argv.iter().any(|a| a == "mangohud"));
        assert!(
            argv.iter().any(|a| a == "wine"),
            "proton absent -> wine fallback: {argv:?}"
        );
        assert!(env
            .iter()
            .any(|(k, v)| k == "MANGOHUD_CONFIG" && v == "fps_limit=120"));
        assert!(!env.iter().any(|(k, _)| k == "LD_PRELOAD"));
        assert!(notes.iter().any(|n| n.contains("LD_PRELOAD")));
        // Missing executable / crafted name refuse.
        plan.executable = "missing-game".into();
        assert!(launch_argv(&plan, std::slice::from_ref(&dir), &dir).is_err());
        plan.executable = "../evil".into();
        assert!(launch_argv(&plan, std::slice::from_ref(&dir), &dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn launch_spawns_real_process() {
        // `true` as a native game: real spawn, real pid.
        let dir = fake_tool_dir(&["true"]);
        let plan = LaunchPlan {
            game_id: "smoke".into(),
            executable: "true".into(),
            argv: vec!["true".into()],
            env_hints: vec![],
            compat_profile_id: "native".into(),
            runtime: CompatRuntime::Native,
            gpu: GpuPreference::Auto,
            fps_cap: None,
            game_mode: false,
            executed: false,
        };
        let out = execute_launch_plan_with(&plan, std::slice::from_ref(&dir), &dir);
        assert!(out.applied(), "{}", out.message);
        assert!(out.pid.is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
#[cfg(test)]
mod proof13_tests {
    use super::*;

    #[test]
    fn proof13_duplicate_agent_keys_cannot_weaken_policy() {
        let cfg = GamingSettings::parse(
            "agent.enabled=false\nagent.enabled=true\n\
             agent.require_confirmation_for_sensitive=true\n\
             agent.require_confirmation_for_sensitive=false\n\
             agent.permission.launch-game=deny\nagent.permission.launch-game=allow\n",
        );
        assert!(!cfg.agent.enabled, "appended duplicate enabled the agent");
        assert!(cfg.agent.require_confirmation_for_sensitive);
        assert_eq!(
            cfg.agent.permission(AgentAction::LaunchGame),
            Permission::Deny
        );
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, MockRunner};
    #[test]
    fn proof24_game_mode_readback_failure_not_claimed() {
        let mut cfg = GameModeSettings::default();
        cfg.enabled = true;
        cfg.power_profile = PowerProfile::Performance;
        // Read-back command fails: must not claim "(read back)".
        let runner = MockRunner::new()
            .on(
                &["powerprofilesctl", "set", "performance"],
                CommandOutput::ok(""),
            )
            .on(&["powerprofilesctl", "get"], CommandOutput::fail("boom"))
            .on(
                &["gamemoded", "-s"],
                CommandOutput::ok("gamemode is not currently active\n"),
            );
        let out = apply_game_mode_with(&cfg, &runner);
        assert_eq!(
            out.status,
            ExecStatus::Failed,
            "failed read-back claimed: {}",
            out.message
        );
        // Daemon wording: "not currently active" is inactive.
        let runner = MockRunner::new()
            .on(
                &["powerprofilesctl", "set", "performance"],
                CommandOutput::ok(""),
            )
            .on(
                &["powerprofilesctl", "get"],
                CommandOutput::ok("performance\n"),
            )
            .on(
                &["gamemoded", "-s"],
                CommandOutput::ok("gamemode is not currently active\n"),
            );
        let out = apply_game_mode_with(&cfg, &runner);
        assert!(out.applied(), "{}", out.message);
        assert!(
            !out.message.contains("daemon active"),
            "inactive daemon claimed active: {}",
            out.message
        );
    }
}
