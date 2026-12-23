//! Accessibility settings model for Crabby Shell (pure `std`, no deps).
//!
//! This is a *model*, not a backend: it describes what the user asked
//! for across vision, hearing, mobility, and agent access, validates
//! a hand-edited / imported configuration as a whole (collecting every
//! problem instead of failing on the first), and provides the WCAG 2.x
//! contrast maths the settings UI needs to refuse illegible custom
//! colour pairs before they are applied. Applying these settings
//! (compositor magnifier, speech synthesis, input filtering, caption
//! rendering) belongs to the platform layer; nothing here touches the
//! OS, the filesystem, or the clock — callers pass `now_unix` in.
//!
//! Honesty rule, mirroring `settings.rs`: a field existing here does
//! not claim a backend applies it yet. Integration (wiring into
//! `lib.rs`, persistence keys, rendering rows) is deliberately left to
//! the integrator; this file compiles and tests standalone with
//! `rustc --test settings_accessibility.rs`.
//!
//! Security invariants for agent access (an AI/agent acting through
//! accessibility APIs on the user's behalf):
//! * Agent access is off by default and requires the audit log.
//! * High/critical-risk actions can never be silently `Allow`ed; they
//!   are capped at `Ask` even if a stale config says otherwise.
//! * An agent can never change its own permissions: that action is
//!   always denied to agents and a grant for it is a config error.
//! * Screen text / dictation content is redacted from audit entries
//!   by default, and allowing an agent to read it requires redaction.

use std::fmt;

// ---------------------------------------------------------------------
// WCAG contrast helper
// ---------------------------------------------------------------------

/// An sRGB colour. The only colour type the model needs; themes in
/// `crates/ui` have their own, and conversion is three field copies.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub struct Rgb {
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

impl Rgb {
    pub const BLACK: Rgb = Rgb { r: 0, g: 0, b: 0 };
    pub const WHITE: Rgb = Rgb {
        r: 255,
        g: 255,
        b: 255,
    };

    pub const fn new(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }

    /// Parse `#rgb`, `rgb`, `#rrggbb`, or `rrggbb` (case-insensitive).
    pub fn parse_hex(text: &str) -> Option<Rgb> {
        let hex = text.trim().strip_prefix('#').unwrap_or(text.trim());
        let digit = |c: u8| -> Option<u8> {
            match c {
                b'0'..=b'9' => Some(c - b'0'),
                b'a'..=b'f' => Some(c - b'a' + 10),
                b'A'..=b'F' => Some(c - b'A' + 10),
                _ => None,
            }
        };
        let bytes = hex.as_bytes();
        match bytes.len() {
            3 => Some(Rgb::new(
                digit(bytes[0])? * 17,
                digit(bytes[1])? * 17,
                digit(bytes[2])? * 17,
            )),
            6 => {
                let pair = |i: usize| Some(digit(bytes[i])? * 16 + digit(bytes[i + 1])?);
                Some(Rgb::new(pair(0)?, pair(2)?, pair(4)?))
            }
            _ => None,
        }
    }

    pub fn to_hex(self) -> String {
        format!("#{:02x}{:02x}{:02x}", self.r, self.g, self.b)
    }

    /// WCAG 2.x relative luminance in `0.0..=1.0`:
    /// linearise each sRGB channel, then weight 0.2126/0.7152/0.0722.
    pub fn relative_luminance(self) -> f32 {
        fn linear(channel: u8) -> f32 {
            let c = channel as f32 / 255.0;
            if c <= 0.04045 {
                c / 12.92
            } else {
                ((c + 0.055) / 1.055).powf(2.4)
            }
        }
        0.2126 * linear(self.r) + 0.7152 * linear(self.g) + 0.0722 * linear(self.b)
    }

    /// WCAG contrast ratio in `1.0..=21.0`. Symmetric in its operands.
    pub fn contrast_ratio(self, other: Rgb) -> f32 {
        let (a, b) = (self.relative_luminance(), other.relative_luminance());
        let (lighter, darker) = if a >= b { (a, b) } else { (b, a) };
        (lighter + 0.05) / (darker + 0.05)
    }

    pub fn meets(self, other: Rgb, level: WcagLevel, usage: TextUsage) -> bool {
        self.contrast_ratio(other) >= level.minimum_ratio(usage)
    }
}

impl fmt::Display for Rgb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WcagLevel {
    Aa,
    Aaa,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TextUsage {
    /// Body text.
    Normal,
    /// At least 18pt, or 14pt bold (see [`is_large_text`]).
    Large,
    /// Focus rings, control boundaries, icons (WCAG 1.4.11, AA only;
    /// AAA defines no stricter non-text ratio, so it reuses 3:1).
    NonText,
}

impl WcagLevel {
    pub fn minimum_ratio(self, usage: TextUsage) -> f32 {
        match (self, usage) {
            (WcagLevel::Aa, TextUsage::Normal) => 4.5,
            (WcagLevel::Aa, TextUsage::Large) => 3.0,
            (WcagLevel::Aa, TextUsage::NonText) => 3.0,
            (WcagLevel::Aaa, TextUsage::Normal) => 7.0,
            (WcagLevel::Aaa, TextUsage::Large) => 4.5,
            (WcagLevel::Aaa, TextUsage::NonText) => 3.0,
        }
    }
}

/// WCAG "large scale" text: 18pt regular or 14pt bold and up.
pub fn is_large_text(size_pt: f32, bold: bool) -> bool {
    size_pt >= 18.0 || (bold && size_pt >= 14.0)
}

/// Highest conformance a foreground/background pair reaches for a
/// usage, or `None` if it does not even clear AA.
pub fn contrast_rating(foreground: Rgb, background: Rgb, usage: TextUsage) -> Option<WcagLevel> {
    let ratio = foreground.contrast_ratio(background);
    if ratio >= WcagLevel::Aaa.minimum_ratio(usage) {
        Some(WcagLevel::Aaa)
    } else if ratio >= WcagLevel::Aa.minimum_ratio(usage) {
        Some(WcagLevel::Aa)
    } else {
        None
    }
}

// ---------------------------------------------------------------------
// Validation plumbing
// ---------------------------------------------------------------------

/// One configuration problem. `field` is the dotted config path the
/// integrator should highlight; `code` is stable for tests/i18n keys.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ValidationError {
    pub field: &'static str,
    pub code: &'static str,
    pub message: String,
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.field, self.message)
    }
}

impl std::error::Error for ValidationError {}

/// A configuration that is legal but probably not what the user meant
/// (feedback loops, double inversion, ...). Warnings never block save.
pub type ValidationWarning = ValidationError;

fn err(
    errors: &mut Vec<ValidationError>,
    field: &'static str,
    code: &'static str,
    message: String,
) {
    errors.push(ValidationError {
        field,
        code,
        message,
    });
}

fn check_range(
    errors: &mut Vec<ValidationError>,
    field: &'static str,
    value: i64,
    min: i64,
    max: i64,
) {
    if value < min || value > max {
        err(
            errors,
            field,
            "out_of_range",
            format!("must be between {min} and {max}, got {value}"),
        );
    }
}

/// Loose BCP-47 shape check: 2-3 letter primary subtag, then optional
/// `-` separated alphanumeric subtags of 2-8 chars (`en`, `en-US`,
/// `zh-Hant-TW`). Full registry validation is out of scope for std.
fn is_language_tag(tag: &str) -> bool {
    let mut parts = tag.split('-');
    let Some(primary) = parts.next() else {
        return false;
    };
    if !(2..=3).contains(&primary.len()) || !primary.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    parts.all(|p| (2..=8).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_alphanumeric()))
}

fn check_language(errors: &mut Vec<ValidationError>, field: &'static str, tag: &str) {
    if !is_language_tag(tag) {
        err(
            errors,
            field,
            "invalid_language",
            format!("{tag:?} is not a language tag like \"en\" or \"en-US\""),
        );
    }
}

fn check_contrast(
    errors: &mut Vec<ValidationError>,
    field: &'static str,
    foreground: Rgb,
    background: Rgb,
    minimum: f32,
    what: &str,
) {
    let ratio = foreground.contrast_ratio(background);
    if ratio < minimum {
        err(
            errors,
            field,
            "insufficient_contrast",
            format!(
                "{what} {foreground} on {background} is {ratio:.2}:1, below the {minimum:.1}:1 minimum"
            ),
        );
    }
}

// ---------------------------------------------------------------------
// Vision: contrast, text size, magnifier, narrator, colour filters
// ---------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum ContrastMode {
    #[default]
    Off,
    /// Built-in high-contrast palette; custom colours are ignored.
    High,
    /// User-picked foreground/background/link colours (validated).
    Custom,
}

impl ContrastMode {
    pub fn as_str(self) -> &'static str {
        match self {
            ContrastMode::Off => "off",
            ContrastMode::High => "high",
            ContrastMode::Custom => "custom",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "off" => Some(Self::Off),
            "high" => Some(Self::High),
            "custom" => Some(Self::Custom),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum MagnifierMode {
    #[default]
    FullScreen,
    Lens,
    Docked,
}

impl MagnifierMode {
    pub fn as_str(self) -> &'static str {
        match self {
            MagnifierMode::FullScreen => "full_screen",
            MagnifierMode::Lens => "lens",
            MagnifierMode::Docked => "docked",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "full_screen" | "fullscreen" => Some(Self::FullScreen),
            "lens" => Some(Self::Lens),
            "docked" => Some(Self::Docked),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MagnifierSettings {
    pub enabled: bool,
    /// 100 (=1x, no magnification) to 1600 (=16x), in 25-point steps.
    pub zoom_pct: u16,
    pub mode: MagnifierMode,
    /// Lens/docked viewport size as a percentage of the screen.
    pub lens_width_pct: u8,
    pub lens_height_pct: u8,
    pub follow_keyboard_focus: bool,
    pub follow_text_caret: bool,
    pub follow_mouse: bool,
    /// Smooth (bilinear) scaling instead of nearest-neighbour pixels.
    pub smooth_edges: bool,
}

impl Default for MagnifierSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            zoom_pct: 200,
            mode: MagnifierMode::FullScreen,
            lens_width_pct: 40,
            lens_height_pct: 30,
            follow_keyboard_focus: true,
            follow_text_caret: true,
            follow_mouse: true,
            smooth_edges: true,
        }
    }
}

impl MagnifierSettings {
    pub fn zoom_factor(&self) -> f32 {
        self.zoom_pct as f32 / 100.0
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum NarratorVerbosity {
    Low,
    #[default]
    Normal,
    High,
}

impl NarratorVerbosity {
    pub fn as_str(self) -> &'static str {
        match self {
            NarratorVerbosity::Low => "low",
            NarratorVerbosity::Normal => "normal",
            NarratorVerbosity::High => "high",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "low" => Some(Self::Low),
            "normal" => Some(Self::Normal),
            "high" => Some(Self::High),
            _ => None,
        }
    }
}

/// Screen-reader ("narrator") preferences. The speech engine and the
/// AT-SPI/UIA bridges live elsewhere; this is only the user config.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NarratorSettings {
    pub enabled: bool,
    pub start_at_sign_in: bool,
    /// Engine voice identifier; must be non-empty when enabled.
    pub voice_id: String,
    pub rate_wpm: u16,
    pub pitch_pct: u16,
    pub volume_pct: u8,
    pub verbosity: NarratorVerbosity,
    pub announce_punctuation: bool,
    pub read_hovered_text: bool,
    pub highlight_caret: bool,
}

impl Default for NarratorSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            start_at_sign_in: false,
            voice_id: "default".into(),
            rate_wpm: 180,
            pitch_pct: 100,
            volume_pct: 80,
            verbosity: NarratorVerbosity::Normal,
            announce_punctuation: false,
            read_hovered_text: false,
            highlight_caret: true,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum ColorFilterKind {
    #[default]
    Grayscale,
    Inverted,
    Protanopia,
    Deuteranopia,
    Tritanopia,
    Achromatopsia,
}

impl ColorFilterKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ColorFilterKind::Grayscale => "grayscale",
            ColorFilterKind::Inverted => "inverted",
            ColorFilterKind::Protanopia => "protanopia",
            ColorFilterKind::Deuteranopia => "deuteranopia",
            ColorFilterKind::Tritanopia => "tritanopia",
            ColorFilterKind::Achromatopsia => "achromatopsia",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "grayscale" | "greyscale" => Some(Self::Grayscale),
            "inverted" | "invert" => Some(Self::Inverted),
            "protanopia" => Some(Self::Protanopia),
            "deuteranopia" => Some(Self::Deuteranopia),
            "tritanopia" => Some(Self::Tritanopia),
            "achromatopsia" => Some(Self::Achromatopsia),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ColorFilterSettings {
    pub enabled: bool,
    pub kind: ColorFilterKind,
    /// Blend strength; an enabled filter at 0% would be a silent no-op.
    pub intensity_pct: u8,
}

impl Default for ColorFilterSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            kind: ColorFilterKind::Grayscale,
            intensity_pct: 100,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct VisionSettings {
    pub contrast_mode: ContrastMode,
    pub custom_foreground: Rgb,
    pub custom_background: Rgb,
    pub custom_link: Rgb,
    /// 80..=225 in 5-point steps (100 = system default size).
    pub text_scale_pct: u16,
    pub bold_text: bool,
    /// Line/letter spacing scale, 100..=200.
    pub text_spacing_pct: u16,
    pub cursor_size_px: u16,
    /// Keyboard focus ring thickness, 1..=8 px.
    pub focus_indicator_px: u8,
    pub reduce_motion: bool,
    pub reduce_transparency: bool,
    pub magnifier: MagnifierSettings,
    pub narrator: NarratorSettings,
    pub color_filter: ColorFilterSettings,
}

impl Default for VisionSettings {
    fn default() -> Self {
        Self {
            contrast_mode: ContrastMode::Off,
            custom_foreground: Rgb::BLACK,
            custom_background: Rgb::WHITE,
            // ~8.6:1 on white: custom defaults must pass their own rules.
            custom_link: Rgb::new(0x06, 0x45, 0xad),
            text_scale_pct: 100,
            bold_text: false,
            text_spacing_pct: 100,
            cursor_size_px: 24,
            focus_indicator_px: 2,
            reduce_motion: false,
            reduce_transparency: false,
            magnifier: MagnifierSettings::default(),
            narrator: NarratorSettings::default(),
            color_filter: ColorFilterSettings::default(),
        }
    }
}

// ---------------------------------------------------------------------
// Hearing: captions, mono audio, visual alerts
// ---------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum CaptionPosition {
    Top,
    #[default]
    Bottom,
}

impl CaptionPosition {
    pub fn as_str(self) -> &'static str {
        match self {
            CaptionPosition::Top => "top",
            CaptionPosition::Bottom => "bottom",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "top" => Some(Self::Top),
            "bottom" => Some(Self::Bottom),
            _ => None,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CaptionSettings {
    pub enabled: bool,
    /// Generate captions for audio that ships without them.
    pub live_captions: bool,
    pub language: String,
    pub font_scale_pct: u16,
    pub foreground: Rgb,
    pub background: Rgb,
    pub background_opacity_pct: u8,
    pub position: CaptionPosition,
    pub show_speaker_labels: bool,
    pub filter_profanity: bool,
}

impl Default for CaptionSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            live_captions: false,
            language: "en".into(),
            font_scale_pct: 100,
            foreground: Rgb::WHITE,
            background: Rgb::BLACK,
            background_opacity_pct: 85,
            position: CaptionPosition::Bottom,
            show_speaker_labels: true,
            filter_profanity: false,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct HearingSettings {
    pub captions: CaptionSettings,
    /// Down-mix stereo to mono so nothing is lost on one side.
    pub mono_audio: bool,
    /// -100 (full left) ..= 100 (full right). Meaningless under mono.
    pub audio_balance_pct: i16,
    /// Show a banner/icon for sounds (alerts, notifications).
    pub visual_alerts: bool,
    /// Also flash the screen border. Off by default: photosensitivity.
    pub flash_for_alerts: bool,
}

// ---------------------------------------------------------------------
// Mobility: sticky/filter/mouse keys, voice control, dwell click
// ---------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StickyKeysSettings {
    pub enabled: bool,
    /// Double-press a modifier to lock it until pressed again.
    pub lock_modifier_on_double_press: bool,
    pub beep_on_modifier: bool,
    /// Five Shift presses toggles sticky keys (the classic shortcut).
    pub shortcut_enabled: bool,
}

impl Default for StickyKeysSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            lock_modifier_on_double_press: true,
            beep_on_modifier: false,
            shortcut_enabled: true,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FilterKeysSettings {
    pub enabled: bool,
    /// Hold a key this long before it registers (slow keys); 0 = off.
    pub slow_keys_delay_ms: u32,
    /// Ignore a repeat of the same key within this window; 0 = off.
    pub bounce_keys_delay_ms: u32,
    /// Delay before a held key starts repeating; 0 = system default.
    pub repeat_delay_ms: u32,
    /// Repeats per second once repeating; 0 = no auto-repeat.
    pub repeat_rate_per_sec: u16,
}

impl Default for FilterKeysSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            slow_keys_delay_ms: 0,
            bounce_keys_delay_ms: 0,
            repeat_delay_ms: 0,
            repeat_rate_per_sec: 0,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MouseKeysSettings {
    pub enabled: bool,
    pub max_speed_px_per_sec: u32,
    /// Time to accelerate from rest to max speed.
    pub acceleration_ms: u32,
    /// Hold Ctrl to speed up / Shift to slow down while moving.
    pub ctrl_shift_adjusts_speed: bool,
}

impl Default for MouseKeysSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            max_speed_px_per_sec: 600,
            acceleration_ms: 1000,
            ctrl_shift_adjusts_speed: true,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct VoiceControlSettings {
    pub enabled: bool,
    pub language: String,
    pub require_wake_phrase: bool,
    pub wake_phrase: String,
    /// Permit spoken commands that delete/send/shut down at all.
    pub allow_destructive_commands: bool,
    /// ...and require a spoken/visual confirmation for each one.
    pub confirm_destructive_commands: bool,
    pub show_command_overlay: bool,
}

impl Default for VoiceControlSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            language: "en".into(),
            require_wake_phrase: false,
            wake_phrase: String::new(),
            allow_destructive_commands: false,
            confirm_destructive_commands: true,
            show_command_overlay: true,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DwellClickSettings {
    pub enabled: bool,
    /// Hover this long over a target to click it.
    pub dwell_time_ms: u32,
    /// Pointer may drift this far during the dwell without resetting.
    pub movement_tolerance_px: u16,
}

impl Default for DwellClickSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            dwell_time_ms: 1000,
            movement_tolerance_px: 8,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct MobilitySettings {
    pub sticky_keys: StickyKeysSettings,
    pub filter_keys: FilterKeysSettings,
    pub mouse_keys: MouseKeysSettings,
    pub voice_control: VoiceControlSettings,
    pub on_screen_keyboard: bool,
    pub dwell_click: DwellClickSettings,
}

// ---------------------------------------------------------------------
// Agent access: actions, permissions, audit
// ---------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord)]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

/// Things an agent may ask to do through accessibility APIs.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum AgentAction {
    ReadAccessibilityTree,
    ReadScreenText,
    AnnounceMessage,
    ChangeAccessibilitySetting,
    ToggleNarrator,
    ToggleMagnifier,
    ControlPointer,
    SendKeyboardInput,
    DictateText,
    RunVoiceCommand,
    ExportAuditLog,
    /// Never grantable to an agent (see module invariants).
    ChangeAgentPermissions,
}

impl AgentAction {
    pub const ALL: [AgentAction; 12] = [
        AgentAction::ReadAccessibilityTree,
        AgentAction::ReadScreenText,
        AgentAction::AnnounceMessage,
        AgentAction::ChangeAccessibilitySetting,
        AgentAction::ToggleNarrator,
        AgentAction::ToggleMagnifier,
        AgentAction::ControlPointer,
        AgentAction::SendKeyboardInput,
        AgentAction::DictateText,
        AgentAction::RunVoiceCommand,
        AgentAction::ExportAuditLog,
        AgentAction::ChangeAgentPermissions,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            AgentAction::ReadAccessibilityTree => "read_accessibility_tree",
            AgentAction::ReadScreenText => "read_screen_text",
            AgentAction::AnnounceMessage => "announce_message",
            AgentAction::ChangeAccessibilitySetting => "change_accessibility_setting",
            AgentAction::ToggleNarrator => "toggle_narrator",
            AgentAction::ToggleMagnifier => "toggle_magnifier",
            AgentAction::ControlPointer => "control_pointer",
            AgentAction::SendKeyboardInput => "send_keyboard_input",
            AgentAction::DictateText => "dictate_text",
            AgentAction::RunVoiceCommand => "run_voice_command",
            AgentAction::ExportAuditLog => "export_audit_log",
            AgentAction::ChangeAgentPermissions => "change_agent_permissions",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim().to_ascii_lowercase();
        Self::ALL.iter().copied().find(|a| a.as_str() == text)
    }

    pub fn risk(self) -> RiskLevel {
        match self {
            AgentAction::ReadAccessibilityTree | AgentAction::AnnounceMessage => RiskLevel::Low,
            AgentAction::ReadScreenText
            | AgentAction::ChangeAccessibilitySetting
            | AgentAction::ToggleNarrator
            | AgentAction::ToggleMagnifier
            | AgentAction::DictateText => RiskLevel::Medium,
            AgentAction::ControlPointer
            | AgentAction::SendKeyboardInput
            | AgentAction::RunVoiceCommand
            | AgentAction::ExportAuditLog => RiskLevel::High,
            AgentAction::ChangeAgentPermissions => RiskLevel::Critical,
        }
    }

    /// Carries user content (screen text, dictation) that must not
    /// land in audit logs or leave the device unredacted.
    pub fn is_sensitive_content(self) -> bool {
        matches!(self, AgentAction::ReadScreenText | AgentAction::DictateText)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Permission {
    Deny,
    #[default]
    Ask,
    Allow,
}

impl Permission {
    pub fn as_str(self) -> &'static str {
        match self {
            Permission::Deny => "deny",
            Permission::Ask => "ask",
            Permission::Allow => "allow",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "deny" => Some(Self::Deny),
            "ask" => Some(Self::Ask),
            "allow" => Some(Self::Allow),
            _ => None,
        }
    }
    /// Higher = more restrictive. Used to resolve duplicate grants in
    /// favour of safety during [`AccessibilitySettings::normalized`].
    fn restrictiveness(self) -> u8 {
        match self {
            Permission::Allow => 0,
            Permission::Ask => 1,
            Permission::Deny => 2,
        }
    }
    fn most_restrictive(self, other: Permission) -> Permission {
        if self.restrictiveness() >= other.restrictiveness() {
            self
        } else {
            other
        }
    }
}

/// The most permissive decision an action may ever receive from a
/// stored grant/default, regardless of what a config file claims.
/// The user can still approve a single high-risk action at an `Ask`
/// prompt; they just cannot pre-approve it silently forever.
pub fn permission_cap(action: AgentAction) -> Permission {
    match action.risk() {
        RiskLevel::Low | RiskLevel::Medium => Permission::Allow,
        RiskLevel::High => Permission::Ask,
        RiskLevel::Critical => Permission::Deny,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AgentGrant {
    pub action: AgentAction,
    pub permission: Permission,
    /// Unix seconds; `None` = until the user revokes it.
    pub expires_at_unix: Option<u64>,
}

impl AgentGrant {
    pub fn new(action: AgentAction, permission: Permission) -> Self {
        Self {
            action,
            permission,
            expires_at_unix: None,
        }
    }
    pub fn is_expired(&self, now_unix: u64) -> bool {
        matches!(self.expires_at_unix, Some(expiry) if expiry <= now_unix)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AuditConfig {
    pub enabled: bool,
    pub log_allowed: bool,
    pub log_denied: bool,
    pub log_asks: bool,
    pub log_setting_changes: bool,
    /// Replace screen-text/dictation payloads with a placeholder.
    pub redact_sensitive_content: bool,
    pub retention_days: u16,
    pub max_entries: u32,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            log_allowed: true,
            log_denied: true,
            log_asks: true,
            log_setting_changes: true,
            redact_sensitive_content: true,
            retention_days: 90,
            max_entries: 10_000,
        }
    }
}

impl AuditConfig {
    /// Should an agent decision be written to the audit log?
    pub fn should_log(&self, action: AgentAction, decision: Permission) -> bool {
        if !self.enabled {
            return false;
        }
        if action == AgentAction::ChangeAccessibilitySetting && self.log_setting_changes {
            return true;
        }
        match decision {
            Permission::Allow => self.log_allowed,
            Permission::Ask => self.log_asks,
            Permission::Deny => self.log_denied,
        }
    }
}

/// One audit record. `detail` is caller-supplied context (e.g. the
/// setting name); use [`AuditEntry::redacted_detail`] before writing
/// it anywhere persistent.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AuditEntry {
    pub timestamp_unix: u64,
    pub action: AgentAction,
    pub decision: Permission,
    pub detail: String,
}

impl AuditEntry {
    pub fn redacted_detail(&self, config: &AuditConfig) -> &str {
        if config.redact_sensitive_content && self.action.is_sensitive_content() {
            "[redacted]"
        } else {
            &self.detail
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AgentAccessSettings {
    pub enabled: bool,
    /// Applied to actions with no explicit grant (still capped).
    pub default_permission: Permission,
    pub grants: Vec<AgentGrant>,
    /// Act while the user is not actively interacting with the shell.
    pub allow_background_actions: bool,
    /// An approved `Ask` session lapses after this many minutes.
    pub session_timeout_minutes: u16,
    pub audit: AuditConfig,
}

impl Default for AgentAccessSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            default_permission: Permission::Ask,
            grants: Vec::new(),
            allow_background_actions: false,
            session_timeout_minutes: 30,
            audit: AuditConfig::default(),
        }
    }
}

impl AgentAccessSettings {
    /// Effective decision for an action right now. Disabled access and
    /// critical actions always deny; expired grants fall back to the
    /// default; every result is clamped by [`permission_cap`].
    pub fn decision(&self, action: AgentAction, now_unix: u64) -> Permission {
        if !self.enabled || action == AgentAction::ChangeAgentPermissions {
            return Permission::Deny;
        }
        // Enforcement point fails closed on the audit /
        // redaction invariants validate() reports
        // (proof18): forged structs must not allow agent
        // action with no audit log, or sensitive-content
        // Allow without redaction.
        if !self.audit.enabled {
            return Permission::Deny;
        }
        let requested = self
            .grants
            .iter()
            .filter(|g| g.action == action && !g.is_expired(now_unix))
            .map(|g| g.permission)
            // Duplicates should not exist (validation rejects them),
            // but if they do, the most restrictive one wins.
            .reduce(Permission::most_restrictive)
            .unwrap_or(self.default_permission);
        let decided = requested.most_restrictive(permission_cap(action));
        if action.is_sensitive_content()
            && !self.audit.redact_sensitive_content
            && decided == Permission::Allow
        {
            return Permission::Ask;
        }
        decided
    }
}

// ---------------------------------------------------------------------
// Whole-configuration model
// ---------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct AccessibilitySettings {
    pub vision: VisionSettings,
    pub hearing: HearingSettings,
    pub mobility: MobilitySettings,
    pub agent: AgentAccessSettings,
}

impl AccessibilitySettings {
    /// Sensible starting point for a low-vision user. Presets only
    /// touch their own section and never enable agent access.
    pub fn low_vision_preset() -> Self {
        let mut s = Self::default();
        s.vision.contrast_mode = ContrastMode::High;
        s.vision.text_scale_pct = 150;
        s.vision.bold_text = true;
        s.vision.cursor_size_px = 48;
        s.vision.focus_indicator_px = 4;
        s.vision.magnifier.enabled = true;
        s
    }

    pub fn hearing_preset() -> Self {
        let mut s = Self::default();
        s.hearing.captions.enabled = true;
        s.hearing.captions.live_captions = true;
        s.hearing.mono_audio = true;
        s.hearing.visual_alerts = true;
        s
    }

    pub fn mobility_preset() -> Self {
        let mut s = Self::default();
        s.mobility.sticky_keys.enabled = true;
        s.mobility.mouse_keys.enabled = true;
        s.mobility.on_screen_keyboard = true;
        s
    }

    /// Names of currently enabled features, for a settings summary row
    /// or an agent-facing capability listing.
    pub fn enabled_features(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        let v = &self.vision;
        if v.contrast_mode != ContrastMode::Off {
            out.push("contrast");
        }
        if v.text_scale_pct != 100 {
            out.push("text_size");
        }
        if v.magnifier.enabled {
            out.push("magnifier");
        }
        if v.narrator.enabled {
            out.push("narrator");
        }
        if v.color_filter.enabled {
            out.push("color_filter");
        }
        if v.reduce_motion {
            out.push("reduce_motion");
        }
        let h = &self.hearing;
        if h.captions.enabled {
            out.push("captions");
        }
        if h.mono_audio {
            out.push("mono_audio");
        }
        if h.visual_alerts {
            out.push("visual_alerts");
        }
        let m = &self.mobility;
        if m.sticky_keys.enabled {
            out.push("sticky_keys");
        }
        if m.filter_keys.enabled {
            out.push("filter_keys");
        }
        if m.mouse_keys.enabled {
            out.push("mouse_keys");
        }
        if m.voice_control.enabled {
            out.push("voice_control");
        }
        if m.on_screen_keyboard {
            out.push("on_screen_keyboard");
        }
        if m.dwell_click.enabled {
            out.push("dwell_click");
        }
        if self.agent.enabled {
            out.push("agent_access");
        }
        out
    }

    /// Validate without a clock (grant expiry is not checked).
    pub fn validate(&self) -> Result<(), Vec<ValidationError>> {
        self.validate_inner(None)
    }

    /// Validate as of `now_unix`, including grant expiry.
    pub fn validate_at(&self, now_unix: u64) -> Result<(), Vec<ValidationError>> {
        self.validate_inner(Some(now_unix))
    }

    fn validate_inner(&self, now_unix: Option<u64>) -> Result<(), Vec<ValidationError>> {
        let mut errors = Vec::new();
        self.validate_vision(&mut errors);
        self.validate_hearing(&mut errors);
        self.validate_mobility(&mut errors);
        self.validate_agent(&mut errors, now_unix);
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    fn validate_vision(&self, errors: &mut Vec<ValidationError>) {
        let v = &self.vision;
        match v.contrast_mode {
            ContrastMode::Custom => {
                // Custom pairs must at least clear WCAG AA for text,
                // links included: the whole point is legibility.
                check_contrast(
                    errors,
                    "accessibility.vision.custom_foreground",
                    v.custom_foreground,
                    v.custom_background,
                    WcagLevel::Aa.minimum_ratio(TextUsage::Normal),
                    "custom text",
                );
                check_contrast(
                    errors,
                    "accessibility.vision.custom_link",
                    v.custom_link,
                    v.custom_background,
                    WcagLevel::Aa.minimum_ratio(TextUsage::Normal),
                    "custom link",
                );
            }
            ContrastMode::High => {
                // The built-in palette is fixed, but if a config also
                // carries custom colours they will be one toggle away
                // from use, so hold them to the AAA bar "high" implies.
                check_contrast(
                    errors,
                    "accessibility.vision.custom_foreground",
                    v.custom_foreground,
                    v.custom_background,
                    WcagLevel::Aaa.minimum_ratio(TextUsage::Normal),
                    "high-contrast text",
                );
            }
            ContrastMode::Off => {}
        }
        check_range(
            errors,
            "accessibility.vision.text_scale_pct",
            v.text_scale_pct as i64,
            80,
            225,
        );
        if v.text_scale_pct % 5 != 0 {
            err(
                errors,
                "accessibility.vision.text_scale_pct",
                "invalid_step",
                format!("must be a multiple of 5, got {}", v.text_scale_pct),
            );
        }
        check_range(
            errors,
            "accessibility.vision.text_spacing_pct",
            v.text_spacing_pct as i64,
            100,
            200,
        );
        check_range(
            errors,
            "accessibility.vision.cursor_size_px",
            v.cursor_size_px as i64,
            16,
            128,
        );
        check_range(
            errors,
            "accessibility.vision.focus_indicator_px",
            v.focus_indicator_px as i64,
            1,
            8,
        );

        let mag = &v.magnifier;
        check_range(
            errors,
            "accessibility.vision.magnifier.zoom_pct",
            mag.zoom_pct as i64,
            100,
            1600,
        );
        if mag.zoom_pct % 25 != 0 {
            err(
                errors,
                "accessibility.vision.magnifier.zoom_pct",
                "invalid_step",
                format!("must be a multiple of 25, got {}", mag.zoom_pct),
            );
        }
        if mag.enabled && mag.zoom_pct <= 100 {
            err(
                errors,
                "accessibility.vision.magnifier.zoom_pct",
                "no_op",
                "magnifier is enabled but zoom is 100% (no magnification)".into(),
            );
        }
        if mag.mode != MagnifierMode::FullScreen {
            check_range(
                errors,
                "accessibility.vision.magnifier.lens_width_pct",
                mag.lens_width_pct as i64,
                10,
                90,
            );
            check_range(
                errors,
                "accessibility.vision.magnifier.lens_height_pct",
                mag.lens_height_pct as i64,
                10,
                90,
            );
        }

        let n = &v.narrator;
        if n.enabled && n.voice_id.trim().is_empty() {
            err(
                errors,
                "accessibility.vision.narrator.voice_id",
                "required",
                "narrator is enabled but no voice is selected".into(),
            );
        }
        if n.voice_id.len() > 64 || n.voice_id.chars().any(|c| c.is_control()) {
            err(
                errors,
                "accessibility.vision.narrator.voice_id",
                "invalid_voice",
                "voice id must be at most 64 characters with no control characters".into(),
            );
        }
        check_range(
            errors,
            "accessibility.vision.narrator.rate_wpm",
            n.rate_wpm as i64,
            80,
            450,
        );
        check_range(
            errors,
            "accessibility.vision.narrator.pitch_pct",
            n.pitch_pct as i64,
            50,
            200,
        );
        check_range(
            errors,
            "accessibility.vision.narrator.volume_pct",
            n.volume_pct as i64,
            0,
            100,
        );
        if n.enabled && n.volume_pct == 0 {
            err(
                errors,
                "accessibility.vision.narrator.volume_pct",
                "no_op",
                "narrator is enabled but its volume is 0".into(),
            );
        }

        let filter = &v.color_filter;
        check_range(
            errors,
            "accessibility.vision.color_filter.intensity_pct",
            filter.intensity_pct as i64,
            0,
            100,
        );
        if filter.enabled && filter.intensity_pct == 0 {
            err(
                errors,
                "accessibility.vision.color_filter.intensity_pct",
                "no_op",
                "colour filter is enabled but its intensity is 0%".into(),
            );
        }
    }

    fn validate_hearing(&self, errors: &mut Vec<ValidationError>) {
        let h = &self.hearing;
        let c = &h.captions;
        if c.enabled || c.live_captions {
            check_language(
                errors,
                "accessibility.hearing.captions.language",
                &c.language,
            );
            check_contrast(
                errors,
                "accessibility.hearing.captions.foreground",
                c.foreground,
                c.background,
                WcagLevel::Aa.minimum_ratio(TextUsage::Normal),
                "caption text",
            );
        }
        if c.live_captions && !c.enabled {
            err(
                errors,
                "accessibility.hearing.captions.live_captions",
                "requires_captions",
                "live captions require captions to be enabled".into(),
            );
        }
        check_range(
            errors,
            "accessibility.hearing.captions.font_scale_pct",
            c.font_scale_pct as i64,
            75,
            300,
        );
        check_range(
            errors,
            "accessibility.hearing.captions.background_opacity_pct",
            c.background_opacity_pct as i64,
            0,
            100,
        );
        check_range(
            errors,
            "accessibility.hearing.audio_balance_pct",
            h.audio_balance_pct as i64,
            -100,
            100,
        );
        if h.mono_audio && h.audio_balance_pct != 0 {
            err(
                errors,
                "accessibility.hearing.audio_balance_pct",
                "conflicts_with_mono",
                "audio balance has no effect while mono audio is on; set it to 0".into(),
            );
        }
        if h.flash_for_alerts && !h.visual_alerts {
            err(
                errors,
                "accessibility.hearing.flash_for_alerts",
                "requires_visual_alerts",
                "flashing for alerts requires visual alerts to be enabled".into(),
            );
        }
    }

    fn validate_mobility(&self, errors: &mut Vec<ValidationError>) {
        let m = &self.mobility;

        let f = &m.filter_keys;
        check_range(
            errors,
            "accessibility.mobility.filter_keys.slow_keys_delay_ms",
            f.slow_keys_delay_ms as i64,
            0,
            2000,
        );
        check_range(
            errors,
            "accessibility.mobility.filter_keys.bounce_keys_delay_ms",
            f.bounce_keys_delay_ms as i64,
            0,
            2000,
        );
        check_range(
            errors,
            "accessibility.mobility.filter_keys.repeat_delay_ms",
            f.repeat_delay_ms as i64,
            0,
            2000,
        );
        check_range(
            errors,
            "accessibility.mobility.filter_keys.repeat_rate_per_sec",
            f.repeat_rate_per_sec as i64,
            0,
            30,
        );
        if f.enabled
            && f.slow_keys_delay_ms == 0
            && f.bounce_keys_delay_ms == 0
            && f.repeat_delay_ms == 0
            && f.repeat_rate_per_sec == 0
        {
            err(
                errors,
                "accessibility.mobility.filter_keys",
                "no_op",
                "filter keys are enabled but every delay/rate is 0".into(),
            );
        }

        let mouse = &m.mouse_keys;
        check_range(
            errors,
            "accessibility.mobility.mouse_keys.max_speed_px_per_sec",
            mouse.max_speed_px_per_sec as i64,
            10,
            5000,
        );
        check_range(
            errors,
            "accessibility.mobility.mouse_keys.acceleration_ms",
            mouse.acceleration_ms as i64,
            0,
            5000,
        );

        let voice = &m.voice_control;
        if voice.enabled {
            check_language(
                errors,
                "accessibility.mobility.voice_control.language",
                &voice.language,
            );
            if voice.require_wake_phrase && voice.wake_phrase.trim().is_empty() {
                err(
                    errors,
                    "accessibility.mobility.voice_control.wake_phrase",
                    "required",
                    "a wake phrase is required but none is set".into(),
                );
            }
            if voice.allow_destructive_commands && !voice.confirm_destructive_commands {
                err(
                    errors,
                    "accessibility.mobility.voice_control.confirm_destructive_commands",
                    "confirmation_required",
                    "destructive voice commands must require confirmation".into(),
                );
            }
        }
        if voice.wake_phrase.len() > 64 || voice.wake_phrase.chars().any(|c| c.is_control()) {
            err(
                errors,
                "accessibility.mobility.voice_control.wake_phrase",
                "invalid_wake_phrase",
                "wake phrase must be at most 64 characters with no control characters".into(),
            );
        }

        let dwell = &m.dwell_click;
        check_range(
            errors,
            "accessibility.mobility.dwell_click.dwell_time_ms",
            dwell.dwell_time_ms as i64,
            200,
            5000,
        );
        check_range(
            errors,
            "accessibility.mobility.dwell_click.movement_tolerance_px",
            dwell.movement_tolerance_px as i64,
            0,
            64,
        );
    }

    fn validate_agent(&self, errors: &mut Vec<ValidationError>, now_unix: Option<u64>) {
        let agent = &self.agent;
        let audit = &agent.audit;

        check_range(
            errors,
            "accessibility.agent.session_timeout_minutes",
            agent.session_timeout_minutes as i64,
            1,
            480,
        );
        if audit.enabled {
            check_range(
                errors,
                "accessibility.agent.audit.retention_days",
                audit.retention_days as i64,
                1,
                365,
            );
            check_range(
                errors,
                "accessibility.agent.audit.max_entries",
                audit.max_entries as i64,
                100,
                1_000_000,
            );
        }
        if agent.enabled && !audit.enabled {
            err(
                errors,
                "accessibility.agent.audit.enabled",
                "audit_required",
                "agent access requires the audit log to be enabled".into(),
            );
        }
        if agent.enabled && agent.allow_background_actions && agent.session_timeout_minutes > 120 {
            err(
                errors,
                "accessibility.agent.session_timeout_minutes",
                "background_session_too_long",
                "background agent sessions may last at most 120 minutes".into(),
            );
        }
        if agent.default_permission == Permission::Allow && !audit.redact_sensitive_content {
            err(
                errors,
                "accessibility.agent.audit.redact_sensitive_content",
                "redaction_required",
                "a default-allow agent policy requires audit redaction of screen text and dictation"
                    .into(),
            );
        }

        let mut seen: Vec<AgentAction> = Vec::new();
        for grant in &agent.grants {
            if seen.contains(&grant.action) {
                err(
                    errors,
                    "accessibility.agent.grants",
                    "duplicate_grant",
                    format!("duplicate grant for {}", grant.action.as_str()),
                );
            }
            seen.push(grant.action);

            if grant.action == AgentAction::ChangeAgentPermissions {
                err(
                    errors,
                    "accessibility.agent.grants",
                    "ungrantable_action",
                    "an agent can never be granted permission to change agent permissions".into(),
                );
                continue;
            }
            if grant.permission == Permission::Allow
                && permission_cap(grant.action) != Permission::Allow
            {
                err(
                    errors,
                    "accessibility.agent.grants",
                    "allow_exceeds_cap",
                    format!(
                        "{} is {:?} risk and cannot be pre-allowed; use \"ask\"",
                        grant.action.as_str(),
                        grant.action.risk()
                    ),
                );
            }
            if grant.permission == Permission::Allow
                && grant.action.is_sensitive_content()
                && !audit.redact_sensitive_content
            {
                err(
                    errors,
                    "accessibility.agent.audit.redact_sensitive_content",
                    "redaction_required",
                    format!(
                        "allowing {} requires audit redaction of sensitive content",
                        grant.action.as_str()
                    ),
                );
            }
            if let (Some(now), Some(expiry)) = (now_unix, grant.expires_at_unix) {
                if expiry <= now {
                    err(
                        errors,
                        "accessibility.agent.grants",
                        "grant_expired",
                        format!("grant for {} expired at {expiry}", grant.action.as_str()),
                    );
                }
            }
        }
    }

    /// Legal-but-suspicious combinations. Never blocks saving.
    pub fn warnings(&self) -> Vec<ValidationWarning> {
        let mut warnings = Vec::new();
        let v = &self.vision;
        if v.narrator.enabled && self.mobility.voice_control.enabled {
            err(
                &mut warnings,
                "accessibility.mobility.voice_control",
                "audio_feedback_loop",
                "narrator speech may be picked up by voice control; consider a wake phrase or push-to-talk".into(),
            );
        }
        if v.contrast_mode == ContrastMode::High
            && v.color_filter.enabled
            && v.color_filter.kind == ColorFilterKind::Inverted
        {
            err(
                &mut warnings,
                "accessibility.vision.color_filter",
                "double_inversion",
                "high contrast plus an inverted colour filter may cancel out".into(),
            );
        }
        if self.hearing.captions.enabled && self.hearing.captions.background_opacity_pct < 50 {
            err(
                &mut warnings,
                "accessibility.hearing.captions.background_opacity_pct",
                "caption_background_too_transparent",
                "caption contrast was checked against the caption background; under 50% opacity the video behind it can make text illegible".into(),
            );
        }
        if self.hearing.flash_for_alerts {
            err(
                &mut warnings,
                "accessibility.hearing.flash_for_alerts",
                "photosensitivity",
                "screen flashing can affect photosensitive users; keep flashes brief and infrequent".into(),
            );
        }
        if v.magnifier.enabled
            && !v.magnifier.follow_keyboard_focus
            && !v.magnifier.follow_text_caret
            && !v.magnifier.follow_mouse
        {
            err(
                &mut warnings,
                "accessibility.vision.magnifier",
                "magnifier_follows_nothing",
                "magnifier follows neither focus, caret, nor mouse; the view will not track activity".into(),
            );
        }
        warnings
    }

    /// Clamp/trim a config into range instead of rejecting it, for
    /// import paths that prefer repair over refusal. Security rules
    /// are applied in the restrictive direction: duplicate grants
    /// collapse to the most restrictive, over-cap `Allow`s become
    /// `Ask`, ungrantable grants are dropped, and agent access forces
    /// the audit log on. The result still should be `validate()`d;
    /// e.g. a custom colour pair cannot be repaired by clamping.
    pub fn normalized(mut self) -> Self {
        let v = &mut self.vision;
        v.text_scale_pct = ((v.text_scale_pct.clamp(80, 225) + 2) / 5 * 5).clamp(80, 225);
        v.text_spacing_pct = v.text_spacing_pct.clamp(100, 200);
        v.cursor_size_px = v.cursor_size_px.clamp(16, 128);
        v.focus_indicator_px = v.focus_indicator_px.clamp(1, 8);
        v.magnifier.zoom_pct =
            ((v.magnifier.zoom_pct.clamp(100, 1600) + 12) / 25 * 25).clamp(100, 1600);
        v.magnifier.lens_width_pct = v.magnifier.lens_width_pct.clamp(10, 90);
        v.magnifier.lens_height_pct = v.magnifier.lens_height_pct.clamp(10, 90);
        v.narrator.voice_id = v.narrator.voice_id.trim().chars().take(64).collect();
        v.narrator.rate_wpm = v.narrator.rate_wpm.clamp(80, 450);
        v.narrator.pitch_pct = v.narrator.pitch_pct.clamp(50, 200);
        v.narrator.volume_pct = v.narrator.volume_pct.min(100);
        v.color_filter.intensity_pct = v.color_filter.intensity_pct.min(100);

        let h = &mut self.hearing;
        h.captions.language = h.captions.language.trim().to_string();
        h.captions.font_scale_pct = h.captions.font_scale_pct.clamp(75, 300);
        h.captions.background_opacity_pct = h.captions.background_opacity_pct.min(100);
        h.audio_balance_pct = h.audio_balance_pct.clamp(-100, 100);
        if h.mono_audio {
            h.audio_balance_pct = 0;
        }
        if h.captions.live_captions {
            h.captions.enabled = true;
        }
        if h.flash_for_alerts {
            h.visual_alerts = true;
        }

        let m = &mut self.mobility;
        m.filter_keys.slow_keys_delay_ms = m.filter_keys.slow_keys_delay_ms.min(2000);
        m.filter_keys.bounce_keys_delay_ms = m.filter_keys.bounce_keys_delay_ms.min(2000);
        m.filter_keys.repeat_delay_ms = m.filter_keys.repeat_delay_ms.min(2000);
        m.filter_keys.repeat_rate_per_sec = m.filter_keys.repeat_rate_per_sec.min(30);
        m.mouse_keys.max_speed_px_per_sec = m.mouse_keys.max_speed_px_per_sec.clamp(10, 5000);
        m.mouse_keys.acceleration_ms = m.mouse_keys.acceleration_ms.min(5000);
        m.voice_control.language = m.voice_control.language.trim().to_string();
        m.voice_control.wake_phrase = m
            .voice_control
            .wake_phrase
            .trim()
            .chars()
            .take(64)
            .collect();
        if m.voice_control.allow_destructive_commands {
            m.voice_control.confirm_destructive_commands = true;
        }
        m.dwell_click.dwell_time_ms = m.dwell_click.dwell_time_ms.clamp(200, 5000);
        m.dwell_click.movement_tolerance_px = m.dwell_click.movement_tolerance_px.min(64);

        let agent = &mut self.agent;
        agent.session_timeout_minutes = agent.session_timeout_minutes.clamp(1, 480);
        if agent.enabled {
            agent.audit.enabled = true;
        }
        agent.audit.retention_days = agent.audit.retention_days.clamp(1, 365);
        agent.audit.max_entries = agent.audit.max_entries.clamp(100, 1_000_000);
        let mut grants: Vec<AgentGrant> = Vec::new();
        for mut grant in agent.grants.drain(..) {
            if grant.action == AgentAction::ChangeAgentPermissions {
                continue;
            }
            grant.permission = grant
                .permission
                .most_restrictive(permission_cap(grant.action));
            match grants.iter_mut().find(|g| g.action == grant.action) {
                Some(existing) => {
                    existing.permission = existing.permission.most_restrictive(grant.permission);
                    existing.expires_at_unix =
                        match (existing.expires_at_unix, grant.expires_at_unix) {
                            (Some(a), Some(b)) => Some(a.min(b)),
                            (Some(a), None) => Some(a),
                            (None, b) => b,
                        };
                }
                None => grants.push(grant),
            }
        }
        agent.grants = grants;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn codes(result: Result<(), Vec<ValidationError>>) -> Vec<&'static str> {
        result.unwrap_err().iter().map(|e| e.code).collect()
    }

    #[test]
    fn defaults_and_presets_are_valid() {
        assert!(AccessibilitySettings::default().validate().is_ok());
        assert!(AccessibilitySettings::low_vision_preset()
            .validate()
            .is_ok());
        assert!(AccessibilitySettings::hearing_preset().validate().is_ok());
        assert!(AccessibilitySettings::mobility_preset().validate().is_ok());
        assert!(AccessibilitySettings::default().warnings().is_empty());
        assert!(AccessibilitySettings::default()
            .enabled_features()
            .is_empty());
    }

    #[test]
    fn wcag_contrast_known_values() {
        assert!((Rgb::BLACK.contrast_ratio(Rgb::WHITE) - 21.0).abs() < 0.01);
        assert!((Rgb::WHITE.contrast_ratio(Rgb::WHITE) - 1.0).abs() < 0.001);
        // Symmetry.
        let grey = Rgb::parse_hex("#767676").unwrap();
        assert!((grey.contrast_ratio(Rgb::WHITE) - Rgb::WHITE.contrast_ratio(grey)).abs() < 1e-6);
        // #767676 is the classic lightest grey passing AA on white;
        // one step lighter, #777777, fails.
        assert!(grey.meets(Rgb::WHITE, WcagLevel::Aa, TextUsage::Normal));
        assert!(!Rgb::parse_hex("#777777").unwrap().meets(
            Rgb::WHITE,
            WcagLevel::Aa,
            TextUsage::Normal
        ));
        assert_eq!(
            contrast_rating(Rgb::BLACK, Rgb::WHITE, TextUsage::Normal),
            Some(WcagLevel::Aaa)
        );
        assert_eq!(
            contrast_rating(grey, Rgb::WHITE, TextUsage::Normal),
            Some(WcagLevel::Aa)
        );
        assert_eq!(
            contrast_rating(Rgb::WHITE, Rgb::WHITE, TextUsage::Normal),
            None
        );
        assert!(is_large_text(18.0, false));
        assert!(is_large_text(14.0, true));
        assert!(!is_large_text(14.0, false));
    }

    #[test]
    fn hex_parsing() {
        assert_eq!(Rgb::parse_hex("#0f8"), Some(Rgb::new(0, 255, 136)));
        assert_eq!(Rgb::parse_hex("0645AD"), Some(Rgb::new(6, 69, 173)));
        assert_eq!(Rgb::parse_hex("#12345"), None);
        assert_eq!(Rgb::parse_hex("#gggggg"), None);
        assert_eq!(Rgb::parse_hex(""), None);
        assert_eq!(Rgb::new(6, 69, 173).to_hex(), "#0645ad");
    }

    #[test]
    fn custom_contrast_must_clear_aa_and_high_must_clear_aaa() {
        let mut s = AccessibilitySettings::default();
        s.vision.contrast_mode = ContrastMode::Custom;
        s.vision.custom_foreground = Rgb::parse_hex("#777777").unwrap();
        assert!(codes(s.validate()).contains(&"insufficient_contrast"));

        // #767676 passes AA (custom) but not AAA (high).
        s.vision.custom_foreground = Rgb::parse_hex("#767676").unwrap();
        assert!(s.validate().is_ok());
        s.vision.contrast_mode = ContrastMode::High;
        assert!(codes(s.validate()).contains(&"insufficient_contrast"));
    }

    #[test]
    fn vision_ranges_and_no_ops() {
        let mut s = AccessibilitySettings::default();
        s.vision.text_scale_pct = 103;
        s.vision.magnifier.enabled = true;
        s.vision.magnifier.zoom_pct = 100;
        s.vision.narrator.enabled = true;
        s.vision.narrator.voice_id = "  ".into();
        s.vision.narrator.volume_pct = 0;
        s.vision.color_filter.enabled = true;
        s.vision.color_filter.intensity_pct = 0;
        let found = codes(s.validate());
        assert!(found.contains(&"invalid_step"));
        assert_eq!(found.iter().filter(|c| **c == "no_op").count(), 3);
        assert!(found.contains(&"required"));
    }

    #[test]
    fn hearing_rules() {
        let mut s = AccessibilitySettings::hearing_preset();
        s.hearing.audio_balance_pct = 40; // mono is on in the preset
        s.hearing.captions.language = "english!".into();
        s.hearing.captions.foreground = Rgb::parse_hex("#777777").unwrap();
        s.hearing.captions.background = Rgb::WHITE;
        let found = codes(s.validate());
        assert!(found.contains(&"conflicts_with_mono"));
        assert!(found.contains(&"invalid_language"));
        assert!(found.contains(&"insufficient_contrast"));
        assert!(is_language_tag("en"));
        assert!(is_language_tag("zh-Hant-TW"));
        assert!(!is_language_tag("e"));
        assert!(!is_language_tag("en-"));
    }

    #[test]
    fn mobility_rules() {
        let mut s = AccessibilitySettings::default();
        s.mobility.filter_keys.enabled = true; // all zeros: no-op
        s.mobility.voice_control.enabled = true;
        s.mobility.voice_control.require_wake_phrase = true;
        s.mobility.voice_control.allow_destructive_commands = true;
        s.mobility.voice_control.confirm_destructive_commands = false;
        let found = codes(s.validate());
        assert!(found.contains(&"no_op"));
        assert!(found.contains(&"required"));
        assert!(found.contains(&"confirmation_required"));
    }

    #[test]
    fn agent_requires_audit_and_caps_allow() {
        let mut s = AccessibilitySettings::default();
        s.agent.enabled = true;
        s.agent.audit.enabled = false;
        s.agent.grants = vec![
            AgentGrant::new(AgentAction::ControlPointer, Permission::Allow),
            AgentGrant::new(AgentAction::ChangeAgentPermissions, Permission::Ask),
            AgentGrant::new(AgentAction::ReadScreenText, Permission::Allow),
            AgentGrant::new(AgentAction::ReadScreenText, Permission::Deny),
        ];
        let found = codes(s.validate());
        assert!(found.contains(&"audit_required"));
        assert!(found.contains(&"allow_exceeds_cap"));
        assert!(found.contains(&"ungrantable_action"));
        assert!(found.contains(&"duplicate_grant"));
    }

    #[test]
    fn sensitive_allow_requires_redaction() {
        let mut s = AccessibilitySettings::default();
        s.agent.enabled = true;
        s.agent.audit.redact_sensitive_content = false;
        s.agent
            .grants
            .push(AgentGrant::new(AgentAction::DictateText, Permission::Allow));
        assert!(codes(s.validate()).contains(&"redaction_required"));
    }

    #[test]
    fn decision_logic() {
        let mut agent = AgentAccessSettings::default();
        // Disabled: everything denied, even low-risk reads.
        assert_eq!(
            agent.decision(AgentAction::ReadAccessibilityTree, 100),
            Permission::Deny
        );
        agent.enabled = true;
        agent.default_permission = Permission::Allow;
        // Default-allow is still capped for high/critical risk.
        assert_eq!(
            agent.decision(AgentAction::ReadAccessibilityTree, 100),
            Permission::Allow
        );
        assert_eq!(
            agent.decision(AgentAction::ControlPointer, 100),
            Permission::Ask
        );
        assert_eq!(
            agent.decision(AgentAction::ChangeAgentPermissions, 100),
            Permission::Deny
        );
        // An explicit deny beats the permissive default.
        agent.grants.push(AgentGrant::new(
            AgentAction::ReadScreenText,
            Permission::Deny,
        ));
        assert_eq!(
            agent.decision(AgentAction::ReadScreenText, 100),
            Permission::Deny
        );
        // An expired grant falls back to the default.
        agent.grants.push(AgentGrant {
            action: AgentAction::ToggleMagnifier,
            permission: Permission::Deny,
            expires_at_unix: Some(50),
        });
        assert_eq!(
            agent.decision(AgentAction::ToggleMagnifier, 100),
            Permission::Allow
        );
    }

    #[test]
    fn expired_grants_fail_validation_at_a_clock() {
        let mut s = AccessibilitySettings::default();
        s.agent.enabled = true;
        s.agent.grants.push(AgentGrant {
            action: AgentAction::AnnounceMessage,
            permission: Permission::Allow,
            expires_at_unix: Some(50),
        });
        assert!(s.validate().is_ok(), "no clock, no expiry check");
        assert!(codes(s.validate_at(100)).contains(&"grant_expired"));
        assert!(s.validate_at(10).is_ok());
    }

    #[test]
    fn audit_logging_and_redaction() {
        let audit = AuditConfig::default();
        assert!(audit.should_log(AgentAction::ControlPointer, Permission::Ask));
        assert!(audit.should_log(AgentAction::ChangeAccessibilitySetting, Permission::Deny));
        let off = AuditConfig {
            enabled: false,
            ..audit
        };
        assert!(!off.should_log(AgentAction::ControlPointer, Permission::Allow));

        let entry = AuditEntry {
            timestamp_unix: 1,
            action: AgentAction::ReadScreenText,
            decision: Permission::Allow,
            detail: "user's private document".into(),
        };
        assert_eq!(entry.redacted_detail(&audit), "[redacted]");
        let unredacted = AuditConfig {
            redact_sensitive_content: false,
            ..audit
        };
        assert_eq!(
            entry.redacted_detail(&unredacted),
            "user's private document"
        );
    }

    #[test]
    fn normalized_repairs_in_the_safe_direction() {
        let mut s = AccessibilitySettings::default();
        s.vision.text_scale_pct = 999;
        s.hearing.mono_audio = true;
        s.hearing.audio_balance_pct = -80;
        s.agent.enabled = true;
        s.agent.audit.enabled = false;
        s.agent.grants = vec![
            AgentGrant::new(AgentAction::ControlPointer, Permission::Allow),
            AgentGrant::new(AgentAction::ReadScreenText, Permission::Allow),
            AgentGrant::new(AgentAction::ReadScreenText, Permission::Deny),
            AgentGrant::new(AgentAction::ChangeAgentPermissions, Permission::Allow),
        ];
        let s = s.normalized();
        assert_eq!(s.vision.text_scale_pct, 225);
        assert_eq!(s.hearing.audio_balance_pct, 0);
        assert!(s.agent.audit.enabled);
        assert_eq!(s.agent.grants.len(), 2);
        assert_eq!(
            s.agent.decision(AgentAction::ControlPointer, 0),
            Permission::Ask
        );
        assert_eq!(
            s.agent.decision(AgentAction::ReadScreenText, 0),
            Permission::Deny,
            "duplicate grants collapse to the most restrictive"
        );
        assert!(s.validate().is_ok());
    }

    #[test]
    fn warnings_flag_feedback_loop_and_double_inversion() {
        let mut s = AccessibilitySettings::default();
        s.vision.narrator.enabled = true;
        s.mobility.voice_control.enabled = true;
        s.vision.contrast_mode = ContrastMode::High;
        s.vision.color_filter.enabled = true;
        s.vision.color_filter.kind = ColorFilterKind::Inverted;
        let found: Vec<_> = s.warnings().iter().map(|w| w.code).collect();
        assert!(found.contains(&"audio_feedback_loop"));
        assert!(found.contains(&"double_inversion"));
        // Warnings do not make the config invalid.
        assert!(s.validate().is_ok());
    }

    #[test]
    fn enum_string_round_trips() {
        for mode in [ContrastMode::Off, ContrastMode::High, ContrastMode::Custom] {
            assert_eq!(ContrastMode::parse(mode.as_str()), Some(mode));
        }
        for kind in [
            ColorFilterKind::Grayscale,
            ColorFilterKind::Inverted,
            ColorFilterKind::Protanopia,
            ColorFilterKind::Deuteranopia,
            ColorFilterKind::Tritanopia,
            ColorFilterKind::Achromatopsia,
        ] {
            assert_eq!(ColorFilterKind::parse(kind.as_str()), Some(kind));
        }
        for action in AgentAction::ALL {
            assert_eq!(AgentAction::parse(action.as_str()), Some(action));
        }
        for permission in [Permission::Deny, Permission::Ask, Permission::Allow] {
            assert_eq!(Permission::parse(permission.as_str()), Some(permission));
        }
        assert_eq!(MagnifierMode::parse("lens"), Some(MagnifierMode::Lens));
        assert_eq!(
            NarratorVerbosity::parse("high"),
            Some(NarratorVerbosity::High)
        );
        assert_eq!(CaptionPosition::parse("top"), Some(CaptionPosition::Top));
        assert_eq!(Permission::parse("sometimes"), None);
    }

    #[test]
    fn enabled_features_summarises_sections() {
        let mut s = AccessibilitySettings::low_vision_preset();
        s.hearing.captions.enabled = true;
        s.mobility.sticky_keys.enabled = true;
        let features = s.enabled_features();
        for expected in [
            "contrast",
            "text_size",
            "magnifier",
            "captions",
            "sticky_keys",
        ] {
            assert!(features.contains(&expected), "missing {expected}");
        }
        assert!(!features.contains(&"agent_access"));
    }
}

// ---------------------------------------------------------------------
// Backend executor: apply accessibility settings to the host
// ---------------------------------------------------------------------
//
// Linux: GNOME a11y/interface/wm gsettings with read-back.
// Windows: the HKCU values that are documented and user-scoped
// (text scale, cursor base size, transparency, sticky-keys flags);
// narrator/magnifier/captions have no stock command and are refused
// by name. macOS: com.apple.universalaccess defaults where a real
// key exists; TCC-protected features are refused, never scripted
// around. Crabby's own chrome (contrast palette, captions, dwell
// click) is painted/applied by the shell regardless.

use crate::settings_backends::{CommandRunner, HostApply, HostOutcome};
use crate::settings_personalization::OsKind;

pub fn apply_accessibility_with(
    runner: &dyn CommandRunner,
    os: OsKind,
    s: &AccessibilitySettings,
) -> HostOutcome {
    let mut a = HostApply::new();
    let v = &s.vision;
    let h = &s.hearing;
    let m = &s.mobility;
    match os {
        OsKind::Linux => {
            let apps = "org.gnome.desktop.a11y.applications";
            a.gsettings_bool(
                runner,
                "screen magnifier",
                apps,
                "screen-magnifier-enabled",
                v.magnifier.enabled,
            );
            a.gsettings_bool(
                runner,
                "screen reader",
                apps,
                "screen-reader-enabled",
                v.narrator.enabled,
            );
            a.gsettings_bool(
                runner,
                "on-screen keyboard",
                apps,
                "screen-keyboard-enabled",
                m.on_screen_keyboard,
            );
            let iface = "org.gnome.desktop.interface";
            a.gsettings(
                runner,
                "text scaling",
                iface,
                "text-scaling-factor",
                &format!("{:.2}", f64::from(v.text_scale_pct) / 100.0),
            );
            a.gsettings(
                runner,
                "cursor size",
                iface,
                "cursor-size",
                &v.cursor_size_px.to_string(),
            );
            a.gsettings_bool(
                runner,
                "animations",
                iface,
                "enable-animations",
                !v.reduce_motion,
            );
            a.gsettings_bool(
                runner,
                "high contrast",
                "org.gnome.desktop.a11y.interface",
                "high-contrast",
                v.contrast_mode == ContrastMode::High,
            );
            if v.contrast_mode == ContrastMode::Custom {
                a.leg_refused(
                    "custom contrast colours",
                    "GNOME high-contrast is a fixed theme; custom palette stays Crabby chrome",
                );
            }
            a.gsettings(
                runner,
                "magnifier zoom",
                "org.gnome.desktop.a11y.magnifier",
                "mag-factor",
                &format!("{:.2}", f64::from(v.magnifier.zoom_pct) / 100.0),
            );
            let kb = "org.gnome.desktop.a11y.keyboard";
            a.gsettings_bool(
                runner,
                "sticky keys",
                kb,
                "stickykeys-enable",
                m.sticky_keys.enabled,
            );
            a.gsettings_bool(
                runner,
                "slow keys",
                kb,
                "slowkeys-enable",
                m.filter_keys.enabled && m.filter_keys.slow_keys_delay_ms > 0,
            );
            a.gsettings_bool(
                runner,
                "bounce keys",
                kb,
                "bouncekeys-enable",
                m.filter_keys.enabled && m.filter_keys.bounce_keys_delay_ms > 0,
            );
            a.gsettings_bool(
                runner,
                "mouse keys",
                kb,
                "mousekeys-enable",
                m.mouse_keys.enabled,
            );
            a.gsettings_bool(
                runner,
                "visual bell",
                "org.gnome.desktop.wm.preferences",
                "visual-bell",
                h.visual_alerts,
            );
            if h.visual_alerts {
                a.gsettings(
                    runner,
                    "visual bell type",
                    "org.gnome.desktop.wm.preferences",
                    "visual-bell-type",
                    if h.flash_for_alerts {
                        "fullscreen-flash"
                    } else {
                        "frame-flash"
                    },
                );
            }
            a.leg_refused(
                "captions",
                "no stock GNOME caption setting; Crabby renders captions itself",
            );
            a.leg_refused(
                "colour filter",
                "GNOME colour filters need a compositor shader; Crabby applies its own",
            );
            a.leg_refused(
                "mono audio / balance",
                "audio routing belongs to Sound settings, not duplicated here",
            );
            a.leg_refused(
                "voice control / dwell click",
                "no stock host setting; Crabby shell applies them",
            );
        }
        OsKind::Windows => {
            a.reg_dword(
                runner,
                "text scale",
                r"HKCU\Software\Microsoft\Accessibility",
                "TextScaleFactor",
                u32::from(v.text_scale_pct),
            );
            a.reg_dword(
                runner,
                "cursor base size",
                r"HKCU\Control Panel\Cursors",
                "CursorBaseSize",
                u32::from(v.cursor_size_px),
            );
            a.reg_dword(
                runner,
                "transparency effects",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
                "EnableTransparency",
                u32::from(!v.reduce_transparency),
            );
            // StickyKeys Flags: 510 = on (with shortcut), 506 = off.
            a.reg_string(
                runner,
                "sticky keys",
                r"HKCU\Control Panel\Accessibility\StickyKeys",
                "Flags",
                if m.sticky_keys.enabled { "510" } else { "506" },
            );
            a.leg_refused(
                "narrator",
                "no stock command; Narrator is configured in Windows Settings",
            );
            a.leg_refused(
                "magnifier",
                "no stock command; Magnifier is configured in Windows Settings",
            );
            a.leg_refused(
                "high contrast",
                "Windows high contrast is a theme file switch; Crabby does not rewrite themes",
            );
            a.leg_refused(
                "captions / colour filter / mono audio",
                "no stock unprivileged command; Crabby applies its own where it renders",
            );
            a.leg_refused(
                "filter/mouse keys",
                "Flags bitfields are undocumented; not rewritten blind",
            );
        }
        OsKind::MacOs => {
            let ua = "com.apple.universalaccess";
            a.defaults_bool(runner, "reduce motion", ua, "reduceMotion", v.reduce_motion);
            a.defaults_bool(
                runner,
                "reduce transparency",
                ua,
                "reduceTransparency",
                v.reduce_transparency,
            );
            a.defaults_bool(
                runner,
                "increase contrast",
                ua,
                "increaseContrast",
                v.contrast_mode == ContrastMode::High,
            );
            if v.contrast_mode == ContrastMode::Custom {
                a.leg_refused(
                    "custom contrast colours",
                    "macOS contrast is a fixed palette; custom colours stay Crabby chrome",
                );
            }
            a.defaults(
                runner,
                "cursor size",
                ua,
                "mouseDriverCursorSize",
                "-float",
                &format!(
                    "{:.2}",
                    (f64::from(v.cursor_size_px) / 32.0).clamp(1.0, 4.0)
                ),
            );
            a.defaults_bool(
                runner,
                "sticky keys",
                ua,
                "stickyKey",
                m.sticky_keys.enabled,
            );
            a.defaults_bool(
                runner,
                "slow keys",
                ua,
                "slowKey",
                m.filter_keys.enabled && m.filter_keys.slow_keys_delay_ms > 0,
            );
            a.defaults_bool(
                runner,
                "mouse keys",
                ua,
                "mouseDriver",
                m.mouse_keys.enabled,
            );
            a.leg_refused(
                "voice-over / narrator",
                "VoiceOver is TCC/System-Settings controlled; not scripted around",
            );
            a.leg_refused(
                "magnifier zoom",
                "macOS zoom is protected accessibility state; not rewritten",
            );
            a.leg_refused(
                "captions / colour filter / mono audio",
                "no verifiable defaults key; Crabby applies its own where it renders",
            );
            a.leg_refused(
                "text scaling",
                "macOS has no global text-scale defaults key; per-app only",
            );
        }
        OsKind::Other => {
            a.leg_refused(
                "accessibility settings",
                "no host accessibility backend known for this OS",
            );
        }
    }
    a.finish("Accessibility")
}

#[cfg(test)]
mod executor_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, HostStatus, MockRunner};

    #[test]
    fn linux_a11y_legs_apply_and_refuse_honestly() {
        let mut s = AccessibilitySettings::default();
        s.vision.text_scale_pct = 125;
        s.mobility.sticky_keys.enabled = true;
        let probe = apply_accessibility_with(&MockRunner::new(), OsKind::Linux, &s);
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
        let out = apply_accessibility_with(&mock, OsKind::Linux, &s);
        assert_eq!(out.status, HostStatus::Partial, "{}", out.message);
        assert!(out.applied_legs >= 12, "{}", out.message);
        assert!(out.message.contains("captions"), "{}", out.message);
        // The 125% text scale really went out as 1.25.
        assert!(out
            .attempted
            .iter()
            .any(|a| a.contains(&"1.25".to_string())));
    }

    #[test]
    fn windows_and_mac_a11y() {
        let s = AccessibilitySettings::default();
        let out = apply_accessibility_with(&MockRunner::new(), OsKind::Windows, &s);
        assert!(out.attempted.iter().all(|a| a[0] == "reg"));
        assert!(out.message.contains("narrator"), "{}", out.message);
        let mock = MockRunner::new().on(
            &[
                "reg",
                "add",
                r"HKCU\Software\Microsoft\Accessibility",
                "/v",
                "TextScaleFactor",
                "/t",
                "REG_DWORD",
                "/d",
                &s.vision.text_scale_pct.to_string(),
                "/f",
            ],
            CommandOutput::ok(""),
        );
        let out = apply_accessibility_with(&mock, OsKind::Windows, &s);
        assert_eq!(out.applied_legs, 1, "{}", out.message);

        let out = apply_accessibility_with(&MockRunner::new(), OsKind::MacOs, &s);
        assert!(out.attempted.iter().all(|a| a[0] == "defaults"));
        assert!(out.message.contains("voice-over"), "{}", out.message);

        let out = apply_accessibility_with(&MockRunner::new(), OsKind::Other, &s);
        assert_eq!(out.status, HostStatus::Refused);
        assert!(out.attempted.is_empty());
    }
}

#[cfg(test)]
mod proof18_tests {
    use super::*;

    #[test]
    fn proof18_decision_fails_closed_without_audit_or_redaction() {
        let mut agent = AgentAccessSettings {
            enabled: true,
            default_permission: Permission::Allow,
            ..Default::default()
        };
        agent.audit.enabled = false;
        assert_eq!(
            agent.decision(AgentAction::ReadScreenText, 100),
            Permission::Deny,
            "agent allowed with audit off"
        );
        agent.audit.enabled = true;
        agent.audit.redact_sensitive_content = false;
        assert_ne!(
            agent.decision(AgentAction::ReadScreenText, 100),
            Permission::Allow,
            "sensitive read allowed without redaction"
        );
    }
}
