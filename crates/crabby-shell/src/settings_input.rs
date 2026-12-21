//! Input settings model: mouse/pointer, touchpad, keyboard, pen and
//! touch, plus the permissions/audit policy for agent-driven input.
//!
//! Pure `std`, no dependencies, and deliberately not wired into
//! `lib.rs` yet: this file is the model the shell renders and the
//! compositor/input backend will apply. Until that backend lands,
//! every value here is a *stored preference* (same honesty rule as
//! `settings.rs`); the pure helpers (`apply_motion`, `map_pressure`,
//! `authorize`, ...) define the exact semantics a backend must
//! implement, so they are unit-tested here rather than re-derived
//! per platform.
//!
//! Persistence is a flat `dotted.key=value` text form
//! ([`InputSettings::to_config_text`] /
//! [`InputSettings::from_config_text`]) that maps 1:1 onto the
//! foundation Config TOML subset (`input.pointer.speed_pct` etc.)
//! when the parent integration lands. Parsing never fails: unknown
//! keys and invalid values are collected as warnings and the
//! previous/default value is kept, so a hand-edited or corrupt file
//! can never put input in a broken state. [`InputSettings::validate`]
//! reports semantic problems (conflicting shortcuts, agent enabled
//! without audit, ...) and [`InputSettings::sanitized`] clamps and
//! de-duplicates into a state that always validates clean except
//! for genuinely contradictory choices it cannot guess at (those
//! are dropped, e.g. later duplicate shortcuts).

use std::fmt;

// ---------------------------------------------------------------------
// Small shared helpers
// ---------------------------------------------------------------------

fn clamp_u16(v: u16, lo: u16, hi: u16) -> u16 {
    v.max(lo).min(hi)
}

fn parse_bool(s: &str) -> Option<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" | "1" => Some(true),
        "false" | "no" | "off" | "0" => Some(false),
        _ => None,
    }
}

/// Identifiers (shortcut ids, app names in lists) must survive the
/// flat config format, so separators and whitespace are excluded.
fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

macro_rules! string_enum {
    ($name:ident, $(($variant:ident, $text:expr)),+ $(,)?) => {
        impl $name {
            pub fn as_str(self) -> &'static str {
                match self { $( $name::$variant => $text ),+ }
            }
            pub fn from_str(s: &str) -> Option<Self> {
                match s.trim().to_ascii_lowercase().as_str() {
                    $( $text => Some($name::$variant) ),+,
                    _ => None,
                }
            }
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

// ---------------------------------------------------------------------
// Pointer (mouse)
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrimaryButton {
    Left,
    Right,
}
string_enum!(PrimaryButton, (Left, "left"), (Right, "right"));

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccelProfile {
    /// 1:1 motion (scaled only by `speed_pct`); what gamers ask for.
    Flat,
    /// Bounded acceleration up to 2x past the threshold.
    Adaptive,
    /// Bounded acceleration up to `accel_factor_pct` past threshold.
    Custom,
}
string_enum!(
    AccelProfile,
    (Flat, "flat"),
    (Adaptive, "adaptive"),
    (Custom, "custom")
);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PointerSettings {
    /// 25..=300 (100 = device default).
    pub speed_pct: u16,
    pub accel_profile: AccelProfile,
    /// Motion magnitude (px per event) where acceleration starts.
    pub accel_threshold_px: u16,
    /// Custom profile ceiling, 100..=400 (200 = up to 2x).
    pub accel_factor_pct: u16,
    /// Invert scroll direction ("content follows finger").
    pub natural_scroll: bool,
    /// Lines per wheel notch, 1..=20.
    pub scroll_lines: u8,
    /// 25..=300.
    pub scroll_speed_pct: u16,
    pub horizontal_scroll: bool,
    pub primary_button: PrimaryButton,
    /// 200..=1000.
    pub double_click_ms: u16,
    /// Left+right together act as middle click.
    pub middle_click_emulation: bool,
}

impl Default for PointerSettings {
    fn default() -> Self {
        Self {
            speed_pct: 100,
            accel_profile: AccelProfile::Adaptive,
            accel_threshold_px: 8,
            accel_factor_pct: 200,
            natural_scroll: false,
            scroll_lines: 3,
            scroll_speed_pct: 100,
            horizontal_scroll: true,
            primary_button: PrimaryButton::Left,
            double_click_ms: 400,
            middle_click_emulation: false,
        }
    }
}

impl PointerSettings {
    /// Scale one raw motion delta. Acceleration is bounded and
    /// smooth: at the threshold the multiplier is 1, and it
    /// approaches the profile ceiling asymptotically, so fast
    /// flicks never jump discontinuously.
    pub fn apply_motion(&self, dx: f32, dy: f32) -> (f32, f32) {
        let speed = clamp_u16(self.speed_pct, 25, 300) as f32 / 100.0;
        let mag = (dx * dx + dy * dy).sqrt();
        let threshold = self.accel_threshold_px.max(1) as f32;
        let ceiling = match self.accel_profile {
            AccelProfile::Flat => 1.0,
            AccelProfile::Adaptive => 2.0,
            AccelProfile::Custom => clamp_u16(self.accel_factor_pct, 100, 400) as f32 / 100.0,
        };
        let accel = if ceiling <= 1.0 || mag <= threshold {
            1.0
        } else {
            let over = (mag - threshold) / threshold;
            1.0 + (ceiling - 1.0) * (over / (1.0 + over))
        };
        (dx * speed * accel, dy * speed * accel)
    }

    /// Wheel notches -> lines to scroll. Positive notches mean
    /// "wheel away from user" (conventionally scroll up, hence the
    /// negative line count); natural scrolling flips the sign.
    /// Horizontal scrolling returns 0 when disabled.
    pub fn scroll_delta(&self, notches: f32, horizontal: bool) -> f32 {
        if horizontal && !self.horizontal_scroll {
            return 0.0;
        }
        let lines = notches
            * self.scroll_lines.clamp(1, 20) as f32
            * (clamp_u16(self.scroll_speed_pct, 25, 300) as f32 / 100.0);
        if self.natural_scroll {
            lines
        } else {
            -lines
        }
    }

    pub fn is_double_click(&self, elapsed_ms: u32, distance_px: f32) -> bool {
        elapsed_ms <= clamp_u16(self.double_click_ms, 200, 1000) as u32 && distance_px <= 8.0
    }
}

// ---------------------------------------------------------------------
// Touchpad + gestures
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GestureAction {
    None,
    ShowOverview,
    ShowDesktop,
    OpenLauncher,
    ToggleNotifications,
    SwitchWorkspaceNext,
    SwitchWorkspacePrev,
    SwitchWindowNext,
    SwitchWindowPrev,
    Back,
    Forward,
}
string_enum!(
    GestureAction,
    (None, "none"),
    (ShowOverview, "show-overview"),
    (ShowDesktop, "show-desktop"),
    (OpenLauncher, "open-launcher"),
    (ToggleNotifications, "toggle-notifications"),
    (SwitchWorkspaceNext, "switch-workspace-next"),
    (SwitchWorkspacePrev, "switch-workspace-prev"),
    (SwitchWindowNext, "switch-window-next"),
    (SwitchWindowPrev, "switch-window-prev"),
    (Back, "back"),
    (Forward, "forward")
);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gesture {
    Swipe3Up,
    Swipe3Down,
    Swipe3Left,
    Swipe3Right,
    Swipe4Up,
    Swipe4Down,
    Swipe4Left,
    Swipe4Right,
    PinchIn,
    PinchOut,
}
string_enum!(
    Gesture,
    (Swipe3Up, "swipe3-up"),
    (Swipe3Down, "swipe3-down"),
    (Swipe3Left, "swipe3-left"),
    (Swipe3Right, "swipe3-right"),
    (Swipe4Up, "swipe4-up"),
    (Swipe4Down, "swipe4-down"),
    (Swipe4Left, "swipe4-left"),
    (Swipe4Right, "swipe4-right"),
    (PinchIn, "pinch-in"),
    (PinchOut, "pinch-out")
);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClickMethod {
    /// Bottom corners are left/right buttons.
    ButtonAreas,
    /// 1/2/3 fingers = left/right/middle click.
    ClickFinger,
}
string_enum!(
    ClickMethod,
    (ButtonAreas, "button-areas"),
    (ClickFinger, "click-finger")
);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TouchpadSettings {
    pub enabled: bool,
    pub tap_to_click: bool,
    pub tap_and_drag: bool,
    pub drag_lock: bool,
    pub two_finger_scroll: bool,
    pub edge_scroll: bool,
    pub natural_scroll: bool,
    pub disable_while_typing: bool,
    pub palm_rejection: bool,
    /// 25..=300.
    pub sensitivity_pct: u16,
    pub click_method: ClickMethod,
    pub swipe3_up: GestureAction,
    pub swipe3_down: GestureAction,
    pub swipe3_left: GestureAction,
    pub swipe3_right: GestureAction,
    pub swipe4_up: GestureAction,
    pub swipe4_down: GestureAction,
    pub swipe4_left: GestureAction,
    pub swipe4_right: GestureAction,
    pub pinch_in: GestureAction,
    pub pinch_out: GestureAction,
}

impl Default for TouchpadSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            tap_to_click: true,
            tap_and_drag: true,
            drag_lock: false,
            two_finger_scroll: true,
            edge_scroll: false,
            natural_scroll: true,
            disable_while_typing: true,
            palm_rejection: true,
            sensitivity_pct: 100,
            click_method: ClickMethod::ClickFinger,
            swipe3_up: GestureAction::ShowOverview,
            swipe3_down: GestureAction::ShowDesktop,
            swipe3_left: GestureAction::SwitchWorkspacePrev,
            swipe3_right: GestureAction::SwitchWorkspaceNext,
            swipe4_up: GestureAction::OpenLauncher,
            swipe4_down: GestureAction::ToggleNotifications,
            swipe4_left: GestureAction::SwitchWindowPrev,
            swipe4_right: GestureAction::SwitchWindowNext,
            pinch_in: GestureAction::None,
            pinch_out: GestureAction::None,
        }
    }
}

impl TouchpadSettings {
    pub fn gesture_action(&self, gesture: Gesture) -> GestureAction {
        if !self.enabled {
            return GestureAction::None;
        }
        match gesture {
            Gesture::Swipe3Up => self.swipe3_up,
            Gesture::Swipe3Down => self.swipe3_down,
            Gesture::Swipe3Left => self.swipe3_left,
            Gesture::Swipe3Right => self.swipe3_right,
            Gesture::Swipe4Up => self.swipe4_up,
            Gesture::Swipe4Down => self.swipe4_down,
            Gesture::Swipe4Left => self.swipe4_left,
            Gesture::Swipe4Right => self.swipe4_right,
            Gesture::PinchIn => self.pinch_in,
            Gesture::PinchOut => self.pinch_out,
        }
    }

    pub fn set_gesture(&mut self, gesture: Gesture, action: GestureAction) {
        match gesture {
            Gesture::Swipe3Up => self.swipe3_up = action,
            Gesture::Swipe3Down => self.swipe3_down = action,
            Gesture::Swipe3Left => self.swipe3_left = action,
            Gesture::Swipe3Right => self.swipe3_right = action,
            Gesture::Swipe4Up => self.swipe4_up = action,
            Gesture::Swipe4Down => self.swipe4_down = action,
            Gesture::Swipe4Left => self.swipe4_left = action,
            Gesture::Swipe4Right => self.swipe4_right = action,
            Gesture::PinchIn => self.pinch_in = action,
            Gesture::PinchOut => self.pinch_out = action,
        }
    }

    /// Classify a completed multi-finger swipe. `dx`/`dy` are total
    /// travel in px (screen coords: +y is down). Travel below
    /// `min_distance_px`, or a finger count other than 3/4, is not
    /// a gesture. The dominant axis wins; diagonals are not a
    /// separate gesture.
    pub fn classify_swipe(fingers: u8, dx: f32, dy: f32, min_distance_px: f32) -> Option<Gesture> {
        // Non-finite travel/threshold is no gesture: NaN comparisons
        // are all false, which used to fall through to Swipe*Up.
        if !dx.is_finite() || !dy.is_finite() || !min_distance_px.is_finite() {
            return None;
        }
        if (dx * dx + dy * dy).sqrt() < min_distance_px.max(1.0) {
            return None;
        }
        let horizontal = dx.abs() >= dy.abs();
        match (fingers, horizontal, dx > 0.0, dy > 0.0) {
            (3, true, true, _) => Some(Gesture::Swipe3Right),
            (3, true, false, _) => Some(Gesture::Swipe3Left),
            (3, false, _, true) => Some(Gesture::Swipe3Down),
            (3, false, _, false) => Some(Gesture::Swipe3Up),
            (4, true, true, _) => Some(Gesture::Swipe4Right),
            (4, true, false, _) => Some(Gesture::Swipe4Left),
            (4, false, _, true) => Some(Gesture::Swipe4Down),
            (4, false, _, false) => Some(Gesture::Swipe4Up),
            _ => None,
        }
    }

    /// Pinch scale relative to gesture start (1.0 = unchanged).
    /// A dead zone around 1.0 avoids firing on jitter.
    pub fn classify_pinch(scale: f32) -> Option<Gesture> {
        if !scale.is_finite() {
            return None;
        }
        if scale >= 1.15 {
            Some(Gesture::PinchOut)
        } else if scale <= 0.85 {
            Some(Gesture::PinchIn)
        } else {
            None
        }
    }
}

// ---------------------------------------------------------------------
// Keyboard + shortcuts
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Modifiers {
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
    pub super_key: bool,
}

impl Modifiers {
    pub fn any(self) -> bool {
        self.ctrl || self.alt || self.shift || self.super_key
    }
}

/// One key chord, e.g. `Ctrl+Shift+T`. The key is stored normalized:
/// single characters upper-cased, named keys title-cased from a
/// fixed vocabulary (`Delete`, `Space`, `F5`, `Left`, ...), so
/// equality is meaningful for conflict detection.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct KeyChord {
    pub modifiers: Modifiers,
    pub key: String,
}

const NAMED_KEYS: [&str; 24] = [
    "space",
    "enter",
    "escape",
    "tab",
    "backspace",
    "delete",
    "insert",
    "home",
    "end",
    "pageup",
    "pagedown",
    "left",
    "right",
    "up",
    "down",
    "printscreen",
    "pause",
    "menu",
    "minus",
    "equal",
    "comma",
    "period",
    "slash",
    "backslash",
];

fn normalize_key(raw: &str) -> Option<String> {
    let k = raw.trim();
    if k.is_empty() || k.len() > 16 {
        return None;
    }
    let lower = k.to_ascii_lowercase();
    // Function keys F1..F24.
    if let Some(rest) = lower.strip_prefix('f') {
        if let Ok(n) = rest.parse::<u8>() {
            if (1..=24).contains(&n) {
                return Some(format!("F{n}"));
            }
            return None;
        }
    }
    if NAMED_KEYS.contains(&lower.as_str()) {
        // Title-case, with the two-word names kept readable.
        let pretty = match lower.as_str() {
            "pageup" => "PageUp",
            "pagedown" => "PageDown",
            "printscreen" => "PrintScreen",
            _ => {
                let mut c = lower.chars();
                return Some(match c.next() {
                    Some(first) => first.to_ascii_uppercase().to_string() + c.as_str(),
                    None => return None,
                });
            }
        };
        return Some(pretty.to_string());
    }
    let mut chars = k.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) if !c.is_whitespace() && c != '+' => Some(c.to_uppercase().collect()),
        _ => None,
    }
}

impl KeyChord {
    pub fn parse(text: &str) -> Option<KeyChord> {
        let mut modifiers = Modifiers::default();
        let mut key = None;
        for part in text.split('+') {
            match part.trim().to_ascii_lowercase().as_str() {
                "ctrl" | "control" => modifiers.ctrl = true,
                "alt" => modifiers.alt = true,
                "shift" => modifiers.shift = true,
                "super" | "meta" | "win" | "cmd" | "command" => modifiers.super_key = true,
                "" => return None,
                other => {
                    if key.is_some() {
                        return None; // two non-modifier keys
                    }
                    key = normalize_key(other);
                    key.as_ref()?;
                }
            }
        }
        Some(KeyChord {
            modifiers,
            key: key?,
        })
    }

    /// Chords the shell/OS owns; user and agent shortcuts may not
    /// claim them. Compared after normalization.
    pub fn is_reserved(&self) -> bool {
        let m = self.modifiers;
        (m.ctrl && m.alt && self.key == "Delete")
            || (m.super_key && self.key == "L") // lock screen
            || (m.ctrl && m.alt && self.key == "Backspace") // kill session
    }
}

impl fmt::Display for KeyChord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let m = self.modifiers;
        let mut parts: Vec<&str> = Vec::new();
        if m.ctrl {
            parts.push("Ctrl");
        }
        if m.alt {
            parts.push("Alt");
        }
        if m.shift {
            parts.push("Shift");
        }
        if m.super_key {
            parts.push("Super");
        }
        if parts.is_empty() {
            write!(f, "{}", self.key)
        } else {
            write!(f, "{}+{}", parts.join("+"), self.key)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shortcut {
    pub id: String,
    pub chord: KeyChord,
    /// Shell action name, e.g. `open-launcher`, `launch:firefox`.
    pub action: String,
    pub enabled: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapsLockBehavior {
    Caps,
    Ctrl,
    Escape,
    Disabled,
}
string_enum!(
    CapsLockBehavior,
    (Caps, "caps"),
    (Ctrl, "ctrl"),
    (Escape, "escape"),
    (Disabled, "disabled")
);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyboardSettings {
    /// XKB layout name, e.g. `us`, `de`, `us-intl`.
    pub layout: String,
    pub variant: String,
    pub repeat_enabled: bool,
    /// Hold time before repeating starts, 100..=2000 ms.
    pub repeat_delay_ms: u16,
    /// Interval between repeats, 10..=500 ms.
    pub repeat_interval_ms: u16,
    pub caps_lock: CapsLockBehavior,
    pub num_lock_on_start: bool,
    pub shortcuts: Vec<Shortcut>,
}

impl Default for KeyboardSettings {
    fn default() -> Self {
        let shortcut = |id: &str, chord: &str, action: &str| Shortcut {
            id: id.to_string(),
            chord: KeyChord::parse(chord).expect("built-in chord"),
            action: action.to_string(),
            enabled: true,
        };
        Self {
            layout: "us".to_string(),
            variant: String::new(),
            repeat_enabled: true,
            repeat_delay_ms: 400,
            repeat_interval_ms: 33,
            caps_lock: CapsLockBehavior::Caps,
            num_lock_on_start: true,
            shortcuts: vec![
                shortcut("launcher", "Super+Space", "open-launcher"),
                shortcut("terminal", "Ctrl+Alt+T", "launch:terminal"),
                shortcut("files", "Super+E", "launch:files"),
                shortcut("screenshot", "PrintScreen", "screenshot"),
                shortcut("overview", "Super+Tab", "show-overview"),
            ],
        }
    }
}

impl KeyboardSettings {
    /// Repeats emitted after holding a key for `held_ms` (the
    /// initial press is not counted).
    pub fn repeat_count(&self, held_ms: u32) -> u32 {
        if !self.repeat_enabled {
            return 0;
        }
        let delay = clamp_u16(self.repeat_delay_ms, 100, 2000) as u32;
        let interval = clamp_u16(self.repeat_interval_ms, 10, 500) as u32;
        if held_ms < delay {
            0
        } else {
            1 + (held_ms - delay) / interval
        }
    }

    pub fn repeat_rate_hz(&self) -> f32 {
        1000.0 / clamp_u16(self.repeat_interval_ms, 10, 500) as f32
    }

    pub fn find_shortcut(&self, chord: &KeyChord) -> Option<&Shortcut> {
        self.shortcuts
            .iter()
            .find(|s| s.enabled && &s.chord == chord)
    }

    /// Pairs of enabled shortcuts claiming the same chord.
    pub fn conflicts(&self) -> Vec<(&Shortcut, &Shortcut)> {
        let mut out = Vec::new();
        for (i, a) in self.shortcuts.iter().enumerate() {
            if !a.enabled {
                continue;
            }
            for b in self.shortcuts.iter().skip(i + 1) {
                if b.enabled && a.chord == b.chord {
                    out.push((a, b));
                }
            }
        }
        out
    }
}

// ---------------------------------------------------------------------
// Pen
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PressureCurve {
    Linear,
    /// Light touch registers more (exponent < 1).
    Soft,
    /// Needs a heavier hand (exponent > 1).
    Firm,
    Custom,
}
string_enum!(
    PressureCurve,
    (Linear, "linear"),
    (Soft, "soft"),
    (Firm, "firm"),
    (Custom, "custom")
);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PenButtonAction {
    None,
    RightClick,
    MiddleClick,
    Eraser,
    Pan,
    ShowMenu,
}
string_enum!(
    PenButtonAction,
    (None, "none"),
    (RightClick, "right-click"),
    (MiddleClick, "middle-click"),
    (Eraser, "eraser"),
    (Pan, "pan"),
    (ShowMenu, "show-menu")
);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PenSettings {
    pub enabled: bool,
    pub curve: PressureCurve,
    /// Custom exponent x100, 25..=400 (100 = linear).
    pub custom_exponent_pct: u16,
    /// Raw pressure below this reads as no contact, 0..=50.
    pub min_pressure_pct: u8,
    /// Raw pressure at/above this saturates, 50..=100.
    pub max_pressure_pct: u8,
    /// 0 = raw, 95 = very smooth (exponential moving average).
    pub smoothing_pct: u8,
    pub tilt_enabled: bool,
    pub barrel_button: PenButtonAction,
    pub eraser: PenButtonAction,
    pub palm_rejection: bool,
    /// Relative (mouse-like) instead of absolute positioning.
    pub relative_mode: bool,
}

impl Default for PenSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            curve: PressureCurve::Linear,
            custom_exponent_pct: 100,
            min_pressure_pct: 2,
            max_pressure_pct: 100,
            smoothing_pct: 20,
            tilt_enabled: true,
            barrel_button: PenButtonAction::RightClick,
            eraser: PenButtonAction::Eraser,
            palm_rejection: true,
            relative_mode: false,
        }
    }
}

impl PenSettings {
    fn exponent(&self) -> f32 {
        match self.curve {
            PressureCurve::Linear => 1.0,
            PressureCurve::Soft => 0.6,
            PressureCurve::Firm => 1.8,
            PressureCurve::Custom => clamp_u16(self.custom_exponent_pct, 25, 400) as f32 / 100.0,
        }
    }

    /// Raw device pressure 0.0..=1.0 -> application pressure.
    /// Below `min_pressure_pct` is no contact (0), at/above
    /// `max_pressure_pct` saturates (1); between them the range is
    /// renormalized and the curve applied.
    pub fn map_pressure(&self, raw: f32) -> f32 {
        if !self.enabled || !raw.is_finite() {
            return 0.0;
        }
        let raw = raw.clamp(0.0, 1.0);
        let lo = self.min_pressure_pct.min(50) as f32 / 100.0;
        let hi = (self.max_pressure_pct.clamp(50, 100) as f32 / 100.0).max(lo + 0.01);
        if raw <= lo {
            return 0.0;
        }
        if raw >= hi {
            return 1.0;
        }
        let normalized = (raw - lo) / (hi - lo);
        normalized.powf(self.exponent()).clamp(0.0, 1.0)
    }

    /// One smoothing step toward the mapped pressure.
    pub fn smooth_pressure(&self, previous: f32, raw: f32) -> f32 {
        let target = self.map_pressure(raw);
        let alpha = 1.0 - (self.smoothing_pct.min(95) as f32 / 100.0);
        (previous + alpha * (target - previous)).clamp(0.0, 1.0)
    }
}

// ---------------------------------------------------------------------
// Touch
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TouchPress {
    Tap,
    LongPress,
    Drag,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TouchSettings {
    pub enabled: bool,
    /// Visual ripple on touch.
    pub feedback: bool,
    /// 250..=2000 ms.
    pub long_press_ms: u16,
    /// Max gap between taps of a double-tap, 150..=1000 ms.
    pub double_tap_ms: u16,
    /// Movement beyond this is a drag, not a tap, 4..=64 px.
    pub tap_radius_px: u16,
    pub edge_gestures: bool,
    pub palm_rejection: bool,
    pub multi_touch: bool,
    /// 25..=300.
    pub scroll_speed_pct: u16,
}

impl Default for TouchSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            feedback: true,
            long_press_ms: 500,
            double_tap_ms: 300,
            tap_radius_px: 12,
            edge_gestures: true,
            palm_rejection: true,
            multi_touch: true,
            scroll_speed_pct: 100,
        }
    }
}

impl TouchSettings {
    pub fn classify_press(&self, duration_ms: u32, movement_px: f32) -> TouchPress {
        if movement_px > clamp_u16(self.tap_radius_px, 4, 64) as f32 {
            TouchPress::Drag
        } else if duration_ms >= clamp_u16(self.long_press_ms, 250, 2000) as u32 {
            TouchPress::LongPress
        } else {
            TouchPress::Tap
        }
    }

    pub fn is_double_tap(&self, gap_ms: u32, distance_px: f32) -> bool {
        self.enabled
            && gap_ms <= clamp_u16(self.double_tap_ms, 150, 1000) as u32
            && distance_px <= clamp_u16(self.tap_radius_px, 4, 64) as f32 * 2.0
    }
}

// ---------------------------------------------------------------------
// Agent input: actions, permissions, audit
// ---------------------------------------------------------------------

/// What an agent (automation/AI) is asking to inject. Grouped by
/// risk: moving the pointer is benign, typing and shortcuts can
/// run commands, changing settings can weaken the policy itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentAction {
    MovePointer,
    Click,
    Drag,
    Scroll,
    TypeText,
    KeyChord,
    Gesture,
    PenInput,
    TouchInput,
    ChangeSettings,
}
string_enum!(
    AgentAction,
    (MovePointer, "move-pointer"),
    (Click, "click"),
    (Drag, "drag"),
    (Scroll, "scroll"),
    (TypeText, "type-text"),
    (KeyChord, "key-chord"),
    (Gesture, "gesture"),
    (PenInput, "pen-input"),
    (TouchInput, "touch-input"),
    (ChangeSettings, "change-settings")
);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Permission {
    Deny,
    Ask,
    Allow,
}
string_enum!(Permission, (Deny, "deny"), (Ask, "ask"), (Allow, "allow"));

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentSettings {
    /// Master switch. Default off: no agent input until the user
    /// opts in.
    pub enabled: bool,
    pub pointer: Permission,
    pub click: Permission,
    pub scroll: Permission,
    pub typing: Permission,
    pub shortcuts: Permission,
    pub gestures: Permission,
    pub pen_touch: Permission,
    /// Default deny: an agent must not weaken its own policy.
    pub change_settings: Permission,
    /// Sensitive requests (password fields, payment, deletion...)
    /// always need confirmation, even when the class is allowed.
    pub confirm_sensitive: bool,
    /// 1..=6000; a runaway agent hits this and is denied.
    pub max_actions_per_minute: u16,
    /// After this, permission degrades to Ask (re-authenticate).
    /// 60..=86400.
    pub session_timeout_secs: u32,
    /// Required when `enabled`: no audit, no agent input.
    pub audit_enabled: bool,
    /// 1..=365.
    pub audit_retention_days: u16,
    /// Typed text is never written to the audit log verbatim.
    pub audit_redact_text: bool,
    pub audit_max_entries: usize,
    /// If non-empty, agent input is limited to these apps.
    pub allowed_apps: Vec<String>,
    pub blocked_apps: Vec<String>,
    /// Chords an agent may never send, on top of reserved chords.
    pub blocked_chords: Vec<KeyChord>,
}

impl Default for AgentSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            pointer: Permission::Ask,
            click: Permission::Ask,
            scroll: Permission::Ask,
            typing: Permission::Ask,
            shortcuts: Permission::Ask,
            gestures: Permission::Ask,
            pen_touch: Permission::Ask,
            change_settings: Permission::Deny,
            confirm_sensitive: true,
            max_actions_per_minute: 600,
            session_timeout_secs: 3600,
            audit_enabled: true,
            audit_retention_days: 30,
            audit_redact_text: true,
            audit_max_entries: 10_000,
            allowed_apps: Vec::new(),
            blocked_apps: Vec::new(),
            blocked_chords: Vec::new(),
        }
    }
}

impl AgentSettings {
    pub fn permission_for(&self, action: AgentAction) -> Permission {
        match action {
            AgentAction::MovePointer => self.pointer,
            AgentAction::Click | AgentAction::Drag => self.click,
            AgentAction::Scroll => self.scroll,
            AgentAction::TypeText => self.typing,
            AgentAction::KeyChord => self.shortcuts,
            AgentAction::Gesture => self.gestures,
            AgentAction::PenInput | AgentAction::TouchInput => self.pen_touch,
            AgentAction::ChangeSettings => self.change_settings,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentRequest {
    pub action: AgentAction,
    /// Target app id, when known.
    pub app: Option<String>,
    /// For `KeyChord` actions.
    pub chord: Option<KeyChord>,
    /// Password/payment/destructive context.
    pub sensitive: bool,
    pub actions_in_last_minute: u32,
    pub session_age_secs: u32,
}

impl AgentRequest {
    pub fn new(action: AgentAction) -> Self {
        Self {
            action,
            app: None,
            chord: None,
            sensitive: false,
            actions_in_last_minute: 0,
            session_age_secs: 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Authorization {
    pub decision: Permission,
    pub reason: String,
}

impl AgentSettings {
    /// Decide one request. Fail-closed order: master switch, audit
    /// requirement, rate limit, app allow/block lists, blocked and
    /// reserved chords, then the per-class permission, degraded to
    /// Ask by session age and sensitive context. Deny is never
    /// upgraded; Allow can only degrade to Ask, never the reverse.
    pub fn authorize(&self, req: &AgentRequest) -> Authorization {
        let deny = |reason: &str| Authorization {
            decision: Permission::Deny,
            reason: reason.to_string(),
        };
        if !self.enabled {
            return deny("agent input is disabled");
        }
        if !self.audit_enabled {
            return deny("audit logging is off; agent input requires it");
        }
        if req.actions_in_last_minute >= self.max_actions_per_minute.max(1) as u32 {
            return deny("agent action rate limit reached");
        }
        if let Some(app) = &req.app {
            if self.blocked_apps.iter().any(|a| a == app) {
                return deny("target app is blocked for agent input");
            }
            if !self.allowed_apps.is_empty() && !self.allowed_apps.iter().any(|a| a == app) {
                return deny("target app is not on the agent allow list");
            }
        }
        if let Some(chord) = &req.chord {
            if chord.is_reserved() {
                return deny("chord is reserved by the system");
            }
            if self.blocked_chords.iter().any(|c| c == chord) {
                return deny("chord is blocked for agent input");
            }
        }
        let base = self.permission_for(req.action);
        if base == Permission::Deny {
            return deny("action class is denied by policy");
        }
        if req.session_age_secs > self.session_timeout_secs.max(60) {
            return Authorization {
                decision: Permission::Ask,
                reason: "agent session expired; confirm to continue".to_string(),
            };
        }
        if req.sensitive && self.confirm_sensitive {
            return Authorization {
                decision: Permission::Ask,
                reason: "sensitive context requires confirmation".to_string(),
            };
        }
        Authorization {
            decision: base,
            reason: match base {
                Permission::Allow => "allowed by policy".to_string(),
                Permission::Ask => "policy requires confirmation".to_string(),
                Permission::Deny => "denied by policy".to_string(),
            },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    pub timestamp_unix: i64,
    pub action: AgentAction,
    pub app: String,
    pub decision: Permission,
    pub reason: String,
    /// Redacted per policy; never raw typed text when redaction on.
    pub detail: String,
}

/// Bounded, retention-pruned audit trail. In-memory model; the
/// backend persists entries append-only.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuditLog {
    entries: Vec<AuditEntry>,
    pub max_entries: usize,
}

impl AuditLog {
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: Vec::new(),
            max_entries: max_entries.clamp(1, 1_000_000),
        }
    }

    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }

    /// Record one authorization. `detail` is the human-readable
    /// payload (typed text, chord, coordinates); typed text is
    /// replaced by its length when `redact_text` is set.
    pub fn record(
        &mut self,
        timestamp_unix: i64,
        req: &AgentRequest,
        auth: &Authorization,
        detail: &str,
        redact_text: bool,
    ) {
        let detail = if redact_text && req.action == AgentAction::TypeText {
            format!("[redacted {} chars]", detail.chars().count())
        } else {
            detail.chars().take(256).collect()
        };
        self.entries.push(AuditEntry {
            timestamp_unix,
            action: req.action,
            app: req.app.clone().unwrap_or_default(),
            decision: auth.decision,
            reason: auth.reason.clone(),
            detail,
        });
        let max = self.max_entries.clamp(1, 1_000_000);
        if self.entries.len() > max {
            let excess = self.entries.len() - max;
            self.entries.drain(..excess);
        }
    }

    /// Drop entries older than the retention window. Returns how
    /// many were removed.
    pub fn prune(&mut self, now_unix: i64, retention_days: u16) -> usize {
        let cutoff = now_unix - retention_days.max(1) as i64 * 86_400;
        let before = self.entries.len();
        self.entries.retain(|e| e.timestamp_unix >= cutoff);
        before - self.entries.len()
    }
}

// ---------------------------------------------------------------------
// Top-level settings: validation, sanitizing, config text
// ---------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputError {
    pub field: String,
    pub message: String,
}

impl fmt::Display for InputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.field, self.message)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InputSettings {
    pub pointer: PointerSettings,
    pub touchpad: TouchpadSettings,
    pub keyboard: KeyboardSettings,
    pub pen: PenSettings,
    pub touch: TouchSettings,
    pub agent: AgentSettings,
}

impl InputSettings {
    /// Semantic checks that clamping alone cannot fix. Range
    /// problems are reported here too (so a settings UI can show
    /// them), even though `sanitized`/helpers clamp defensively.
    pub fn validate(&self) -> Vec<InputError> {
        let mut errors: Vec<InputError> = Vec::new();
        let mut err = |field: &str, message: String| {
            errors.push(InputError {
                field: field.to_string(),
                message,
            });
        };
        let range = |err: &mut dyn FnMut(&str, String), field: &str, v: u32, lo: u32, hi: u32| {
            if v < lo || v > hi {
                err(field, format!("{v} is outside {lo}..={hi}"));
            }
        };

        range(
            &mut err,
            "pointer.speed_pct",
            self.pointer.speed_pct as u32,
            25,
            300,
        );
        range(
            &mut err,
            "pointer.accel_factor_pct",
            self.pointer.accel_factor_pct as u32,
            100,
            400,
        );
        range(
            &mut err,
            "pointer.scroll_lines",
            self.pointer.scroll_lines as u32,
            1,
            20,
        );
        range(
            &mut err,
            "pointer.scroll_speed_pct",
            self.pointer.scroll_speed_pct as u32,
            25,
            300,
        );
        range(
            &mut err,
            "pointer.double_click_ms",
            self.pointer.double_click_ms as u32,
            200,
            1000,
        );
        range(
            &mut err,
            "touchpad.sensitivity_pct",
            self.touchpad.sensitivity_pct as u32,
            25,
            300,
        );
        if self.touchpad.edge_scroll && self.touchpad.two_finger_scroll {
            err(
                "touchpad.edge_scroll",
                "edge scrolling and two-finger scrolling conflict; pick one".to_string(),
            );
        }

        if !valid_id(&self.keyboard.layout) {
            err(
                "keyboard.layout",
                format!("{:?} is not a valid layout name", self.keyboard.layout),
            );
        }
        if !self.keyboard.variant.is_empty() && !valid_id(&self.keyboard.variant) {
            err(
                "keyboard.variant",
                format!("{:?} is not a valid variant name", self.keyboard.variant),
            );
        }
        range(
            &mut err,
            "keyboard.repeat_delay_ms",
            self.keyboard.repeat_delay_ms as u32,
            100,
            2000,
        );
        range(
            &mut err,
            "keyboard.repeat_interval_ms",
            self.keyboard.repeat_interval_ms as u32,
            10,
            500,
        );
        for s in &self.keyboard.shortcuts {
            if !valid_id(&s.id) {
                err(
                    "keyboard.shortcuts",
                    format!("shortcut id {:?} is invalid", s.id),
                );
            }
            if s.action.trim().is_empty() || s.action.contains(['|', ';', '\n', '\r']) {
                err(
                    "keyboard.shortcuts",
                    format!("shortcut {:?} has an invalid action", s.id),
                );
            }
            if s.enabled && s.chord.is_reserved() {
                err(
                    "keyboard.shortcuts",
                    format!("shortcut {:?} claims reserved chord {}", s.id, s.chord),
                );
            }
            if s.enabled && !s.chord.modifiers.any() && s.chord.key.chars().count() == 1 {
                err(
                    "keyboard.shortcuts",
                    format!(
                        "shortcut {:?} binds plain key {} with no modifier",
                        s.id, s.chord
                    ),
                );
            }
        }
        for (a, b) in self.keyboard.conflicts() {
            err(
                "keyboard.shortcuts",
                format!("shortcuts {:?} and {:?} both claim {}", a.id, b.id, a.chord),
            );
        }
        let mut ids: Vec<&str> = Vec::new();
        for s in &self.keyboard.shortcuts {
            if ids.contains(&s.id.as_str()) {
                err(
                    "keyboard.shortcuts",
                    format!("duplicate shortcut id {:?}", s.id),
                );
            } else {
                ids.push(s.id.as_str());
            }
        }

        range(
            &mut err,
            "pen.custom_exponent_pct",
            self.pen.custom_exponent_pct as u32,
            25,
            400,
        );
        range(
            &mut err,
            "pen.min_pressure_pct",
            self.pen.min_pressure_pct as u32,
            0,
            50,
        );
        range(
            &mut err,
            "pen.max_pressure_pct",
            self.pen.max_pressure_pct as u32,
            50,
            100,
        );
        if self.pen.min_pressure_pct >= self.pen.max_pressure_pct {
            err(
                "pen.min_pressure_pct",
                "minimum pressure must be below maximum pressure".to_string(),
            );
        }
        range(
            &mut err,
            "pen.smoothing_pct",
            self.pen.smoothing_pct as u32,
            0,
            95,
        );

        range(
            &mut err,
            "touch.long_press_ms",
            self.touch.long_press_ms as u32,
            250,
            2000,
        );
        range(
            &mut err,
            "touch.double_tap_ms",
            self.touch.double_tap_ms as u32,
            150,
            1000,
        );
        range(
            &mut err,
            "touch.tap_radius_px",
            self.touch.tap_radius_px as u32,
            4,
            64,
        );
        range(
            &mut err,
            "touch.scroll_speed_pct",
            self.touch.scroll_speed_pct as u32,
            25,
            300,
        );
        if self.touch.double_tap_ms >= self.touch.long_press_ms {
            err(
                "touch.double_tap_ms",
                "double-tap window must be shorter than long-press time".to_string(),
            );
        }

        if self.agent.enabled && !self.agent.audit_enabled {
            err(
                "agent.audit_enabled",
                "agent input requires audit logging".to_string(),
            );
        }
        range(
            &mut err,
            "agent.max_actions_per_minute",
            self.agent.max_actions_per_minute as u32,
            1,
            6000,
        );
        range(
            &mut err,
            "agent.session_timeout_secs",
            self.agent.session_timeout_secs,
            60,
            86_400,
        );
        range(
            &mut err,
            "agent.audit_retention_days",
            self.agent.audit_retention_days as u32,
            1,
            365,
        );
        for app in self
            .agent
            .allowed_apps
            .iter()
            .chain(self.agent.blocked_apps.iter())
        {
            if !valid_id(app) {
                err("agent.apps", format!("app id {app:?} is invalid"));
            }
        }
        for app in &self.agent.allowed_apps {
            if self.agent.blocked_apps.contains(app) {
                err(
                    "agent.apps",
                    format!("app {app:?} is both allowed and blocked"),
                );
            }
        }
        errors
    }

    pub fn is_valid(&self) -> bool {
        self.validate().is_empty()
    }

    /// Clamp ranges, normalize names, and drop entries that cannot
    /// be repaired (invalid/duplicate/reserved shortcuts, invalid
    /// app ids, allow+block overlaps keep the block). The result
    /// always validates clean.
    pub fn sanitized(mut self) -> Self {
        self.pointer.speed_pct = clamp_u16(self.pointer.speed_pct, 25, 300);
        self.pointer.accel_threshold_px = clamp_u16(self.pointer.accel_threshold_px, 1, 64);
        self.pointer.accel_factor_pct = clamp_u16(self.pointer.accel_factor_pct, 100, 400);
        self.pointer.scroll_lines = self.pointer.scroll_lines.clamp(1, 20);
        self.pointer.scroll_speed_pct = clamp_u16(self.pointer.scroll_speed_pct, 25, 300);
        self.pointer.double_click_ms = clamp_u16(self.pointer.double_click_ms, 200, 1000);

        self.touchpad.sensitivity_pct = clamp_u16(self.touchpad.sensitivity_pct, 25, 300);
        if self.touchpad.edge_scroll && self.touchpad.two_finger_scroll {
            self.touchpad.edge_scroll = false;
        }
        if self.touchpad.drag_lock {
            self.touchpad.tap_and_drag = true;
        }

        self.keyboard.layout = self.keyboard.layout.trim().to_ascii_lowercase();
        if !valid_id(&self.keyboard.layout) {
            self.keyboard.layout = "us".to_string();
        }
        self.keyboard.variant = self.keyboard.variant.trim().to_ascii_lowercase();
        if !self.keyboard.variant.is_empty() && !valid_id(&self.keyboard.variant) {
            self.keyboard.variant.clear();
        }
        self.keyboard.repeat_delay_ms = clamp_u16(self.keyboard.repeat_delay_ms, 100, 2000);
        self.keyboard.repeat_interval_ms = clamp_u16(self.keyboard.repeat_interval_ms, 10, 500);
        let mut seen_chords: Vec<KeyChord> = Vec::new();
        let mut seen_ids: Vec<String> = Vec::new();
        self.keyboard.shortcuts.retain(|s| {
            let plain_key = !s.chord.modifiers.any() && s.chord.key.chars().count() == 1;
            let ok = valid_id(&s.id)
                && !s.action.trim().is_empty()
                && !s.action.contains(['|', ';', '\n', '\r'])
                && !(s.enabled && (s.chord.is_reserved() || plain_key))
                && !seen_ids.contains(&s.id)
                && !(s.enabled && seen_chords.contains(&s.chord));
            if ok {
                seen_ids.push(s.id.clone());
                if s.enabled {
                    seen_chords.push(s.chord.clone());
                }
            }
            ok
        });

        self.pen.custom_exponent_pct = clamp_u16(self.pen.custom_exponent_pct, 25, 400);
        self.pen.min_pressure_pct = self.pen.min_pressure_pct.min(50);
        self.pen.max_pressure_pct = self.pen.max_pressure_pct.clamp(50, 100);
        if self.pen.min_pressure_pct >= self.pen.max_pressure_pct {
            self.pen.min_pressure_pct = self.pen.max_pressure_pct.saturating_sub(10);
        }
        self.pen.smoothing_pct = self.pen.smoothing_pct.min(95);

        self.touch.long_press_ms = clamp_u16(self.touch.long_press_ms, 250, 2000);
        self.touch.double_tap_ms = clamp_u16(self.touch.double_tap_ms, 150, 1000);
        if self.touch.double_tap_ms >= self.touch.long_press_ms {
            self.touch.double_tap_ms = self.touch.long_press_ms.saturating_sub(50).max(150);
            if self.touch.double_tap_ms >= self.touch.long_press_ms {
                self.touch.long_press_ms = self.touch.double_tap_ms + 50;
            }
        }
        self.touch.tap_radius_px = clamp_u16(self.touch.tap_radius_px, 4, 64);
        self.touch.scroll_speed_pct = clamp_u16(self.touch.scroll_speed_pct, 25, 300);

        if self.agent.enabled {
            // Fail closed rather than silently enabling unaudited
            // agent input: turn audit back on.
            self.agent.audit_enabled = true;
        }
        self.agent.max_actions_per_minute = clamp_u16(self.agent.max_actions_per_minute, 1, 6000);
        self.agent.session_timeout_secs = self.agent.session_timeout_secs.clamp(60, 86_400);
        self.agent.audit_retention_days = clamp_u16(self.agent.audit_retention_days, 1, 365);
        self.agent.audit_max_entries = self.agent.audit_max_entries.clamp(1, 1_000_000);
        let dedupe = |apps: &mut Vec<String>| {
            let mut seen: Vec<String> = Vec::new();
            apps.retain(|a| {
                let ok = valid_id(a) && !seen.contains(a);
                if ok {
                    seen.push(a.clone());
                }
                ok
            });
        };
        dedupe(&mut self.agent.allowed_apps);
        dedupe(&mut self.agent.blocked_apps);
        let blocked = self.agent.blocked_apps.clone();
        self.agent.allowed_apps.retain(|a| !blocked.contains(a));
        let mut seen: Vec<KeyChord> = Vec::new();
        self.agent.blocked_chords.retain(|c| {
            let ok = !seen.contains(c);
            if ok {
                seen.push(c.clone());
            }
            ok
        });
        self
    }

    // ----- flat config text -----

    pub fn to_config_text(&self) -> String {
        let p = &self.pointer;
        let t = &self.touchpad;
        let k = &self.keyboard;
        let pen = &self.pen;
        let touch = &self.touch;
        let a = &self.agent;
        let shortcuts = k
            .shortcuts
            .iter()
            .map(|s| format!("{}|{}|{}|{}", s.id, s.chord, s.action, s.enabled))
            .collect::<Vec<_>>()
            .join(";");
        let blocked_chords = a
            .blocked_chords
            .iter()
            .map(|c| c.to_string())
            .collect::<Vec<_>>()
            .join(";");
        format!(
            "# Crabby input settings (stored preferences)\n\
             pointer.speed_pct={}\n\
             pointer.accel_profile={}\n\
             pointer.accel_threshold_px={}\n\
             pointer.accel_factor_pct={}\n\
             pointer.natural_scroll={}\n\
             pointer.scroll_lines={}\n\
             pointer.scroll_speed_pct={}\n\
             pointer.horizontal_scroll={}\n\
             pointer.primary_button={}\n\
             pointer.double_click_ms={}\n\
             pointer.middle_click_emulation={}\n\
             touchpad.enabled={}\n\
             touchpad.tap_to_click={}\n\
             touchpad.tap_and_drag={}\n\
             touchpad.drag_lock={}\n\
             touchpad.two_finger_scroll={}\n\
             touchpad.edge_scroll={}\n\
             touchpad.natural_scroll={}\n\
             touchpad.disable_while_typing={}\n\
             touchpad.palm_rejection={}\n\
             touchpad.sensitivity_pct={}\n\
             touchpad.click_method={}\n\
             touchpad.swipe3_up={}\n\
             touchpad.swipe3_down={}\n\
             touchpad.swipe3_left={}\n\
             touchpad.swipe3_right={}\n\
             touchpad.swipe4_up={}\n\
             touchpad.swipe4_down={}\n\
             touchpad.swipe4_left={}\n\
             touchpad.swipe4_right={}\n\
             touchpad.pinch_in={}\n\
             touchpad.pinch_out={}\n\
             keyboard.layout={}\n\
             keyboard.variant={}\n\
             keyboard.repeat_enabled={}\n\
             keyboard.repeat_delay_ms={}\n\
             keyboard.repeat_interval_ms={}\n\
             keyboard.caps_lock={}\n\
             keyboard.num_lock_on_start={}\n\
             keyboard.shortcuts={shortcuts}\n\
             pen.enabled={}\n\
             pen.curve={}\n\
             pen.custom_exponent_pct={}\n\
             pen.min_pressure_pct={}\n\
             pen.max_pressure_pct={}\n\
             pen.smoothing_pct={}\n\
             pen.tilt_enabled={}\n\
             pen.barrel_button={}\n\
             pen.eraser={}\n\
             pen.palm_rejection={}\n\
             pen.relative_mode={}\n\
             touch.enabled={}\n\
             touch.feedback={}\n\
             touch.long_press_ms={}\n\
             touch.double_tap_ms={}\n\
             touch.tap_radius_px={}\n\
             touch.edge_gestures={}\n\
             touch.palm_rejection={}\n\
             touch.multi_touch={}\n\
             touch.scroll_speed_pct={}\n\
             agent.enabled={}\n\
             agent.pointer={}\n\
             agent.click={}\n\
             agent.scroll={}\n\
             agent.typing={}\n\
             agent.shortcuts={}\n\
             agent.gestures={}\n\
             agent.pen_touch={}\n\
             agent.change_settings={}\n\
             agent.confirm_sensitive={}\n\
             agent.max_actions_per_minute={}\n\
             agent.session_timeout_secs={}\n\
             agent.audit_enabled={}\n\
             agent.audit_retention_days={}\n\
             agent.audit_redact_text={}\n\
             agent.audit_max_entries={}\n\
             agent.allowed_apps={}\n\
             agent.blocked_apps={}\n\
             agent.blocked_chords={blocked_chords}\n",
            p.speed_pct,
            p.accel_profile,
            p.accel_threshold_px,
            p.accel_factor_pct,
            p.natural_scroll,
            p.scroll_lines,
            p.scroll_speed_pct,
            p.horizontal_scroll,
            p.primary_button,
            p.double_click_ms,
            p.middle_click_emulation,
            t.enabled,
            t.tap_to_click,
            t.tap_and_drag,
            t.drag_lock,
            t.two_finger_scroll,
            t.edge_scroll,
            t.natural_scroll,
            t.disable_while_typing,
            t.palm_rejection,
            t.sensitivity_pct,
            t.click_method,
            t.swipe3_up,
            t.swipe3_down,
            t.swipe3_left,
            t.swipe3_right,
            t.swipe4_up,
            t.swipe4_down,
            t.swipe4_left,
            t.swipe4_right,
            t.pinch_in,
            t.pinch_out,
            k.layout,
            k.variant,
            k.repeat_enabled,
            k.repeat_delay_ms,
            k.repeat_interval_ms,
            k.caps_lock,
            k.num_lock_on_start,
            pen.enabled,
            pen.curve,
            pen.custom_exponent_pct,
            pen.min_pressure_pct,
            pen.max_pressure_pct,
            pen.smoothing_pct,
            pen.tilt_enabled,
            pen.barrel_button,
            pen.eraser,
            pen.palm_rejection,
            pen.relative_mode,
            touch.enabled,
            touch.feedback,
            touch.long_press_ms,
            touch.double_tap_ms,
            touch.tap_radius_px,
            touch.edge_gestures,
            touch.palm_rejection,
            touch.multi_touch,
            touch.scroll_speed_pct,
            a.enabled,
            a.pointer,
            a.click,
            a.scroll,
            a.typing,
            a.shortcuts,
            a.gestures,
            a.pen_touch,
            a.change_settings,
            a.confirm_sensitive,
            a.max_actions_per_minute,
            a.session_timeout_secs,
            a.audit_enabled,
            a.audit_retention_days,
            a.audit_redact_text,
            a.audit_max_entries,
            a.allowed_apps.join(","),
            a.blocked_apps.join(","),
        )
    }

    /// Parse flat config text over the defaults. Returns the
    /// sanitized settings plus one warning per ignored line/value;
    /// never fails.
    pub fn from_config_text(text: &str) -> (Self, Vec<String>) {
        let mut s = InputSettings::default();
        let mut warnings: Vec<String> = Vec::new();
        for (idx, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                warnings.push(format!("line {}: expected key=value", idx + 1));
                continue;
            };
            let (key, value) = (key.trim(), value.trim());
            if !s.apply_config_value(key, value) {
                warnings.push(format!("line {}: ignored {key}={value}", idx + 1));
            }
        }
        (s.sanitized(), warnings)
    }

    /// Apply one `key=value` pair; false = unknown key or invalid
    /// value (caller warns, previous value kept).
    fn apply_config_value(&mut self, key: &str, value: &str) -> bool {
        macro_rules! set_bool {
            ($field:expr) => {
                match parse_bool(value) {
                    Some(v) => {
                        $field = v;
                        true
                    }
                    None => false,
                }
            };
        }
        macro_rules! set_int {
            ($field:expr, $ty:ty) => {
                // Oversized values saturate here and are clamped to
                // their valid range by `sanitized`, not rejected.
                match value.parse::<i64>() {
                    Ok(v) if v >= 0 => {
                        let cap = (<$ty>::MAX as u64).min(i64::MAX as u64) as i64;
                        $field = v.min(cap) as $ty;
                        true
                    }
                    _ => false,
                }
            };
        }
        macro_rules! set_enum {
            ($field:expr, $ty:ty) => {
                match <$ty>::from_str(value) {
                    Some(v) => {
                        $field = v;
                        true
                    }
                    None => false,
                }
            };
        }
        match key {
            "pointer.speed_pct" => set_int!(self.pointer.speed_pct, u16),
            "pointer.accel_profile" => set_enum!(self.pointer.accel_profile, AccelProfile),
            "pointer.accel_threshold_px" => set_int!(self.pointer.accel_threshold_px, u16),
            "pointer.accel_factor_pct" => set_int!(self.pointer.accel_factor_pct, u16),
            "pointer.natural_scroll" => set_bool!(self.pointer.natural_scroll),
            "pointer.scroll_lines" => set_int!(self.pointer.scroll_lines, u8),
            "pointer.scroll_speed_pct" => set_int!(self.pointer.scroll_speed_pct, u16),
            "pointer.horizontal_scroll" => set_bool!(self.pointer.horizontal_scroll),
            "pointer.primary_button" => set_enum!(self.pointer.primary_button, PrimaryButton),
            "pointer.double_click_ms" => set_int!(self.pointer.double_click_ms, u16),
            "pointer.middle_click_emulation" => {
                set_bool!(self.pointer.middle_click_emulation)
            }
            "touchpad.enabled" => set_bool!(self.touchpad.enabled),
            "touchpad.tap_to_click" => set_bool!(self.touchpad.tap_to_click),
            "touchpad.tap_and_drag" => set_bool!(self.touchpad.tap_and_drag),
            "touchpad.drag_lock" => set_bool!(self.touchpad.drag_lock),
            "touchpad.two_finger_scroll" => set_bool!(self.touchpad.two_finger_scroll),
            "touchpad.edge_scroll" => set_bool!(self.touchpad.edge_scroll),
            "touchpad.natural_scroll" => set_bool!(self.touchpad.natural_scroll),
            "touchpad.disable_while_typing" => {
                set_bool!(self.touchpad.disable_while_typing)
            }
            "touchpad.palm_rejection" => set_bool!(self.touchpad.palm_rejection),
            "touchpad.sensitivity_pct" => set_int!(self.touchpad.sensitivity_pct, u16),
            "touchpad.click_method" => set_enum!(self.touchpad.click_method, ClickMethod),
            "touchpad.swipe3_up" => set_enum!(self.touchpad.swipe3_up, GestureAction),
            "touchpad.swipe3_down" => set_enum!(self.touchpad.swipe3_down, GestureAction),
            "touchpad.swipe3_left" => set_enum!(self.touchpad.swipe3_left, GestureAction),
            "touchpad.swipe3_right" => set_enum!(self.touchpad.swipe3_right, GestureAction),
            "touchpad.swipe4_up" => set_enum!(self.touchpad.swipe4_up, GestureAction),
            "touchpad.swipe4_down" => set_enum!(self.touchpad.swipe4_down, GestureAction),
            "touchpad.swipe4_left" => set_enum!(self.touchpad.swipe4_left, GestureAction),
            "touchpad.swipe4_right" => set_enum!(self.touchpad.swipe4_right, GestureAction),
            "touchpad.pinch_in" => set_enum!(self.touchpad.pinch_in, GestureAction),
            "touchpad.pinch_out" => set_enum!(self.touchpad.pinch_out, GestureAction),
            "keyboard.layout" => {
                self.keyboard.layout = value.to_string();
                true
            }
            "keyboard.variant" => {
                self.keyboard.variant = value.to_string();
                true
            }
            "keyboard.repeat_enabled" => set_bool!(self.keyboard.repeat_enabled),
            "keyboard.repeat_delay_ms" => set_int!(self.keyboard.repeat_delay_ms, u16),
            "keyboard.repeat_interval_ms" => set_int!(self.keyboard.repeat_interval_ms, u16),
            "keyboard.caps_lock" => set_enum!(self.keyboard.caps_lock, CapsLockBehavior),
            "keyboard.num_lock_on_start" => set_bool!(self.keyboard.num_lock_on_start),
            "keyboard.shortcuts" => {
                if value.is_empty() {
                    self.keyboard.shortcuts.clear();
                    return true;
                }
                let mut parsed = Vec::new();
                for item in value.split(';') {
                    let parts: Vec<&str> = item.split('|').collect();
                    if parts.len() != 4 {
                        return false;
                    }
                    let Some(chord) = KeyChord::parse(parts[1]) else {
                        return false;
                    };
                    let Some(enabled) = parse_bool(parts[3]) else {
                        return false;
                    };
                    parsed.push(Shortcut {
                        id: parts[0].trim().to_string(),
                        chord,
                        action: parts[2].trim().to_string(),
                        enabled,
                    });
                }
                self.keyboard.shortcuts = parsed;
                true
            }
            "pen.enabled" => set_bool!(self.pen.enabled),
            "pen.curve" => set_enum!(self.pen.curve, PressureCurve),
            "pen.custom_exponent_pct" => set_int!(self.pen.custom_exponent_pct, u16),
            "pen.min_pressure_pct" => set_int!(self.pen.min_pressure_pct, u8),
            "pen.max_pressure_pct" => set_int!(self.pen.max_pressure_pct, u8),
            "pen.smoothing_pct" => set_int!(self.pen.smoothing_pct, u8),
            "pen.tilt_enabled" => set_bool!(self.pen.tilt_enabled),
            "pen.barrel_button" => set_enum!(self.pen.barrel_button, PenButtonAction),
            "pen.eraser" => set_enum!(self.pen.eraser, PenButtonAction),
            "pen.palm_rejection" => set_bool!(self.pen.palm_rejection),
            "pen.relative_mode" => set_bool!(self.pen.relative_mode),
            "touch.enabled" => set_bool!(self.touch.enabled),
            "touch.feedback" => set_bool!(self.touch.feedback),
            "touch.long_press_ms" => set_int!(self.touch.long_press_ms, u16),
            "touch.double_tap_ms" => set_int!(self.touch.double_tap_ms, u16),
            "touch.tap_radius_px" => set_int!(self.touch.tap_radius_px, u16),
            "touch.edge_gestures" => set_bool!(self.touch.edge_gestures),
            "touch.palm_rejection" => set_bool!(self.touch.palm_rejection),
            "touch.multi_touch" => set_bool!(self.touch.multi_touch),
            "touch.scroll_speed_pct" => set_int!(self.touch.scroll_speed_pct, u16),
            "agent.enabled" => set_bool!(self.agent.enabled),
            "agent.pointer" => set_enum!(self.agent.pointer, Permission),
            "agent.click" => set_enum!(self.agent.click, Permission),
            "agent.scroll" => set_enum!(self.agent.scroll, Permission),
            "agent.typing" => set_enum!(self.agent.typing, Permission),
            "agent.shortcuts" => set_enum!(self.agent.shortcuts, Permission),
            "agent.gestures" => set_enum!(self.agent.gestures, Permission),
            "agent.pen_touch" => set_enum!(self.agent.pen_touch, Permission),
            "agent.change_settings" => set_enum!(self.agent.change_settings, Permission),
            "agent.confirm_sensitive" => set_bool!(self.agent.confirm_sensitive),
            "agent.max_actions_per_minute" => {
                set_int!(self.agent.max_actions_per_minute, u16)
            }
            "agent.session_timeout_secs" => set_int!(self.agent.session_timeout_secs, u32),
            "agent.audit_enabled" => set_bool!(self.agent.audit_enabled),
            "agent.audit_retention_days" => set_int!(self.agent.audit_retention_days, u16),
            "agent.audit_redact_text" => set_bool!(self.agent.audit_redact_text),
            "agent.audit_max_entries" => set_int!(self.agent.audit_max_entries, usize),
            "agent.allowed_apps" => {
                self.agent.allowed_apps = split_list(value);
                true
            }
            "agent.blocked_apps" => {
                self.agent.blocked_apps = split_list(value);
                true
            }
            "agent.blocked_chords" => {
                if value.is_empty() {
                    self.agent.blocked_chords.clear();
                    return true;
                }
                let mut parsed = Vec::new();
                for item in value.split(';') {
                    let Some(chord) = KeyChord::parse(item) else {
                        return false;
                    };
                    parsed.push(chord);
                }
                self.agent.blocked_chords = parsed;
                true
            }
            _ => false,
        }
    }
}

fn split_list(value: &str) -> Vec<String> {
    if value.trim().is_empty() {
        Vec::new()
    } else {
        value
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    }
}

// ---------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn approx(a: f32, b: f32) -> bool {
        (a - b).abs() < 0.01
    }

    #[test]
    fn defaults_are_valid_and_agent_is_off() {
        let s = InputSettings::default();
        assert!(s.is_valid(), "{:?}", s.validate());
        assert!(!s.agent.enabled);
        assert_eq!(s.agent.change_settings, Permission::Deny);
        assert!(s.agent.audit_enabled && s.agent.audit_redact_text);
        assert_eq!(
            s.agent
                .authorize(&AgentRequest::new(AgentAction::Click))
                .decision,
            Permission::Deny
        );
    }

    #[test]
    fn pointer_speed_accel_and_scroll() {
        let mut p = PointerSettings {
            accel_profile: AccelProfile::Flat,
            speed_pct: 200,
            ..Default::default()
        };
        assert_eq!(p.apply_motion(3.0, -4.0), (6.0, -8.0));

        p.accel_profile = AccelProfile::Adaptive;
        p.speed_pct = 100;
        // Slow motion: no acceleration. Fast: bounded, >1x, <2x.
        assert_eq!(p.apply_motion(4.0, 0.0), (4.0, 0.0));
        let (fast, _) = p.apply_motion(80.0, 0.0);
        assert!(fast > 80.0 && fast < 160.0, "fast={fast}");
        let (faster, _) = p.apply_motion(800.0, 0.0);
        assert!(faster / 800.0 > fast / 80.0 && faster < 1600.0);

        // Scroll: wheel-up notch scrolls up (negative lines),
        // natural flips it, horizontal can be disabled.
        assert!(approx(p.scroll_delta(1.0, false), -3.0));
        p.natural_scroll = true;
        assert!(approx(p.scroll_delta(1.0, false), 3.0));
        p.horizontal_scroll = false;
        assert_eq!(p.scroll_delta(1.0, true), 0.0);

        assert!(p.is_double_click(300, 4.0));
        assert!(!p.is_double_click(900, 4.0));
        assert!(!p.is_double_click(300, 40.0));
    }

    #[test]
    fn touchpad_gestures_classify_and_map() {
        let mut t = TouchpadSettings::default();
        assert_eq!(
            TouchpadSettings::classify_swipe(3, 2.0, -60.0, 30.0),
            Some(Gesture::Swipe3Up)
        );
        assert_eq!(
            TouchpadSettings::classify_swipe(4, 70.0, 10.0, 30.0),
            Some(Gesture::Swipe4Right)
        );
        assert_eq!(TouchpadSettings::classify_swipe(3, 5.0, 5.0, 30.0), None);
        assert_eq!(TouchpadSettings::classify_swipe(2, 90.0, 0.0, 30.0), None);
        assert_eq!(
            TouchpadSettings::classify_pinch(1.4),
            Some(Gesture::PinchOut)
        );
        assert_eq!(TouchpadSettings::classify_pinch(1.05), None);

        assert_eq!(
            t.gesture_action(Gesture::Swipe3Up),
            GestureAction::ShowOverview
        );
        t.set_gesture(Gesture::PinchOut, GestureAction::ShowDesktop);
        assert_eq!(
            t.gesture_action(Gesture::PinchOut),
            GestureAction::ShowDesktop
        );
        t.enabled = false;
        assert_eq!(t.gesture_action(Gesture::Swipe3Up), GestureAction::None);
    }

    #[test]
    fn keyboard_chords_repeat_and_conflicts() {
        let chord = KeyChord::parse("shift+ctrl+t").unwrap();
        assert_eq!(chord.to_string(), "Ctrl+Shift+T");
        assert_eq!(chord, KeyChord::parse("Ctrl+Shift+T").unwrap());
        assert_eq!(
            KeyChord::parse("super+space").unwrap().to_string(),
            "Super+Space"
        );
        assert_eq!(KeyChord::parse("F5").unwrap().to_string(), "F5");
        assert!(KeyChord::parse("Ctrl+").is_none());
        assert!(KeyChord::parse("Ctrl+A+B").is_none());
        assert!(KeyChord::parse("F99").is_none());
        assert!(KeyChord::parse("Ctrl+Alt+Delete").unwrap().is_reserved());

        let mut k = KeyboardSettings::default();
        assert_eq!(k.repeat_count(399), 0);
        assert_eq!(k.repeat_count(400), 1);
        assert_eq!(k.repeat_count(400 + 33 * 10), 11);
        k.repeat_enabled = false;
        assert_eq!(k.repeat_count(10_000), 0);
        k.repeat_enabled = true;

        assert!(k
            .find_shortcut(&KeyChord::parse("Ctrl+Alt+T").unwrap())
            .is_some());
        k.shortcuts.push(Shortcut {
            id: "dupe".into(),
            chord: KeyChord::parse("ctrl+alt+t").unwrap(),
            action: "launch:other".into(),
            enabled: true,
        });
        assert_eq!(k.conflicts().len(), 1);
        // Sanitizing drops the later conflicting shortcut.
        let s = InputSettings {
            keyboard: k,
            ..Default::default()
        }
        .sanitized();
        assert!(s.is_valid(), "{:?}", s.validate());
        assert_eq!(s.keyboard.conflicts().len(), 0);
    }

    #[test]
    fn pen_pressure_curves_and_smoothing() {
        let mut pen = PenSettings {
            min_pressure_pct: 10,
            max_pressure_pct: 90,
            smoothing_pct: 0,
            ..Default::default()
        };
        assert_eq!(pen.map_pressure(0.05), 0.0);
        assert_eq!(pen.map_pressure(0.95), 1.0);
        assert!(approx(pen.map_pressure(0.5), 0.5)); // linear midpoint
        pen.curve = PressureCurve::Soft;
        assert!(pen.map_pressure(0.5) > 0.6);
        pen.curve = PressureCurve::Firm;
        assert!(pen.map_pressure(0.5) < 0.35);
        pen.curve = PressureCurve::Custom;
        pen.custom_exponent_pct = 100;
        assert!(approx(pen.map_pressure(0.5), 0.5));
        assert_eq!(pen.map_pressure(f32::NAN), 0.0);
        pen.enabled = false;
        assert_eq!(pen.map_pressure(0.5), 0.0);
        pen.enabled = true;
        pen.curve = PressureCurve::Linear;
        pen.smoothing_pct = 50;
        assert!(approx(pen.smooth_pressure(0.0, 0.5), 0.25));
    }

    #[test]
    fn touch_classification() {
        let t = TouchSettings::default();
        assert_eq!(t.classify_press(100, 2.0), TouchPress::Tap);
        assert_eq!(t.classify_press(600, 2.0), TouchPress::LongPress);
        assert_eq!(t.classify_press(100, 40.0), TouchPress::Drag);
        assert!(t.is_double_tap(250, 10.0));
        assert!(!t.is_double_tap(450, 10.0));
        assert!(!t.is_double_tap(250, 60.0));
    }

    #[test]
    fn agent_authorization_policy() {
        let mut a = AgentSettings {
            enabled: true,
            pointer: Permission::Allow,
            typing: Permission::Allow,
            shortcuts: Permission::Allow,
            ..Default::default()
        };
        let req = |action| AgentRequest::new(action);
        assert_eq!(
            a.authorize(&req(AgentAction::MovePointer)).decision,
            Permission::Allow
        );
        // Ask by default, deny for settings changes.
        assert_eq!(
            a.authorize(&req(AgentAction::Click)).decision,
            Permission::Ask
        );
        assert_eq!(
            a.authorize(&req(AgentAction::ChangeSettings)).decision,
            Permission::Deny
        );
        // Sensitive context degrades Allow to Ask.
        let mut sensitive = req(AgentAction::TypeText);
        sensitive.sensitive = true;
        assert_eq!(a.authorize(&sensitive).decision, Permission::Ask);
        // Expired session degrades to Ask.
        let mut old = req(AgentAction::MovePointer);
        old.session_age_secs = a.session_timeout_secs + 1;
        assert_eq!(a.authorize(&old).decision, Permission::Ask);
        // Rate limit denies outright.
        let mut burst = req(AgentAction::MovePointer);
        burst.actions_in_last_minute = a.max_actions_per_minute as u32;
        assert_eq!(a.authorize(&burst).decision, Permission::Deny);
        // Reserved and blocked chords deny even when shortcuts allow.
        let mut chord_req = req(AgentAction::KeyChord);
        chord_req.chord = KeyChord::parse("Ctrl+Alt+Delete");
        assert_eq!(a.authorize(&chord_req).decision, Permission::Deny);
        a.blocked_chords = vec![KeyChord::parse("Ctrl+Shift+Q").unwrap()];
        chord_req.chord = KeyChord::parse("ctrl+shift+q");
        assert_eq!(a.authorize(&chord_req).decision, Permission::Deny);
        // App allow/block lists.
        a.allowed_apps = vec!["crabbyfiles".into()];
        a.blocked_apps = vec!["bank".into()];
        let mut app_req = req(AgentAction::MovePointer);
        app_req.app = Some("firefox".into());
        assert_eq!(a.authorize(&app_req).decision, Permission::Deny);
        app_req.app = Some("crabbyfiles".into());
        assert_eq!(a.authorize(&app_req).decision, Permission::Allow);
        app_req.app = Some("bank".into());
        assert_eq!(a.authorize(&app_req).decision, Permission::Deny);
        // No audit, no agent input.
        a.audit_enabled = false;
        assert_eq!(
            a.authorize(&req(AgentAction::MovePointer)).decision,
            Permission::Deny
        );
    }

    #[test]
    fn audit_log_redacts_caps_and_prunes() {
        let a = AgentSettings {
            enabled: true,
            typing: Permission::Allow,
            ..Default::default()
        };
        let mut log = AuditLog::new(3);
        let req = AgentRequest::new(AgentAction::TypeText);
        let auth = a.authorize(&req);
        log.record(1_000_000, &req, &auth, "hunter2", true);
        assert_eq!(log.entries()[0].detail, "[redacted 7 chars]");
        log.record(1_000_000, &req, &auth, "visible", false);
        assert_eq!(log.entries()[1].detail, "visible");
        for i in 0..5 {
            log.record(1_000_000 + i, &req, &auth, "x", true);
        }
        assert_eq!(log.entries().len(), 3);
        // 30-day retention drops the old entries.
        let removed = log.prune(1_000_000 + 31 * 86_400, 30);
        assert_eq!(removed, 3);
        assert!(log.entries().is_empty());
    }

    #[test]
    fn config_round_trip() {
        let mut s = InputSettings::default();
        s.pointer.speed_pct = 140;
        s.pointer.primary_button = PrimaryButton::Right;
        s.touchpad.swipe3_up = GestureAction::OpenLauncher;
        s.keyboard.layout = "de".into();
        s.keyboard.caps_lock = CapsLockBehavior::Escape;
        s.pen.curve = PressureCurve::Soft;
        s.touch.long_press_ms = 650;
        s.agent.enabled = true;
        s.agent.typing = Permission::Allow;
        s.agent.allowed_apps = vec!["crabbyfiles".into(), "firefox".into()];
        s.agent.blocked_chords = vec![KeyChord::parse("Ctrl+Shift+Q").unwrap()];
        let text = s.to_config_text();
        let (back, warnings) = InputSettings::from_config_text(&text);
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(back, s.sanitized());
        assert!(back.is_valid());
    }

    #[test]
    fn corrupt_config_warns_and_falls_back() {
        let (s, warnings) = InputSettings::from_config_text(
            "pointer.speed_pct=99999\n\
             pointer.accel_profile=warp\n\
             bogus.key=1\n\
             not a setting\n\
             keyboard.layout=US\n\
             agent.enabled=true\n\
             agent.audit_enabled=false\n",
        );
        assert_eq!(warnings.len(), 3, "{warnings:?}");
        assert_eq!(s.pointer.speed_pct, 300); // clamped, not rejected
        assert_eq!(s.pointer.accel_profile, AccelProfile::Adaptive);
        assert_eq!(s.keyboard.layout, "us"); // normalized
                                             // Agent enabled forces audit back on (fail closed).
        assert!(s.agent.enabled && s.agent.audit_enabled);
        assert!(s.is_valid(), "{:?}", s.validate());
    }

    #[test]
    fn validation_reports_semantic_problems() {
        let mut s = InputSettings::default();
        s.pointer.speed_pct = 900;
        s.touchpad.edge_scroll = true; // conflicts with two-finger
        s.pen.min_pressure_pct = 60;
        s.pen.max_pressure_pct = 55;
        s.touch.double_tap_ms = 900; // >= long_press 500
        s.agent.enabled = true;
        s.agent.audit_enabled = false;
        s.agent.allowed_apps = vec!["bank".into()];
        s.agent.blocked_apps = vec!["bank".into()];
        s.keyboard.shortcuts.push(Shortcut {
            id: "bad".into(),
            chord: KeyChord::parse("Q").unwrap(), // plain key, no modifier
            action: "quit".into(),
            enabled: true,
        });
        let fields: Vec<String> = s.validate().iter().map(|e| e.field.clone()).collect();
        for expected in [
            "pointer.speed_pct",
            "touchpad.edge_scroll",
            "pen.min_pressure_pct",
            "touch.double_tap_ms",
            "agent.audit_enabled",
            "agent.apps",
            "keyboard.shortcuts",
        ] {
            assert!(
                fields.iter().any(|f| f == expected),
                "missing {expected}: {fields:?}"
            );
        }
        // Sanitized version always validates clean.
        let fixed = s.sanitized();
        assert!(fixed.is_valid(), "{:?}", fixed.validate());
        assert!(fixed.agent.audit_enabled);
        assert!(fixed.agent.allowed_apps.is_empty());
        assert!(fixed.keyboard.shortcuts.iter().all(|sc| sc.id != "bad"));
    }
}

// ---------------------------------------------------------------------
// Backend executor: apply input settings to the host (real argv)
// ---------------------------------------------------------------------
//
// Linux legs go through GNOME `gsettings` (peripherals schemas,
// read back) plus `setxkbmap` for the XKB layout; Windows through
// the HKCU Mouse/Keyboard registry values Explorer actually reads;
// macOS through `defaults`. Pen/touch and driver-specific touchpad
// tuning have no stock unprivileged host command, so those legs are
// refused with the reason (the Crabby compositor applies them
// itself) instead of being faked.

use crate::settings_backends::{valid_host_token, CommandRunner, HostApply, HostOutcome};
use crate::settings_personalization::OsKind;

/// Pointer speed percent (100 = default) as a GNOME `-1.0..=1.0`
/// speed / macOS scaling factor base.
pub fn gnome_pointer_speed(speed_pct: u16) -> f64 {
    ((f64::from(speed_pct) - 100.0) / 100.0).clamp(-1.0, 1.0)
}

pub fn apply_input_with(runner: &dyn CommandRunner, os: OsKind, s: &InputSettings) -> HostOutcome {
    let mut a = HostApply::new();
    let p = &s.pointer;
    let t = &s.touchpad;
    let k = &s.keyboard;
    match os {
        OsKind::Linux => {
            let mouse = "org.gnome.desktop.peripherals.mouse";
            a.gsettings(
                runner,
                "pointer speed",
                mouse,
                "speed",
                &format!("{:.2}", gnome_pointer_speed(p.speed_pct)),
            );
            a.gsettings(
                runner,
                "pointer accel profile",
                mouse,
                "accel-profile",
                match p.accel_profile {
                    AccelProfile::Flat => "flat",
                    AccelProfile::Adaptive | AccelProfile::Custom => "adaptive",
                },
            );
            if p.accel_profile == AccelProfile::Custom {
                a.leg_refused("custom accel ceiling",
                    "GNOME has no custom ceiling; adaptive profile applied, ceiling stays Crabby-only");
            }
            a.gsettings_bool(
                runner,
                "natural scroll",
                mouse,
                "natural-scroll",
                p.natural_scroll,
            );
            a.gsettings_bool(
                runner,
                "left-handed",
                mouse,
                "left-handed",
                p.primary_button == PrimaryButton::Right,
            );
            a.gsettings(
                runner,
                "double-click time",
                mouse,
                "double-click",
                &p.double_click_ms.to_string(),
            );
            a.gsettings_bool(
                runner,
                "middle-click emulation",
                mouse,
                "middle-click-emulation",
                p.middle_click_emulation,
            );
            let pad = "org.gnome.desktop.peripherals.touchpad";
            a.gsettings(
                runner,
                "touchpad enabled",
                pad,
                "send-events",
                if t.enabled { "enabled" } else { "disabled" },
            );
            a.gsettings_bool(runner, "tap to click", pad, "tap-to-click", t.tap_to_click);
            a.gsettings_bool(runner, "tap and drag", pad, "tap-and-drag", t.tap_and_drag);
            a.gsettings_bool(runner, "drag lock", pad, "tap-and-drag-lock", t.drag_lock);
            a.gsettings_bool(
                runner,
                "two-finger scroll",
                pad,
                "two-finger-scrolling-enabled",
                t.two_finger_scroll,
            );
            a.gsettings_bool(
                runner,
                "edge scroll",
                pad,
                "edge-scrolling-enabled",
                t.edge_scroll,
            );
            a.gsettings_bool(
                runner,
                "touchpad natural scroll",
                pad,
                "natural-scroll",
                t.natural_scroll,
            );
            a.gsettings_bool(
                runner,
                "disable while typing",
                pad,
                "disable-while-typing",
                t.disable_while_typing,
            );
            a.gsettings(
                runner,
                "touchpad speed",
                pad,
                "speed",
                &format!("{:.2}", gnome_pointer_speed(t.sensitivity_pct)),
            );
            a.gsettings(
                runner,
                "touchpad click method",
                pad,
                "click-method",
                match t.click_method {
                    ClickMethod::ButtonAreas => "areas",
                    ClickMethod::ClickFinger => "fingers",
                },
            );
            a.leg_refused(
                "touchpad gestures",
                "GNOME exposes no stock gesture-action setting; Crabby compositor applies them",
            );
            let kb = "org.gnome.desktop.peripherals.keyboard";
            a.gsettings_bool(runner, "key repeat", kb, "repeat", k.repeat_enabled);
            a.gsettings(
                runner,
                "repeat delay",
                kb,
                "delay",
                &k.repeat_delay_ms.to_string(),
            );
            a.gsettings(
                runner,
                "repeat interval",
                kb,
                "repeat-interval",
                &k.repeat_interval_ms.to_string(),
            );
            a.gsettings_bool(
                runner,
                "num lock state",
                kb,
                "numlock-state",
                k.num_lock_on_start,
            );
            // Layout via setxkbmap (X11/XWayland) + caps remap via
            // GNOME xkb-options (Wayland session).
            if valid_host_token(&k.layout) && (k.variant.is_empty() || valid_host_token(&k.variant))
            {
                if k.variant.is_empty() {
                    a.command(runner, "keyboard layout", &["setxkbmap", &k.layout]);
                } else {
                    a.command(
                        runner,
                        "keyboard layout",
                        &["setxkbmap", &k.layout, "-variant", &k.variant],
                    );
                }
            } else {
                a.leg_refused("keyboard layout", "layout/variant is not a safe XKB token");
            }
            a.gsettings(
                runner,
                "caps lock behavior",
                "org.gnome.desktop.input-sources",
                "xkb-options",
                match k.caps_lock {
                    CapsLockBehavior::Caps => "[]",
                    CapsLockBehavior::Ctrl => "['caps:ctrl_modifier']",
                    CapsLockBehavior::Escape => "['caps:escape']",
                    CapsLockBehavior::Disabled => "['caps:none']",
                },
            );
        }
        OsKind::Windows => {
            let mouse = r"HKCU\Control Panel\Mouse";
            a.reg_string(
                runner,
                "swap mouse buttons",
                mouse,
                "SwapMouseButtons",
                if p.primary_button == PrimaryButton::Right {
                    "1"
                } else {
                    "0"
                },
            );
            a.reg_string(
                runner,
                "double-click speed",
                mouse,
                "DoubleClickSpeed",
                &p.double_click_ms.to_string(),
            );
            a.reg_string(
                runner,
                "wheel scroll lines",
                mouse,
                "WheelScrollLines",
                &p.scroll_lines.to_string(),
            );
            // Enhance pointer precision: MouseSpeed 0 = flat, 1 =
            // adaptive with the classic thresholds.
            let (speed, t1, t2) = match p.accel_profile {
                AccelProfile::Flat => ("0", "0", "0"),
                AccelProfile::Adaptive | AccelProfile::Custom => ("1", "6", "10"),
            };
            a.reg_string(runner, "pointer accel", mouse, "MouseSpeed", speed);
            a.reg_string(
                runner,
                "pointer accel threshold 1",
                mouse,
                "MouseThreshold1",
                t1,
            );
            a.reg_string(
                runner,
                "pointer accel threshold 2",
                mouse,
                "MouseThreshold2",
                t2,
            );
            if p.accel_profile == AccelProfile::Custom {
                a.leg_refused(
                    "custom accel ceiling",
                    "Windows has no custom ceiling value; adaptive thresholds applied",
                );
            }
            a.leg_refused(
                "pointer speed percent",
                "Windows pointer speed is a binary MouseSensitivity curve Crabby does not rewrite",
            );
            a.leg_refused("natural scroll",
                "Windows scroll direction is per-device (FlipFlopWheel, admin/driver); not rewritten");
            let kb = r"HKCU\Control Panel\Keyboard";
            // KeyboardDelay 0..=3 (~250ms steps), KeyboardSpeed 0..=31.
            let delay = ((u32::from(k.repeat_delay_ms).saturating_sub(250)) / 250).min(3);
            let speed = (31u32)
                .saturating_sub(u32::from(k.repeat_interval_ms) / 16)
                .min(31);
            a.reg_string(
                runner,
                "keyboard delay",
                kb,
                "KeyboardDelay",
                &delay.to_string(),
            );
            a.reg_string(
                runner,
                "keyboard speed",
                kb,
                "KeyboardSpeed",
                &speed.to_string(),
            );
            a.leg_refused(
                "touchpad settings",
                "Windows precision-touchpad values are driver/OEM specific; not rewritten",
            );
            a.leg_refused(
                "keyboard layout",
                "Windows layout switching needs the language profile APIs, no stock command",
            );
        }
        OsKind::MacOs => {
            let g = "NSGlobalDomain";
            a.defaults(
                runner,
                "mouse scaling",
                g,
                "com.apple.mouse.scaling",
                "-float",
                &format!("{:.2}", (f64::from(p.speed_pct) / 100.0).clamp(0.0, 3.0)),
            );
            a.defaults_bool(
                runner,
                "natural scroll",
                g,
                "com.apple.swipescrolldirection",
                p.natural_scroll,
            );
            a.defaults(
                runner,
                "double-click threshold",
                g,
                "com.apple.mouse.doubleClickThreshold",
                "-float",
                &format!("{:.2}", f64::from(p.double_click_ms) / 1000.0),
            );
            a.defaults(
                runner,
                "trackpad scaling",
                g,
                "com.apple.trackpad.scaling",
                "-float",
                &format!(
                    "{:.2}",
                    (f64::from(t.sensitivity_pct) / 100.0).clamp(0.0, 3.0)
                ),
            );
            a.defaults_bool(
                runner,
                "tap to click",
                "com.apple.AppleMultitouchTrackpad",
                "Clicking",
                t.tap_to_click,
            );
            a.defaults_bool(
                runner,
                "two-finger scroll",
                "com.apple.AppleMultitouchTrackpad",
                "TrackpadScroll",
                t.two_finger_scroll,
            );
            // InitialKeyRepeat/KeyRepeat are in 15ms units.
            a.defaults(
                runner,
                "initial key repeat",
                g,
                "InitialKeyRepeat",
                "-int",
                &(u32::from(k.repeat_delay_ms) / 15).max(1).to_string(),
            );
            a.defaults(
                runner,
                "key repeat",
                g,
                "KeyRepeat",
                "-int",
                &(u32::from(k.repeat_interval_ms) / 15).max(1).to_string(),
            );
            a.leg_refused(
                "primary button",
                "macOS primary-button swap has no defaults key Crabby can verify",
            );
            a.leg_refused(
                "keyboard layout",
                "macOS input-source selection is a plist of source dicts; not rewritten",
            );
            a.leg_refused(
                "touchpad gestures",
                "macOS gesture actions live in protected trackpad plists; not rewritten",
            );
        }
        OsKind::Other => {
            a.leg_refused("input settings", "no host input backend known for this OS");
        }
    }
    if os != OsKind::Other {
        a.leg_refused(
            "pen settings",
            "no stock unprivileged host pen setting; Crabby compositor applies them",
        );
        a.leg_refused(
            "touch settings",
            "no stock unprivileged host touch setting; Crabby compositor applies them",
        );
    }
    a.finish("Input")
}

#[cfg(test)]
mod executor_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, HostStatus, MockRunner};

    fn gsettings_mock(pairs: &[(&str, &str, &str)]) -> MockRunner {
        // (schema, key, value) -> set ok + get returns value
        let mut m = MockRunner::new();
        for (schema, key, value) in pairs {
            m = m
                .on(
                    &["gsettings", "set", schema, key, value],
                    CommandOutput::ok(""),
                )
                .on(
                    &["gsettings", "get", schema, key],
                    CommandOutput::ok(format!("{value}\n")),
                );
        }
        m
    }

    #[test]
    fn linux_input_applies_gsettings_legs_with_read_back() {
        let s = InputSettings::default();
        // Build the mock from the argv the executor actually tries:
        // first pass with an empty mock records every set attempt.
        let probe = apply_input_with(&MockRunner::new(), OsKind::Linux, &s);
        let mut pairs: Vec<(String, String, String)> = Vec::new();
        for argv in &probe.attempted {
            if argv.len() == 5 && argv[0] == "gsettings" && argv[1] == "set" {
                pairs.push((argv[2].clone(), argv[3].clone(), argv[4].clone()));
            }
        }
        assert!(pairs.len() >= 15, "expected many gsettings legs: {pairs:?}");
        let refs: Vec<(&str, &str, &str)> = pairs
            .iter()
            .map(|(a, b, c)| (a.as_str(), b.as_str(), c.as_str()))
            .collect();
        let mock = gsettings_mock(&refs).on(
            &["setxkbmap", s.keyboard.layout.as_str()],
            CommandOutput::ok(""),
        );
        let out = apply_input_with(&mock, OsKind::Linux, &s);
        // Everything except the honestly-refused gesture/pen/touch
        // legs applied.
        assert_eq!(out.status, HostStatus::Partial, "{}", out.message);
        assert!(out.applied_legs >= 16, "{}", out.message);
        assert!(out.message.contains("pen settings"), "{}", out.message);
    }

    #[test]
    fn windows_and_mac_input_legs_and_refusals() {
        let s = InputSettings::default();
        let out = apply_input_with(&MockRunner::new(), OsKind::Windows, &s);
        assert_eq!(out.status, HostStatus::Unavailable, "{}", out.message);
        assert!(out.attempted.iter().all(|a| a[0] == "reg"));
        assert!(out.message.contains("touchpad settings"), "{}", out.message);

        let mock = MockRunner::new().on(
            &[
                "reg",
                "add",
                r"HKCU\Control Panel\Mouse",
                "/v",
                "SwapMouseButtons",
                "/t",
                "REG_SZ",
                "/d",
                "0",
                "/f",
            ],
            CommandOutput::ok(""),
        );
        let out = apply_input_with(&mock, OsKind::Windows, &s);
        assert_eq!(out.status, HostStatus::Partial, "{}", out.message);
        assert_eq!(out.applied_legs, 1);

        let out = apply_input_with(&MockRunner::new(), OsKind::MacOs, &s);
        assert!(out.attempted.iter().all(|a| a[0] == "defaults"));
        assert!(out.message.contains("keyboard layout"), "{}", out.message);

        let out = apply_input_with(&MockRunner::new(), OsKind::Other, &s);
        assert_eq!(out.status, HostStatus::Refused);
        assert!(out.attempted.is_empty());
    }

    #[test]
    fn unsafe_layout_token_is_refused_not_spawned() {
        let mut s = InputSettings::default();
        s.keyboard.layout = "us; rm -rf".into();
        let out = apply_input_with(&MockRunner::new(), OsKind::Linux, &s);
        assert!(
            out.message.contains("not a safe XKB token"),
            "{}",
            out.message
        );
        assert!(out.attempted.iter().all(|a| a[0] != "setxkbmap"));
    }
}
#[cfg(test)]
mod proof13_tests {
    use super::*;

    #[test]
    fn proof13_classify_swipe_non_finite_travel_is_no_gesture() {
        assert_eq!(
            TouchpadSettings::classify_swipe(3, f32::NAN, f32::NAN, 30.0),
            None
        );
        assert_eq!(
            TouchpadSettings::classify_swipe(3, f32::INFINITY, 0.0, 30.0),
            None
        );
        assert_eq!(
            TouchpadSettings::classify_swipe(3, 60.0, 0.0, f32::NAN),
            None
        );
    }
}
