//! Accessibility settings model: high contrast, reduced motion,
//! reduced transparency, text scaling, focus indicator, and
//! keyboard-input aids (sticky / slow / bounce keys).
//!
//! Until now these were scattered: a `reduced_motion: bool`
//! threaded through animation and menu code, text scale inside
//! [`crate::density::UiScaleSettings`], contrast only as a WCAG-AA
//! property of the base themes, and no high-contrast mode at all.
//! This module is the one settings object a Settings page edits,
//! the shell persists, and every surface resolves against the
//! host OS's own accessibility preferences.
//!
//! Rules that matter:
//! * **Explicit user choice beats the system.** Each preference is
//!   `System | On | Off` (or a concrete theme); `System` follows
//!   [`SystemPreferences`] sampled from the host (Windows
//!   `SPI_GETHIGHCONTRAST` / animation settings, macOS
//!   `accessibilityDisplayShouldReduceMotion`, GNOME
//!   `org.gnome.desktop.a11y` / `enable-animations`).
//! * **High contrast is a palette, not a filter.** Four palettes
//!   in the Windows 11 family (Night Sky, Aquatic, Desert, Dusk)
//!   replace every theme token with opaque colours, force strong
//!   borders, and invert selection. Every text token clears
//!   WCAG AAA 7:1 on every surface it can sit on — enforced by
//!   test, not by eyeball.
//! * **Reduced motion removes motion, not feedback.** Durations
//!   collapse to zero (state changes are instant, hover fades
//!   snap — the behaviour `animation` already implements), while
//!   progress and focus remain fully visible.
//! * **Config is forgiving.** `key=value` text, unknown keys
//!   ignored, values clamped: a hand-edited or downgrade-written
//!   file can never put the UI in a broken state.

use foundation::{Color, Rect};

use crate::density::{Density, UiScaleSettings};
use crate::theme::{Theme, ThemeKind};

// ---------- preference tri-state ----------

/// A boolean accessibility preference with a "follow the OS"
/// state. The default for every preference is `System`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Preference {
    #[default]
    System,
    On,
    Off,
}

impl Preference {
    pub fn resolve(self, system_value: bool) -> bool {
        match self {
            Preference::System => system_value,
            Preference::On => true,
            Preference::Off => false,
        }
    }
    pub fn id(self) -> &'static str {
        match self {
            Preference::System => "system",
            Preference::On => "on",
            Preference::Off => "off",
        }
    }
    pub fn from_id(id: &str) -> Option<Self> {
        match id.trim().to_ascii_lowercase().as_str() {
            "system" | "auto" | "default" => Some(Preference::System),
            "on" | "true" | "yes" | "1" | "reduce" | "always" => Some(Preference::On),
            "off" | "false" | "no" | "0" | "never" => Some(Preference::Off),
            _ => None,
        }
    }
    /// Cycle System -> On -> Off -> System (settings-row click).
    pub fn cycled(self) -> Self {
        match self {
            Preference::System => Preference::On,
            Preference::On => Preference::Off,
            Preference::Off => Preference::System,
        }
    }
}

/// Accessibility preferences sampled from the host OS. The
/// platform layer fills this in; the model stays pure.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct SystemPreferences {
    pub high_contrast: bool,
    pub reduced_motion: bool,
    pub reduced_transparency: bool,
    /// Host text-scale percentage (100 = none), when the host
    /// reports one (Windows text-size slider, GNOME
    /// text-scaling-factor x100, macOS preferred reading size).
    pub text_scale_pct: Option<u16>,
}

// ---------- high contrast ----------

/// High-contrast palettes, in the Windows 11 contrast-theme
/// family: two dark (Night Sky, Aquatic, Dusk) and one light
/// (Desert). Each is a complete token set, not a tint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HighContrastTheme {
    /// Black background, white text, yellow links/highlights.
    NightSky,
    /// Deep navy background, pale text, aqua highlights.
    Aquatic,
    /// Warm paper background, near-black text, dark blue links.
    Desert,
    /// Dark plum background, warm white text, amber highlights.
    Dusk,
}

impl HighContrastTheme {
    pub const ALL: [HighContrastTheme; 4] = [
        HighContrastTheme::NightSky,
        HighContrastTheme::Aquatic,
        HighContrastTheme::Desert,
        HighContrastTheme::Dusk,
    ];
    pub fn id(self) -> &'static str {
        match self {
            HighContrastTheme::NightSky => "night-sky",
            HighContrastTheme::Aquatic => "aquatic",
            HighContrastTheme::Desert => "desert",
            HighContrastTheme::Dusk => "dusk",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            HighContrastTheme::NightSky => "Night Sky",
            HighContrastTheme::Aquatic => "Aquatic",
            HighContrastTheme::Desert => "Desert",
            HighContrastTheme::Dusk => "Dusk",
        }
    }
    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|t| t.id() == id.trim().to_ascii_lowercase())
    }
    pub fn is_dark(self) -> bool {
        !matches!(self, HighContrastTheme::Desert)
    }

    fn palette(self) -> HcPalette {
        let hex = |v: u32| Color::from_argb_u32(0xff00_0000 | v);
        match self {
            HighContrastTheme::NightSky => HcPalette {
                background: hex(0x000000),
                surface: hex(0x000000),
                content: hex(0x000000),
                control: hex(0x000000),
                control_hover: hex(0x1a1a1a),
                control_pressed: hex(0x333333),
                surface_hover: hex(0x1a1a1a),
                // Selection inverts: yellow fill, black text is
                // carried by `accent_text`; row text stays white on
                // the dark selection edge — see apply().
                surface_selected: hex(0x333300),
                border: hex(0xffffff),
                text: hex(0xffffff),
                text_muted: hex(0xf2f2f2),
                text_faint: hex(0xe6e6e6),
                accent: hex(0xffff00),
                accent_hover: hex(0xffff66),
                accent_pressed: hex(0xe6e600),
                accent_text: hex(0x000000),
                danger: hex(0xffb8b8),
                danger_text: hex(0x000000),
            },
            HighContrastTheme::Aquatic => HcPalette {
                background: hex(0x0a1a2f),
                surface: hex(0x0d2138),
                content: hex(0x081527),
                control: hex(0x0d2138),
                control_hover: hex(0x16324f),
                control_pressed: hex(0x1f4266),
                surface_hover: hex(0x16324f),
                surface_selected: hex(0x0e3a4a),
                border: hex(0xbfe3ff),
                text: hex(0xffffff),
                text_muted: hex(0xeaf6ff),
                text_faint: hex(0xd9efff),
                accent: hex(0x4de3ff),
                accent_hover: hex(0x80ecff),
                accent_pressed: hex(0x2bc4e6),
                accent_text: hex(0x00222b),
                danger: hex(0xffb3b3),
                danger_text: hex(0x2b0000),
            },
            HighContrastTheme::Desert => HcPalette {
                background: hex(0xfdf6e3),
                surface: hex(0xfffaf0),
                content: hex(0xffffff),
                control: hex(0xffffff),
                control_hover: hex(0xf5ead0),
                control_pressed: hex(0xe8d9b0),
                surface_hover: hex(0xf5ead0),
                surface_selected: hex(0xffe9a8),
                border: hex(0x3d2c00),
                text: hex(0x1a1200),
                text_muted: hex(0x2e2100),
                text_faint: hex(0x3d2c00),
                accent: hex(0x0033aa),
                accent_hover: hex(0x002a8c),
                accent_pressed: hex(0x002266),
                accent_text: hex(0xffffff),
                danger: hex(0x9b0000),
                danger_text: hex(0xffffff),
            },
            HighContrastTheme::Dusk => HcPalette {
                background: hex(0x1d1025),
                surface: hex(0x261636),
                content: hex(0x180c20),
                control: hex(0x261636),
                control_hover: hex(0x37204d),
                control_pressed: hex(0x472a63),
                surface_hover: hex(0x37204d),
                surface_selected: hex(0x4a2a12),
                border: hex(0xffe8c8),
                text: hex(0xfff8ee),
                text_muted: hex(0xfff1dd),
                text_faint: hex(0xffe8c8),
                accent: hex(0xffb340),
                accent_hover: hex(0xffc266),
                accent_pressed: hex(0xe69a26),
                accent_text: hex(0x2b1600),
                danger: hex(0xffbcbc),
                danger_text: hex(0x2b0000),
            },
        }
    }

    /// Replace every colour token of `theme` with this palette.
    /// Geometry (density, padding, radii, font size) is preserved;
    /// radii shrink slightly because high-contrast boundaries read
    /// better with squarer corners, and every surface is opaque —
    /// translucency is exactly what high contrast removes.
    pub fn apply(self, mut theme: Theme) -> Theme {
        let p = self.palette();
        theme.kind = if self.is_dark() {
            ThemeKind::Dark
        } else {
            ThemeKind::Light
        };
        theme.background = p.background;
        theme.surface = p.surface;
        theme.content = p.content;
        theme.control = p.control;
        theme.control_hover = p.control_hover;
        theme.control_pressed = p.control_pressed;
        theme.surface_hover = p.surface_hover;
        theme.surface_selected = p.surface_selected;
        theme.border = p.border;
        theme.text = p.text;
        theme.text_muted = p.text_muted;
        theme.text_faint = p.text_faint;
        theme.accent = p.accent;
        theme.accent_hover = p.accent_hover;
        theme.accent_pressed = p.accent_pressed;
        theme.accent_text = p.accent_text;
        // Focus ring is the highlight itself (maximum contrast
        // against every surface, WCAG 2.4.13); dividers are as
        // strong as borders — in high contrast a hairline that
        // disappears is a boundary that disappears. Disabled
        // text stays legible (muted token): HC users still need
        // to read why a control is unavailable. Shadow is
        // opaque black; elevation reads from the border.
        theme.focus_ring = p.accent;
        theme.divider = p.border;
        theme.text_disabled = p.text_muted;
        theme.shadow = Color::BLACK;
        theme.danger = p.danger;
        theme.danger_text = p.danger_text;
        theme.radius_sm = theme.radius_sm.min(4.0);
        theme.radius_md = theme.radius_md.min(6.0);
        theme.radius_lg = theme.radius_lg.min(8.0);
        theme
    }

    /// The focus-ring colour for this palette (the highlight).
    pub fn focus_color(self) -> Color {
        self.palette().accent
    }
}

struct HcPalette {
    background: Color,
    surface: Color,
    content: Color,
    control: Color,
    control_hover: Color,
    control_pressed: Color,
    surface_hover: Color,
    surface_selected: Color,
    border: Color,
    text: Color,
    text_muted: Color,
    text_faint: Color,
    accent: Color,
    accent_hover: Color,
    accent_pressed: Color,
    accent_text: Color,
    danger: Color,
    danger_text: Color,
}

/// Contrast mode: off, follow the system (dark palette when the
/// host reports high contrast), or a chosen palette.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ContrastMode {
    #[default]
    System,
    Off,
    Theme(HighContrastTheme),
}

impl ContrastMode {
    pub fn resolve(self, system: &SystemPreferences) -> Option<HighContrastTheme> {
        match self {
            ContrastMode::System => {
                if system.high_contrast {
                    Some(HighContrastTheme::NightSky)
                } else {
                    None
                }
            }
            ContrastMode::Off => None,
            ContrastMode::Theme(t) => Some(t),
        }
    }
    pub fn id(self) -> String {
        match self {
            ContrastMode::System => "system".into(),
            ContrastMode::Off => "off".into(),
            ContrastMode::Theme(t) => t.id().into(),
        }
    }
    pub fn from_id(id: &str) -> Option<Self> {
        match id.trim().to_ascii_lowercase().as_str() {
            "system" | "auto" => Some(ContrastMode::System),
            "off" | "none" | "false" => Some(ContrastMode::Off),
            other => HighContrastTheme::from_id(other).map(ContrastMode::Theme),
        }
    }
}

// ---------- text scaling presets ----------

/// Named text-size presets for a Settings slider's tick labels.
/// The underlying value stays the continuous
/// [`UiScaleSettings::text_scale_pct`] (80-225%, 5% steps).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextSizePreset {
    Small,
    Default,
    Large,
    ExtraLarge,
    Huge,
}

impl TextSizePreset {
    pub const ALL: [TextSizePreset; 5] = [
        TextSizePreset::Small,
        TextSizePreset::Default,
        TextSizePreset::Large,
        TextSizePreset::ExtraLarge,
        TextSizePreset::Huge,
    ];
    pub fn pct(self) -> u16 {
        match self {
            TextSizePreset::Small => 90,
            TextSizePreset::Default => 100,
            TextSizePreset::Large => 125,
            TextSizePreset::ExtraLarge => 150,
            TextSizePreset::Huge => 200,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            TextSizePreset::Small => "Small",
            TextSizePreset::Default => "Default",
            TextSizePreset::Large => "Large",
            TextSizePreset::ExtraLarge => "Extra large",
            TextSizePreset::Huge => "Huge",
        }
    }
    /// Nearest preset for a continuous percentage.
    pub fn nearest(pct: u16) -> Self {
        Self::ALL
            .into_iter()
            .min_by_key(|p| (p.pct() as i32 - pct as i32).abs())
            .unwrap()
    }
}

// ---------- focus indicator ----------

/// Focus-ring appearance. Windows lets users thicken the ring;
/// WCAG 2.4.13 (focus appearance) wants at least a 2px perimeter
/// with 3:1 contrast against adjacent colours.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FocusIndicator {
    /// Ring thickness in logical pixels, 1..=4.
    pub thickness: f32,
    /// Gap between the control edge and the ring.
    pub offset: f32,
    /// Show the ring even after pointer focus.
    pub always_visible: bool,
}

impl Default for FocusIndicator {
    fn default() -> Self {
        Self {
            thickness: 2.0,
            offset: 2.0,
            always_visible: false,
        }
    }
}

impl FocusIndicator {
    pub fn new(thickness: f32, offset: f32, always_visible: bool) -> Self {
        // `f32::clamp` passes NaN through, and a NaN thickness
        // would poison every ring rect (and make settings diffs
        // report a change forever, since NaN != NaN). Non-finite
        // input falls back to the defaults.
        let d = Self::default();
        Self {
            thickness: if thickness.is_finite() {
                thickness.clamp(1.0, 4.0)
            } else {
                d.thickness
            },
            offset: if offset.is_finite() {
                offset.clamp(0.0, 6.0)
            } else {
                d.offset
            },
            always_visible,
        }
    }
    /// The rect to stroke for a control at `bounds`.
    pub fn ring_rect(&self, bounds: Rect) -> Rect {
        let grow = self.offset + self.thickness / 2.0;
        Rect::new(
            bounds.x() - grow,
            bounds.y() - grow,
            bounds.width() + grow * 2.0,
            bounds.height() + grow * 2.0,
        )
    }
    /// Corner radius for the ring given the control's radius.
    pub fn ring_radius(&self, control_radius: f32) -> f32 {
        let base = if control_radius.is_finite() {
            control_radius.max(0.0)
        } else {
            0.0
        };
        base + self.offset + self.thickness / 2.0
    }
}

// ---------- keyboard input aids ----------

/// Modifier keys sticky-keys can latch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Modifier {
    Shift,
    Control,
    Alt,
    Super,
}

impl Modifier {
    pub const ALL: [Modifier; 4] = [
        Modifier::Shift,
        Modifier::Control,
        Modifier::Alt,
        Modifier::Super,
    ];
    fn bit(self) -> u8 {
        match self {
            Modifier::Shift => 1,
            Modifier::Control => 2,
            Modifier::Alt => 4,
            Modifier::Super => 8,
        }
    }
}

/// Sticky keys state machine (Windows semantics): tap a modifier
/// once to latch it for the next key, twice to lock it until
/// tapped again, a third tap releases. Lets one-finger / mouth-
/// stick users produce Ctrl+Shift+N sequentially.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StickyKeys {
    latched: u8,
    locked: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StickyState {
    Off,
    Latched,
    Locked,
}

impl StickyKeys {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn state(&self, m: Modifier) -> StickyState {
        if self.locked & m.bit() != 0 {
            StickyState::Locked
        } else if self.latched & m.bit() != 0 {
            StickyState::Latched
        } else {
            StickyState::Off
        }
    }
    /// A modifier key was tapped (pressed and released alone).
    pub fn tap(&mut self, m: Modifier) -> StickyState {
        match self.state(m) {
            StickyState::Off => self.latched |= m.bit(),
            StickyState::Latched => {
                self.latched &= !m.bit();
                self.locked |= m.bit();
            }
            StickyState::Locked => self.locked &= !m.bit(),
        }
        self.state(m)
    }
    /// Modifiers currently in effect for the next key press.
    pub fn active(&self) -> Vec<Modifier> {
        Modifier::ALL
            .into_iter()
            .filter(|m| self.state(*m) != StickyState::Off)
            .collect()
    }
    /// A non-modifier key was pressed: latched modifiers are
    /// consumed, locked ones persist. Returns the modifiers that
    /// applied to that key.
    pub fn consume_for_key(&mut self) -> Vec<Modifier> {
        let active = self.active();
        self.latched = 0;
        active
    }
    pub fn clear(&mut self) {
        self.latched = 0;
        self.locked = 0;
    }
    pub fn any_active(&self) -> bool {
        self.latched != 0 || self.locked != 0
    }
}

/// Slow keys + bounce keys filter. Slow keys: a key must be held
/// for `accept_delay_ms` before it registers (tremor / accidental
/// brushes are ignored). Bounce keys: a repeat of the same key
/// within `bounce_window_ms` of its release is ignored. Both are
/// pure time-based filters over a caller-supplied clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyFilter {
    pub slow_keys: bool,
    pub accept_delay_ms: u64,
    pub bounce_keys: bool,
    pub bounce_window_ms: u64,
}

impl Default for KeyFilter {
    fn default() -> Self {
        Self {
            slow_keys: false,
            accept_delay_ms: 500,
            bounce_keys: false,
            bounce_window_ms: 500,
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct KeyFilterState {
    down_since: Option<(u32, u64)>,
    last_release: Option<(u32, u64)>,
    accepted: bool,
}

impl KeyFilter {
    pub fn clamped(self) -> Self {
        Self {
            accept_delay_ms: self.accept_delay_ms.clamp(50, 5000),
            bounce_window_ms: self.bounce_window_ms.clamp(50, 5000),
            ..self
        }
    }
    /// Key went down. Returns true when the press should register
    /// immediately (filter off, or bounce window passed and slow
    /// keys off).
    pub fn key_down(&self, state: &mut KeyFilterState, key: u32, now_ms: u64) -> bool {
        // Auto-repeat of the key already tracked must not restart
        // the slow-keys accept timer (holding a key would then
        // never mature it) nor re-run the bounce check.
        if state.down_since.is_some_and(|(k, _)| k == key) {
            return state.accepted;
        }
        if self.bounce_keys {
            if let Some((last_key, released)) = state.last_release {
                if last_key == key && now_ms.saturating_sub(released) < self.bounce_window_ms {
                    state.down_since = None;
                    state.accepted = false;
                    return false;
                }
            }
        }
        state.down_since = Some((key, now_ms));
        state.accepted = !self.slow_keys;
        state.accepted
    }
    /// Poll while a key is held: true exactly once, when the slow
    /// -keys delay elapses.
    pub fn poll(&self, state: &mut KeyFilterState, now_ms: u64) -> bool {
        if !self.slow_keys || state.accepted {
            return false;
        }
        if let Some((_, since)) = state.down_since {
            if now_ms.saturating_sub(since) >= self.accept_delay_ms {
                state.accepted = true;
                return true;
            }
        }
        false
    }
    pub fn key_up(&self, state: &mut KeyFilterState, key: u32, now_ms: u64) {
        // Only the tracked key's release counts. Recording every
        // key-up (including keys never pressed, or a second key
        // released while a slow key is still held) used to create
        // phantom bounce suppression for unpressed keys and to
        // clear `accepted` out from under the held key.
        if state.down_since.is_some_and(|(k, _)| k == key) {
            state.down_since = None;
            state.last_release = Some((key, now_ms));
            state.accepted = false;
        }
    }

    /// Whether `key` is the press currently being tracked
    /// (held, possibly still waiting out the slow-keys delay).
    pub fn is_tracking(&self, state: &KeyFilterState, key: u32) -> bool {
        state.down_since.is_some_and(|(k, _)| k == key)
    }
}

// ---------- the aggregate settings ----------

/// What changed between two settings snapshots, so surfaces only
/// redo the work they must (repaint vs relayout vs re-register
/// input filters).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SettingsChange {
    pub theme: bool,
    pub motion: bool,
    pub transparency: bool,
    pub text_scale: bool,
    pub focus_indicator: bool,
    pub input: bool,
}

impl SettingsChange {
    pub fn any(&self) -> bool {
        self.theme
            || self.motion
            || self.transparency
            || self.text_scale
            || self.focus_indicator
            || self.input
    }
    /// Layout must be redone (text got bigger/smaller).
    pub fn needs_relayout(&self) -> bool {
        self.text_scale
    }
    /// Painted pixels change (colours, ring, transparency,
    /// text) even when layout does not.
    pub fn needs_repaint(&self) -> bool {
        self.theme || self.transparency || self.focus_indicator || self.text_scale
    }
}

/// Fully-resolved accessibility state (see
/// [`AccessibilitySettings::resolved`]).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ResolvedAccessibility {
    pub high_contrast: Option<HighContrastTheme>,
    pub reduced_motion: bool,
    pub reduced_transparency: bool,
    pub text_scale_pct: u16,
    pub focus_indicator: FocusIndicator,
    pub underline_links: bool,
    pub cursor_scale: f32,
}

/// The complete accessibility settings object.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AccessibilitySettings {
    pub contrast: ContrastMode,
    pub reduced_motion: Preference,
    pub reduced_transparency: Preference,
    /// Density + UI scale + text scale (the shared model).
    pub scale: UiScaleSettings,
    /// Follow the host text scale until the user moves the slider.
    pub text_scale_follows_system: bool,
    pub focus_indicator: FocusIndicator,
    /// Always underline links (do not rely on colour alone).
    pub underline_links: bool,
    /// Pointer size multiplier, 1.0..=4.0.
    pub cursor_scale: f32,
    pub sticky_keys: bool,
    pub key_filter: KeyFilter,
    /// Mouse keys: numpad drives the pointer; speed in px/s.
    pub mouse_keys: bool,
    pub mouse_keys_speed: u32,
}

impl Default for AccessibilitySettings {
    fn default() -> Self {
        Self {
            contrast: ContrastMode::System,
            reduced_motion: Preference::System,
            reduced_transparency: Preference::System,
            scale: UiScaleSettings::default(),
            text_scale_follows_system: true,
            focus_indicator: FocusIndicator::default(),
            underline_links: false,
            cursor_scale: 1.0,
            sticky_keys: false,
            key_filter: KeyFilter::default(),
            mouse_keys: false,
            mouse_keys_speed: 400,
        }
    }
}

impl AccessibilitySettings {
    pub fn clamped(mut self) -> Self {
        self.scale = UiScaleSettings::new(
            self.scale.density,
            self.scale.ui_scale_pct as i64,
            self.scale.text_scale_pct as i64,
        );
        self.focus_indicator = FocusIndicator::new(
            self.focus_indicator.thickness,
            self.focus_indicator.offset,
            self.focus_indicator.always_visible,
        );
        self.cursor_scale = if self.cursor_scale.is_finite() {
            self.cursor_scale.clamp(1.0, 4.0)
        } else {
            1.0
        };
        self.key_filter = self.key_filter.clamped();
        self.mouse_keys_speed = self.mouse_keys_speed.clamp(50, 4000);
        self
    }

    // ----- resolution against the host -----

    pub fn high_contrast(&self, system: &SystemPreferences) -> Option<HighContrastTheme> {
        self.contrast.resolve(system)
    }
    pub fn motion_reduced(&self, system: &SystemPreferences) -> bool {
        self.reduced_motion.resolve(system.reduced_motion)
    }
    pub fn transparency_reduced(&self, system: &SystemPreferences) -> bool {
        self.reduced_transparency
            .resolve(system.reduced_transparency)
    }
    /// Effective text-scale percentage: the user's slider, or the
    /// host's while following the system.
    pub fn text_scale_pct(&self, system: &SystemPreferences) -> u16 {
        if self.text_scale_follows_system {
            // A host reporting 0 means "no text scale", not
            // "shrink text to the 80% floor".
            if let Some(pct) = system.text_scale_pct.filter(|&pct| pct > 0) {
                return UiScaleSettings::new(Density::Comfortable, 100, pct as i64).text_scale_pct;
            }
        }
        self.scale.text_scale_pct
    }
    pub fn effective_scale(&self, system: &SystemPreferences) -> UiScaleSettings {
        self.scale
            .with_text_scale_pct(self.text_scale_pct(system) as i64)
    }

    /// Animation duration after the motion preference: reduced
    /// motion collapses every duration to zero (instant state
    /// change, feedback preserved).
    pub fn motion_duration_ms(&self, system: &SystemPreferences, base_ms: u32) -> u32 {
        if self.motion_reduced(system) {
            0
        } else {
            base_ms
        }
    }
    pub fn should_animate(&self, system: &SystemPreferences) -> bool {
        !self.motion_reduced(system)
    }

    /// Apply the settings to a base theme: density/text metrics,
    /// then reduced transparency (Glass becomes opaque), then
    /// high contrast (which wins over everything colour-wise).
    pub fn apply_to_theme(&self, theme: Theme, system: &SystemPreferences) -> Theme {
        let mut theme = theme.with_density(self.effective_scale(system), 14.0);
        if self.transparency_reduced(system) && theme.is_glass() {
            // Opaque-ify: composite every translucent token over
            // the background so no wallpaper bleeds through text.
            let bg = theme.background;
            theme.surface = theme.surface.blend_over(bg);
            theme.content = theme.content.blend_over(bg);
            theme.control = theme.control.blend_over(bg);
            theme.control_hover = theme.control_hover.blend_over(bg);
            theme.surface_hover = theme.surface_hover.blend_over(bg);
            theme.surface_selected = theme.surface_selected.blend_over(bg);
            theme.border = theme.border.blend_over(bg);
            theme.control_pressed = theme.control_pressed.blend_over(bg);
            theme.divider = theme.divider.blend_over(bg);
        }
        if let Some(hc) = self.high_contrast(system) {
            theme = hc.apply(theme);
        }
        theme
    }

    /// Minimum interactive target size in logical pixels:
    /// WCAG 2.5.8 AA floor is 24, platform guidance is 44; text
    /// scaling raises it so large-text users also get large
    /// targets. Surfaces should floor control heights with this.
    pub fn min_target_px(&self, system: &SystemPreferences) -> f32 {
        let text = self.text_scale_pct(system) as f32 / 100.0;
        (36.0 * text).clamp(36.0, 64.0)
    }

    /// The fully-resolved state a surface actually renders:
    /// preferences already combined with the host's. Two
    /// snapshots differ exactly when the user would see or
    /// feel a difference.
    pub fn resolved(&self, system: &SystemPreferences) -> ResolvedAccessibility {
        ResolvedAccessibility {
            high_contrast: self.high_contrast(system),
            reduced_motion: self.motion_reduced(system),
            reduced_transparency: self.transparency_reduced(system),
            text_scale_pct: self.text_scale_pct(system),
            focus_indicator: self.effective_focus_indicator(system),
            underline_links: self.underline_links,
            cursor_scale: self.clamped().cursor_scale,
        }
    }

    /// What changed between this settings+host pair and
    /// another. Unlike [`Self::diff`] (settings only), this
    /// catches host-side flips — the OS turning high contrast
    /// or reduce-motion on while Crabby settings stay put —
    /// which previously reported "no change" and left surfaces
    /// rendering the old resolution.
    pub fn diff_resolved(
        &self,
        system: &SystemPreferences,
        other: &AccessibilitySettings,
        other_system: &SystemPreferences,
    ) -> SettingsChange {
        let a = self.resolved(system);
        let b = other.resolved(other_system);
        let mut change = self.diff(other);
        change.theme |= a.high_contrast != b.high_contrast
            || a.underline_links != b.underline_links
            || a.cursor_scale != b.cursor_scale;
        change.motion |= a.reduced_motion != b.reduced_motion;
        change.transparency |= a.reduced_transparency != b.reduced_transparency;
        change.text_scale |= a.text_scale_pct != b.text_scale_pct;
        change.focus_indicator |= a.focus_indicator != b.focus_indicator;
        change
    }

    /// Focus indicator as rendered: in high contrast the ring
    /// is always visible (pointer focus included) and at
    /// least 2px thick (WCAG 2.4.13 focus appearance), whatever
    /// the stored preference says.
    pub fn effective_focus_indicator(&self, system: &SystemPreferences) -> FocusIndicator {
        let fi = FocusIndicator::new(
            self.focus_indicator.thickness,
            self.focus_indicator.offset,
            self.focus_indicator.always_visible,
        );
        if self.high_contrast(system).is_some() {
            FocusIndicator {
                thickness: fi.thickness.max(2.0),
                always_visible: true,
                ..fi
            }
        } else {
            fi
        }
    }

    pub fn diff(&self, other: &AccessibilitySettings) -> SettingsChange {
        SettingsChange {
            theme: self.contrast != other.contrast
                || self.underline_links != other.underline_links
                || self.cursor_scale != other.cursor_scale,
            motion: self.reduced_motion != other.reduced_motion,
            transparency: self.reduced_transparency != other.reduced_transparency,
            text_scale: self.scale != other.scale
                || self.text_scale_follows_system != other.text_scale_follows_system,
            focus_indicator: self.focus_indicator != other.focus_indicator,
            input: self.sticky_keys != other.sticky_keys
                || self.key_filter != other.key_filter
                || self.mouse_keys != other.mouse_keys
                || self.mouse_keys_speed != other.mouse_keys_speed,
        }
    }

    /// Bounded validation report over the *unclamped* values, so
    /// a Settings page (or a test) can show why a hand-edited
    /// config was adjusted instead of silently rewriting it.
    pub fn diagnose(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if !(75..=200).contains(&self.scale.ui_scale_pct) {
            out.push("ui-scale-out-of-range");
        }
        if !(80..=225).contains(&self.scale.text_scale_pct) {
            out.push("text-scale-out-of-range");
        }
        if !self.cursor_scale.is_finite() || !(1.0..=4.0).contains(&self.cursor_scale) {
            out.push("cursor-scale-out-of-range");
        }
        if !self.focus_indicator.thickness.is_finite()
            || !(1.0..=4.0).contains(&self.focus_indicator.thickness)
        {
            out.push("focus-thickness-out-of-range");
        }
        if !self.focus_indicator.offset.is_finite()
            || !(0.0..=6.0).contains(&self.focus_indicator.offset)
        {
            out.push("focus-offset-out-of-range");
        }
        if !(50..=5000).contains(&self.key_filter.accept_delay_ms) {
            out.push("slow-keys-delay-out-of-range");
        }
        if !(50..=5000).contains(&self.key_filter.bounce_window_ms) {
            out.push("bounce-window-out-of-range");
        }
        if !(50..=4000).contains(&self.mouse_keys_speed) {
            out.push("mouse-keys-speed-out-of-range");
        }
        out
    }

    // ----- persistence: forgiving key=value text -----

    pub fn to_config_string(&self) -> String {
        let s = self.clamped();
        format!(
            "# Crabby accessibility settings\n\
             contrast={}\n\
             reduced_motion={}\n\
             reduced_transparency={}\n\
             density={}\n\
             ui_scale_pct={}\n\
             text_scale_pct={}\n\
             text_scale_follows_system={}\n\
             focus_thickness={:.1}\n\
             focus_offset={:.1}\n\
             focus_always_visible={}\n\
             underline_links={}\n\
             cursor_scale={:.2}\n\
             sticky_keys={}\n\
             slow_keys={}\n\
             slow_keys_delay_ms={}\n\
             bounce_keys={}\n\
             bounce_keys_window_ms={}\n\
             mouse_keys={}\n\
             mouse_keys_speed={}\n",
            s.contrast.id(),
            s.reduced_motion.id(),
            s.reduced_transparency.id(),
            s.scale.density.id(),
            s.scale.ui_scale_pct,
            s.scale.text_scale_pct,
            s.text_scale_follows_system,
            s.focus_indicator.thickness,
            s.focus_indicator.offset,
            s.focus_indicator.always_visible,
            s.underline_links,
            s.cursor_scale,
            s.sticky_keys,
            s.key_filter.slow_keys,
            s.key_filter.accept_delay_ms,
            s.key_filter.bounce_keys,
            s.key_filter.bounce_window_ms,
            s.mouse_keys,
            s.mouse_keys_speed,
        )
    }

    /// Parse config text over the defaults. Unknown keys and
    /// malformed values are ignored (forward/backward compatible),
    /// everything numeric is clamped. The first occurrence of a
    /// known key wins: appended duplicate lines cannot rewrite
    /// earlier settings. Numerics must be canonical decimal
    /// (`+150`, `0125`, `-0`, `2e0`, `.5` are ignored, not
    /// coerced); the writer only emits canonical forms.
    pub fn from_config_str(text: &str) -> Self {
        let mut s = Self::default();
        let mut seen: Vec<String> = Vec::new();
        // Whether the file explicitly stated the follow-system
        // choice; an explicit statement wins over the implicit
        // "slider value present" inference regardless of line
        // order (previously order-dependent).
        let mut follows_explicit = false;
        let mut density = s.scale.density;
        let mut ui_pct = s.scale.ui_scale_pct as i64;
        let mut text_pct = s.scale.text_scale_pct as i64;
        for line in text.lines() {
            // Tolerate a UTF-8 BOM (Windows editors) on the first
            // line; without this the first key silently vanished.
            let line = line.trim().trim_start_matches('\u{feff}').trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            // Keys are case-insensitive and a trailing
            // ` # comment` is not part of the value (hand-edited
            // files do both; previously either made the line
            // silently ignored).
            let key_owned = key.trim().to_ascii_lowercase();
            let key = key_owned.as_str();
            let value = match value.split_once(" #") {
                Some((v, _)) => v.trim(),
                None => value.trim(),
            };
            const KNOWN_KEYS: &[&str] = &[
                "contrast",
                "reduced_motion",
                "reduced_transparency",
                "density",
                "ui_scale_pct",
                "text_scale_pct",
                "text_scale_follows_system",
                "focus_thickness",
                "focus_offset",
                "focus_always_visible",
                "underline_links",
                "cursor_scale",
                "sticky_keys",
                "slow_keys",
                "slow_keys_delay_ms",
                "bounce_keys",
                "bounce_keys_window_ms",
                "mouse_keys",
                "mouse_keys_speed",
            ];
            if KNOWN_KEYS.contains(&key) {
                if seen.iter().any(|k| k == key) {
                    continue;
                }
                seen.push(key_owned.clone());
            }
            fn canonical_i64(v: &str) -> Option<i64> {
                let digits = v.strip_prefix('-').unwrap_or(v);
                if digits.is_empty()
                    || !digits.bytes().all(|b| b.is_ascii_digit())
                    || (digits.len() > 1 && digits.starts_with('0'))
                    || v == "-0"
                {
                    return None;
                }
                v.parse().ok()
            }
            fn canonical_f32(v: &str) -> Option<f32> {
                let body = v.strip_prefix('-').unwrap_or(v);
                let (int, frac) = match body.split_once('.') {
                    Some((i, f)) => (i, Some(f)),
                    None => (body, None),
                };
                if int.is_empty()
                    || !int.bytes().all(|b| b.is_ascii_digit())
                    || (int.len() > 1 && int.starts_with('0'))
                    || frac.is_some_and(|f| f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()))
                    || (v.starts_with('-')
                        && int == "0"
                        && frac.is_none_or(|f| f.bytes().all(|b| b == b'0')))
                {
                    return None;
                }
                v.parse::<f32>().ok().filter(|x| x.is_finite())
            }
            let finite_f32 = canonical_f32;
            let bool_val = |v: &str| match v.to_ascii_lowercase().as_str() {
                "true" | "yes" | "on" | "1" => Some(true),
                "false" | "no" | "off" | "0" => Some(false),
                _ => None,
            };
            match key {
                "contrast" => {
                    if let Some(v) = ContrastMode::from_id(value) {
                        s.contrast = v;
                    }
                }
                "reduced_motion" => {
                    if let Some(v) = Preference::from_id(value) {
                        s.reduced_motion = v;
                    }
                }
                "reduced_transparency" => {
                    if let Some(v) = Preference::from_id(value) {
                        s.reduced_transparency = v;
                    }
                }
                "density" => {
                    if let Some(v) = Density::from_id(value) {
                        density = v;
                    }
                }
                "ui_scale_pct" => {
                    if let Some(v) = canonical_i64(value) {
                        ui_pct = v;
                    }
                }
                "text_scale_pct" => {
                    if let Some(v) = canonical_i64(value) {
                        text_pct = v;
                        // An explicit slider value in the file means
                        // the user set it; stop following the host
                        // unless the file also says to follow.
                        if !follows_explicit {
                            s.text_scale_follows_system = false;
                        }
                    }
                }
                "text_scale_follows_system" => {
                    if let Some(v) = bool_val(value) {
                        s.text_scale_follows_system = v;
                        follows_explicit = true;
                    }
                }
                "focus_thickness" => {
                    if let Some(v) = finite_f32(value) {
                        s.focus_indicator.thickness = v;
                    }
                }
                "focus_offset" => {
                    if let Some(v) = finite_f32(value) {
                        s.focus_indicator.offset = v;
                    }
                }
                "focus_always_visible" => {
                    if let Some(v) = bool_val(value) {
                        s.focus_indicator.always_visible = v;
                    }
                }
                "underline_links" => {
                    if let Some(v) = bool_val(value) {
                        s.underline_links = v;
                    }
                }
                "cursor_scale" => {
                    if let Some(v) = finite_f32(value) {
                        s.cursor_scale = v;
                    }
                }
                "sticky_keys" => {
                    if let Some(v) = bool_val(value) {
                        s.sticky_keys = v;
                    }
                }
                "slow_keys" => {
                    if let Some(v) = bool_val(value) {
                        s.key_filter.slow_keys = v;
                    }
                }
                "slow_keys_delay_ms" => {
                    if let Some(v) = canonical_i64(value) {
                        s.key_filter.accept_delay_ms = v.clamp(0, 60_000) as u64;
                    }
                }
                "bounce_keys" => {
                    if let Some(v) = bool_val(value) {
                        s.key_filter.bounce_keys = v;
                    }
                }
                "bounce_keys_window_ms" => {
                    if let Some(v) = canonical_i64(value) {
                        s.key_filter.bounce_window_ms = v.clamp(0, 60_000) as u64;
                    }
                }
                "mouse_keys" => {
                    if let Some(v) = bool_val(value) {
                        s.mouse_keys = v;
                    }
                }
                "mouse_keys_speed" => {
                    if let Some(v) = canonical_i64(value) {
                        s.mouse_keys_speed = v.clamp(0, 100_000) as u32;
                    }
                }
                _ => {} // unknown key: ignore, stay compatible
            }
        }
        s.scale = UiScaleSettings::new(density, ui_pct, text_pct);
        s.clamped()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preference_resolution_explicit_beats_system() {
        assert!(Preference::System.resolve(true));
        assert!(!Preference::System.resolve(false));
        assert!(Preference::On.resolve(false));
        assert!(!Preference::Off.resolve(true));
        assert_eq!(Preference::from_id("auto"), Some(Preference::System));
        assert_eq!(Preference::from_id("bogus"), None);
        assert_eq!(Preference::System.cycled(), Preference::On);
    }

    #[test]
    fn high_contrast_palettes_clear_aaa_everywhere() {
        for hc in HighContrastTheme::ALL {
            for base in [Theme::light(), Theme::dark(), Theme::glass()] {
                let t = hc.apply(base);
                // Fully opaque: no translucency survives.
                for c in [
                    t.background,
                    t.surface,
                    t.content,
                    t.control,
                    t.control_hover,
                    t.surface_hover,
                    t.surface_selected,
                    t.border,
                ] {
                    assert_eq!(c.a, 255, "{hc:?} token not opaque");
                }
                let surfaces = [
                    t.background,
                    t.surface,
                    t.content,
                    t.control,
                    t.control_hover,
                    t.surface_hover,
                    t.surface_selected,
                ];
                for bg in surfaces {
                    for (name, fg) in [
                        ("text", t.text),
                        ("text_muted", t.text_muted),
                        ("text_faint", t.text_faint),
                        ("accent", t.accent),
                        ("danger", t.danger),
                    ] {
                        let ratio = fg.contrast_ratio(bg);
                        assert!(
                            ratio >= 7.0,
                            "{hc:?} {name} on {} = {ratio:.2}:1 < AAA 7:1",
                            bg.to_hex()
                        );
                    }
                    // Borders are the control boundary: WCAG
                    // non-text contrast wants >= 3:1; hold 4.5.
                    assert!(
                        t.border.contrast_ratio(bg) >= 4.5,
                        "{hc:?} border on {} too faint",
                        bg.to_hex()
                    );
                }
                assert!(t.accent_text.contrast_ratio(t.accent) >= 7.0);
                assert!(t.danger_text.contrast_ratio(t.danger) >= 7.0);
            }
        }
    }

    #[test]
    fn settings_resolve_against_system_and_apply() {
        let system = SystemPreferences {
            high_contrast: true,
            reduced_motion: true,
            reduced_transparency: true,
            text_scale_pct: Some(150),
        };
        let s = AccessibilitySettings::default();
        assert_eq!(s.high_contrast(&system), Some(HighContrastTheme::NightSky));
        assert!(s.motion_reduced(&system));
        assert_eq!(s.motion_duration_ms(&system, 200), 0);
        assert!(!s.should_animate(&system));
        assert_eq!(s.text_scale_pct(&system), 150);
        let theme = s.apply_to_theme(Theme::glass(), &system);
        assert_eq!(theme.background, Color::BLACK);
        assert!((theme.font_size - 21.0).abs() < 0.01);
        // Explicit Off beats a system On, per preference.
        let s2 = AccessibilitySettings {
            contrast: ContrastMode::Off,
            reduced_motion: Preference::Off,
            text_scale_follows_system: false,
            ..Default::default()
        };
        assert_eq!(s2.high_contrast(&system), None);
        assert!(!s2.motion_reduced(&system));
        assert_eq!(s2.text_scale_pct(&system), 100);
        // Reduced transparency alone opaque-ifies Glass.
        let s3 = AccessibilitySettings {
            contrast: ContrastMode::Off,
            reduced_transparency: Preference::On,
            ..Default::default()
        };
        let glass = s3.apply_to_theme(Theme::glass(), &SystemPreferences::default());
        assert_eq!(glass.surface.a, 255);
        assert_eq!(glass.content.a, 255);
        assert!(glass.is_glass(), "kind preserved; tokens opaque");
        // Min target grows with text scale.
        assert_eq!(s.min_target_px(&system), 54.0);
    }

    #[test]
    fn config_round_trips_and_forgives_garbage() {
        let s = AccessibilitySettings {
            contrast: ContrastMode::Theme(HighContrastTheme::Aquatic),
            reduced_motion: Preference::On,
            reduced_transparency: Preference::Off,
            scale: UiScaleSettings::new(Density::Spacious, 125, 150),
            text_scale_follows_system: false,
            focus_indicator: FocusIndicator::new(3.0, 3.0, true),
            underline_links: true,
            cursor_scale: 2.0,
            sticky_keys: true,
            key_filter: KeyFilter {
                slow_keys: true,
                accept_delay_ms: 750,
                bounce_keys: true,
                bounce_window_ms: 300,
            },
            mouse_keys: true,
            mouse_keys_speed: 600,
        };
        let text = s.to_config_string();
        assert_eq!(AccessibilitySettings::from_config_str(&text), s);
        // Garbage, unknown keys, out-of-range values: clamped,
        // never a panic, defaults elsewhere.
        let parsed = AccessibilitySettings::from_config_str(
            "contrast=banana\ntext_scale_pct=99999\ncursor_scale=-3\n\
             future_key=whatever\nno equals here\nreduced_motion=on\n",
        );
        assert_eq!(parsed.contrast, ContrastMode::System);
        assert_eq!(parsed.scale.text_scale_pct, 225);
        assert_eq!(parsed.cursor_scale, 1.0);
        assert_eq!(parsed.reduced_motion, Preference::On);
        assert!(!parsed.text_scale_follows_system);
    }

    #[test]
    fn diff_reports_only_what_changed() {
        let a = AccessibilitySettings::default();
        assert!(!a.diff(&a).any());
        let b = AccessibilitySettings {
            reduced_motion: Preference::On,
            scale: UiScaleSettings::new(Density::Comfortable, 100, 125),
            ..a
        };
        let d = a.diff(&b);
        assert!(d.motion && d.text_scale && d.needs_relayout());
        assert!(!d.theme && !d.input && !d.focus_indicator);
    }

    #[test]
    fn sticky_keys_latch_lock_release() {
        let mut sk = StickyKeys::new();
        assert_eq!(sk.tap(Modifier::Control), StickyState::Latched);
        assert_eq!(sk.tap(Modifier::Shift), StickyState::Latched);
        assert_eq!(sk.active(), vec![Modifier::Shift, Modifier::Control]);
        // Consumed by the next key; latch clears.
        assert_eq!(sk.consume_for_key().len(), 2);
        assert!(!sk.any_active());
        // Double-tap locks; locked survives key presses; third
        // tap releases.
        sk.tap(Modifier::Alt);
        assert_eq!(sk.tap(Modifier::Alt), StickyState::Locked);
        assert_eq!(sk.consume_for_key(), vec![Modifier::Alt]);
        assert_eq!(sk.state(Modifier::Alt), StickyState::Locked);
        assert_eq!(sk.tap(Modifier::Alt), StickyState::Off);
    }

    #[test]
    fn slow_and_bounce_keys_filter() {
        let filter = KeyFilter {
            slow_keys: true,
            accept_delay_ms: 500,
            bounce_keys: true,
            bounce_window_ms: 400,
        };
        let mut state = KeyFilterState::default();
        // Brush press: released before the delay, never registers.
        assert!(!filter.key_down(&mut state, 65, 0));
        assert!(!filter.poll(&mut state, 300));
        filter.key_up(&mut state, 65, 300);
        // Bounce: same key again inside the window is ignored
        // entirely, even held long.
        assert!(!filter.key_down(&mut state, 65, 500));
        assert!(!filter.poll(&mut state, 2000));
        filter.key_up(&mut state, 65, 2000);
        // After the window, a held press registers at the delay,
        // exactly once.
        assert!(!filter.key_down(&mut state, 65, 3000));
        assert!(!filter.poll(&mut state, 3400));
        assert!(filter.poll(&mut state, 3500));
        assert!(!filter.poll(&mut state, 3600));
        // Filter off: immediate.
        let off = KeyFilter::default();
        let mut st2 = KeyFilterState::default();
        assert!(off.key_down(&mut st2, 66, 0));
    }

    #[test]
    fn focus_indicator_geometry_and_text_presets() {
        let fi = FocusIndicator::new(2.0, 2.0, false);
        let ring = fi.ring_rect(Rect::new(100.0, 50.0, 80.0, 36.0));
        assert_eq!(ring, Rect::new(97.0, 47.0, 86.0, 42.0));
        assert_eq!(fi.ring_radius(8.0), 11.0);
        assert_eq!(FocusIndicator::new(99.0, -1.0, false).thickness, 4.0);
        assert_eq!(TextSizePreset::nearest(100), TextSizePreset::Default);
        assert_eq!(TextSizePreset::nearest(140), TextSizePreset::ExtraLarge);
        assert_eq!(TextSizePreset::Huge.pct(), 200);
    }

    #[test]
    fn non_finite_values_never_poison_settings() {
        // NaN used to pass straight through clamp() into the ring
        // geometry and make diff() report a change forever.
        let fi = FocusIndicator::new(f32::NAN, f32::INFINITY, false);
        assert_eq!(fi.thickness, 2.0);
        assert_eq!(fi.offset, 2.0);
        assert!(fi.ring_radius(f32::NAN).is_finite());
        let s = AccessibilitySettings {
            cursor_scale: f32::NAN,
            ..Default::default()
        }
        .clamped();
        assert_eq!(s.cursor_scale, 1.0);
        assert!(!s.diff(&s).any());
        let parsed = AccessibilitySettings::from_config_str(
            "cursor_scale=NaN\nfocus_thickness=inf\nfocus_offset=-inf\n",
        );
        assert_eq!(parsed.cursor_scale, 1.0);
        assert_eq!(parsed.focus_indicator.thickness, 2.0);
        assert!(parsed.diagnose().is_empty(), "{:?}", parsed.diagnose());
    }

    #[test]
    fn config_tolerates_bom_case_comments_and_negatives() {
        let parsed = AccessibilitySettings::from_config_str(
            "\u{feff}Sticky_Keys = true # one-finger chords\n\
             SLOW_KEYS_DELAY_MS=-50\nmouse_keys_speed=-1\n",
        );
        assert!(parsed.sticky_keys);
        // Negative delays clamp to the floor instead of being
        // ignored (which left the 500ms default in place).
        assert_eq!(parsed.key_filter.accept_delay_ms, 50);
        assert_eq!(parsed.mouse_keys_speed, 50);
    }

    #[test]
    fn key_filter_repeat_and_stray_release_do_not_corrupt_state() {
        let filter = KeyFilter {
            slow_keys: true,
            accept_delay_ms: 500,
            bounce_keys: true,
            bounce_window_ms: 400,
        };
        let mut state = KeyFilterState::default();
        assert!(!filter.key_down(&mut state, 65, 0));
        // Auto-repeat must not restart the accept timer.
        assert!(!filter.key_down(&mut state, 65, 400));
        // Releasing some other key must not cancel the held key
        // or create bounce suppression for that other key.
        filter.key_up(&mut state, 66, 450);
        assert!(filter.poll(&mut state, 500), "held key still matures");
        filter.key_up(&mut state, 65, 600);
        // 66 was never pressed: no phantom bounce window.
        let bounce_only = KeyFilter {
            slow_keys: false,
            ..filter
        };
        assert!(bounce_only.key_down(&mut state, 66, 650));
    }

    #[test]
    fn diagnose_flags_unclamped_values() {
        let s = AccessibilitySettings {
            cursor_scale: 99.0,
            mouse_keys_speed: 1,
            ..Default::default()
        };
        let codes = s.diagnose();
        assert!(codes.contains(&"cursor-scale-out-of-range"));
        assert!(codes.contains(&"mouse-keys-speed-out-of-range"));
        assert!(AccessibilitySettings::default().diagnose().is_empty());
    }

    #[test]
    fn proof43_config_first_wins_and_canonical_numbers() {
        // Appended duplicate lines must not rewrite earlier settings
        // (case variants are the same key).
        let parsed = AccessibilitySettings::from_config_str(
            "sticky_keys=true\nSTICKY_KEYS=false\ncontrast=off\ncontrast=night-sky\n",
        );
        assert!(parsed.sticky_keys);
        assert_eq!(parsed.contrast, ContrastMode::Off);
        // Non-canonical numerics are ignored, never coerced.
        let parsed = AccessibilitySettings::from_config_str(
            "ui_scale_pct=+150\ntext_scale_pct=0125\ncursor_scale=2e0\n\
             focus_thickness=.5\nfocus_offset=2.\nslow_keys_delay_ms=-0\n\
             mouse_keys_speed=0600\n",
        );
        assert_eq!(parsed.scale.ui_scale_pct, 100);
        assert_eq!(parsed.scale.text_scale_pct, 100);
        assert!(parsed.text_scale_follows_system);
        assert_eq!(parsed.cursor_scale, 1.0);
        assert_eq!(parsed.focus_indicator.thickness, 2.0);
        assert_eq!(parsed.focus_indicator.offset, 2.0);
        assert_eq!(parsed.key_filter.accept_delay_ms, 500);
        assert_eq!(parsed.mouse_keys_speed, 400);
    }
    #[test]
    fn high_contrast_replaces_every_token() {
        // Regression: control_pressed / accent states /
        // focus_ring / divider / text_disabled / shadow used to
        // leak through from the base theme (e.g. a Glass focus
        // ring on Desert paper, translucent dividers).
        for hc in HighContrastTheme::ALL {
            for base in [Theme::light(), Theme::dark(), Theme::glass()] {
                let t = hc.apply(base);
                for (name, c) in [
                    ("control_pressed", t.control_pressed),
                    ("accent_hover", t.accent_hover),
                    ("accent_pressed", t.accent_pressed),
                    ("focus_ring", t.focus_ring),
                    ("divider", t.divider),
                    ("text_disabled", t.text_disabled),
                    ("shadow", t.shadow),
                ] {
                    assert_eq!(c.a, 255, "{hc:?} {name} not opaque over {base:?}");
                }
                assert_eq!(t.focus_ring, t.accent, "{hc:?}");
                assert_eq!(t.divider, t.border, "{hc:?}");
                // Disabled text and focus ring stay legible on
                // every surface (AAA text, >=4.5 ring).
                for bg in [t.background, t.surface, t.content, t.control] {
                    assert!(
                        t.text_disabled.contrast_ratio(bg) >= 7.0,
                        "{hc:?} text_disabled on {}",
                        bg.to_hex()
                    );
                    assert!(
                        t.focus_ring.contrast_ratio(bg) >= 4.5,
                        "{hc:?} focus_ring on {}",
                        bg.to_hex()
                    );
                    assert!(
                        t.accent_hover.contrast_ratio(bg) >= 4.5,
                        "{hc:?} accent_hover on {}",
                        bg.to_hex()
                    );
                }
                assert!(
                    t.accent_text.contrast_ratio(t.accent_hover) >= 4.5,
                    "{hc:?}"
                );
                assert!(
                    t.accent_text.contrast_ratio(t.accent_pressed) >= 4.5,
                    "{hc:?}"
                );
            }
        }
    }

    #[test]
    fn host_flips_propagate_through_resolved_diff() {
        let s = AccessibilitySettings::default();
        let calm = SystemPreferences::default();
        let hc_on = SystemPreferences {
            high_contrast: true,
            reduced_motion: true,
            reduced_transparency: true,
            text_scale_pct: Some(150),
        };
        // Settings identical, host flipped: plain diff is blind
        // to it, resolved diff is not.
        assert!(!s.diff(&s).any());
        let change = s.diff_resolved(&calm, &s, &hc_on);
        assert!(change.theme && change.motion && change.transparency && change.text_scale);
        assert!(change.needs_repaint() && change.needs_relayout());
        assert!(change.focus_indicator, "HC forces ring visible/thicker");
        // Explicit Off preferences do not flip with the host.
        let pinned = AccessibilitySettings {
            contrast: ContrastMode::Off,
            reduced_motion: Preference::Off,
            reduced_transparency: Preference::Off,
            text_scale_follows_system: false,
            ..Default::default()
        };
        assert!(!pinned.diff_resolved(&calm, &pinned, &hc_on).any());
        // HC focus rules; non-HC keeps the stored indicator.
        let thin = AccessibilitySettings {
            focus_indicator: FocusIndicator::new(1.0, 2.0, false),
            ..Default::default()
        };
        let eff = thin.effective_focus_indicator(&hc_on);
        assert!(eff.always_visible && eff.thickness >= 2.0);
        assert_eq!(thin.effective_focus_indicator(&calm).thickness, 1.0);
        // Host text scale 0 = no report, not the 80% floor.
        let zero = SystemPreferences {
            text_scale_pct: Some(0),
            ..Default::default()
        };
        assert_eq!(s.text_scale_pct(&zero), 100);
        let huge = SystemPreferences {
            text_scale_pct: Some(u16::MAX),
            ..Default::default()
        };
        assert_eq!(s.text_scale_pct(&huge), 225);
    }

    #[test]
    fn config_follow_system_is_order_independent() {
        for text in [
            "text_scale_follows_system=true\ntext_scale_pct=150\n",
            "text_scale_pct=150\ntext_scale_follows_system=true\n",
        ] {
            let parsed = AccessibilitySettings::from_config_str(text);
            assert!(parsed.text_scale_follows_system, "{text:?}");
            assert_eq!(parsed.scale.text_scale_pct, 150);
        }
        // Without an explicit follow line, a slider value still
        // implies the user set it.
        let parsed = AccessibilitySettings::from_config_str("text_scale_pct=150\n");
        assert!(!parsed.text_scale_follows_system);
        // Diagnose covers scale fields now.
        let bad = AccessibilitySettings {
            scale: UiScaleSettings {
                density: Density::Comfortable,
                ui_scale_pct: 0,
                text_scale_pct: 999,
            },
            ..Default::default()
        };
        let codes = bad.diagnose();
        assert!(codes.contains(&"ui-scale-out-of-range"));
        assert!(codes.contains(&"text-scale-out-of-range"));
        // Reduced transparency opaque-ifies pressed/divider too.
        let s = AccessibilitySettings {
            contrast: ContrastMode::Off,
            reduced_transparency: Preference::On,
            ..Default::default()
        };
        let glass = s.apply_to_theme(Theme::glass(), &SystemPreferences::default());
        assert_eq!(glass.control_pressed.a, 255);
        assert_eq!(glass.divider.a, 255);
    }
}
