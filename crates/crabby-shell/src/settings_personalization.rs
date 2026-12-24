//! Personalization settings model for Crabby Shell (pure `std`, no deps).
//!
//! This is a *model*, not a backend: theme/accent/wallpaper/Start/taskbar/
//! font/cursor/lock-screen/color-filter choices, per-app theme overrides,
//! theme JSON import/export, and the semantic agent API (get/set/reset/
//! undo with permissions + audit) over them. It validates a hand-edited
//! or imported configuration as a whole, collecting every problem
//! instead of failing on the first, and carries the WCAG 2.x contrast
//! maths the UI needs to warn about an illegible accent before applying
//! it. Applying it is the executor at the bottom of this file
//! ([`apply_personalization_with`]): host theme/accent/wallpaper/
//! cursor/font through stock unprivileged tools with read-back,
//! honest refusal where the host has no such command (macOS
//! cursor/font, Glass/System host mapping). Start/taskbar layout
//! remains Crabby chrome. [`wallpaper_apply_plan`] still describes
//! the mechanism per OS.
//!
//! Honesty rules, mirroring `settings.rs`:
//! * A field existing here does not claim a backend applies it yet.
//!   Rows say "stored" / "model only" until the integrator wires them.
//! * The only real-system readout is [`detect_environment`]: environment
//!   variables plus, on Linux, the GTK/KDE preference files when they
//!   exist. Anything it cannot determine is `Unknown`, never guessed.
//! * The Settings panel is theme-aware: `draw_panel`/`draw_settings`
//!   in `main.rs` take every fill and text colour from the active
//!   Light/Dark/Glass palette (screenshot-verified per category),
//!   and this module's rows render through `settings_registry`.
//!   [`effective_palette`] remains the token source for previews.
//!
//! This file compiles and tests standalone:
//! `rustc --test -D warnings settings_personalization.rs`.

use std::fmt;

// ---------------------------------------------------------------------
// Colour + WCAG contrast helper
// ---------------------------------------------------------------------

/// An sRGB colour. The only colour type the model needs; `crates/ui`
/// has its own, and conversion is three field copies.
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
    /// Anything else (named colours, `rgb(...)`, alpha forms, 4/8-digit
    /// hex) is rejected: one canonical spelling keeps config diffs and
    /// agent actions unambiguous.
    pub fn parse_hex(text: &str) -> Option<Rgb> {
        let t = text.trim();
        let hex = t.strip_prefix('#').unwrap_or(t);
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

    /// WCAG 2.x relative luminance in `0.0..=1.0`: linearise each sRGB
    /// channel, then weight 0.2126/0.7152/0.0722.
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

    /// Black or white, whichever reads better on top of `self` (the
    /// accent-fill label colour). One of the two always clears 4.5:1:
    /// the worst case is a mid-luminance fill at ~4.58:1.
    pub fn best_text_on(self) -> Rgb {
        if self.contrast_ratio(Rgb::BLACK) >= self.contrast_ratio(Rgb::WHITE) {
            Rgb::BLACK
        } else {
            Rgb::WHITE
        }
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
    /// At least 18pt, or 14pt bold.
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
/// (low-contrast accent, animations + reduce-motion, ...). Warnings
/// never block save; the UI shows them next to the row.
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

const MAX_PATH_LEN: usize = 1024;
const IMAGE_EXTENSIONS: [&str; 7] = ["png", "jpg", "jpeg", "webp", "bmp", "avif", "gif"];
const ICON_EXTENSIONS: [&str; 5] = ["png", "svg", "ico", "icns", "webp"];

/// Pure (no filesystem access) validation of a user/agent-supplied
/// image path. Rules, all deliberate:
/// * absolute (`/…`, `C:\…`) or `~/…` only — a relative
///   path would mean different files depending on the shell's CWD;
/// * no UNC/network prefix (`//host/…`, `\\host\…`), no `..`
///   component, no URL scheme, no control characters — an
///   agent must not be able to point the wallpaper at a network fetch
///   or walk out of a folder the user picked;
/// * extension must be an image type the shell can plausibly decode.
/// Existence is *not* checked here (a removable drive may be absent at
/// validation time); use [`probe_path`] for an honest existence readout.
pub fn validate_image_path(
    errors: &mut Vec<ValidationError>,
    field: &'static str,
    path: &str,
    icon: bool,
) {
    let p = path.trim();
    if p.is_empty() {
        err(errors, field, "empty_path", "path is empty".into());
        return;
    }
    if p.len() > MAX_PATH_LEN {
        err(
            errors,
            field,
            "path_too_long",
            format!("path is {} chars, max {MAX_PATH_LEN}", p.len()),
        );
        return;
    }
    if p.chars().any(|c| c.is_control()) {
        err(
            errors,
            field,
            "control_characters",
            "path contains control characters".into(),
        );
        return;
    }
    let lower = p.to_ascii_lowercase();
    if lower.contains("://") || lower.starts_with("data:") {
        err(
            errors,
            field,
            "url_not_allowed",
            "URLs are not allowed; pick a local file".into(),
        );
        return;
    }
    // UNC/network paths (`//host/share`, `\\host\share`, and the
    // mixed-slash spellings) are not local files: accepting one
    // would let a wallpaper/icon point at a network fetch.
    if p.starts_with("//") || p.starts_with("\\\\") || p.starts_with("/\\") || p.starts_with("\\/")
    {
        err(
            errors,
            field,
            "network_path",
            "network (UNC) paths are not allowed; pick a local file".into(),
        );
        return;
    }
    let windows_abs = p.len() >= 3
        && p.as_bytes()[0].is_ascii_alphabetic()
        && p.as_bytes()[1] == b':'
        && (p.as_bytes()[2] == b'\\' || p.as_bytes()[2] == b'/');
    let absolute = p.starts_with('/') || p.starts_with("~/") || windows_abs;
    if !absolute {
        err(
            errors,
            field,
            "relative_path",
            "path must be absolute or start with ~/".into(),
        );
    }
    if p.split(['/', '\\']).any(|part| part == "..") {
        err(
            errors,
            field,
            "parent_traversal",
            "path must not contain .. components".into(),
        );
    }
    let ext = p
        .rsplit('.')
        .next()
        .filter(|e| !e.contains(['/', '\\']))
        .unwrap_or("")
        .to_ascii_lowercase();
    let allowed: &[&str] = if icon {
        &ICON_EXTENSIONS
    } else {
        &IMAGE_EXTENSIONS
    };
    if !allowed.contains(&ext.as_str()) {
        err(
            errors,
            field,
            "bad_extension",
            format!("extension .{ext} is not one of {}", allowed.join(", ")),
        );
    }
}

/// Folder variant (slideshow source): same path rules, no extension.
pub fn validate_folder_path(errors: &mut Vec<ValidationError>, field: &'static str, path: &str) {
    // Reuse the image checks by probing with a dummy image suffix,
    // then drop the extension error if that is all that fired.
    let probe = format!(
        "{}/.crabby-probe.png",
        path.trim().trim_end_matches(['/', '\\'])
    );
    let before = errors.len();
    validate_image_path(errors, field, &probe, false);
    errors.retain(|e| e.code != "bad_extension");
    let _ = before;
}

/// Honest existence readout (the only filesystem touch in validation
/// land, and it is opt-in): `Some(true/false)` when metadata could be
/// read, `None` when the path cannot even be stat'ed (permission,
/// dangling symlink target on an unmounted share, ...). Expands `~/`.
pub fn probe_path(path: &str) -> Option<bool> {
    let expanded = expand_home(path.trim());
    match std::fs::metadata(&expanded) {
        Ok(_) => Some(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(false),
        Err(_) => None,
    }
}

fn expand_home(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            if !home.is_empty() {
                return format!("{}/{rest}", home.trim_end_matches('/'));
            }
        }
    }
    path.to_string()
}

/// App ids (pins, per-app overrides): desktop-entry / bundle-id shape —
/// ASCII letters, digits, `.`, `-`, `_`; no leading/trailing dot, no
/// `..`, max 128 chars. This is what stops a pin from smuggling a
/// path or a shell command into the taskbar model.
pub fn is_valid_app_id(id: &str) -> bool {
    let id = id.trim();
    !id.is_empty()
        && id.len() <= 128
        && !id.starts_with('.')
        && !id.ends_with('.')
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn check_app_id(errors: &mut Vec<ValidationError>, field: &'static str, id: &str) {
    if !is_valid_app_id(id) {
        err(
            errors,
            field,
            "invalid_app_id",
            format!("{id:?} is not an app id like \"org.example.App\""),
        );
    }
}

/// Display names that end up in config/UI (font family, cursor theme):
/// printable, bounded, no path separators or control characters.
fn check_display_name(
    errors: &mut Vec<ValidationError>,
    field: &'static str,
    name: &str,
    max_len: usize,
) {
    let n = name.trim();
    if n.is_empty() {
        err(errors, field, "empty_name", "name is empty".into());
    } else if n.len() > max_len {
        err(
            errors,
            field,
            "name_too_long",
            format!("name is {} chars, max {max_len}", n.len()),
        );
    } else if n.chars().any(|c| c.is_control() || c == '/' || c == '\\') {
        err(
            errors,
            field,
            "invalid_name",
            "name must not contain control characters or path separators".into(),
        );
    }
}

// ---------------------------------------------------------------------
// Theme + accent
// ---------------------------------------------------------------------

/// What the user picked. `System` follows the OS/desktop preference
/// when one can be detected, and falls back to Glass (the shell's
/// signature look) when it cannot — never to a guess dressed as fact.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum ThemeMode {
    Light,
    Dark,
    System,
    #[default]
    Glass,
}

impl ThemeMode {
    pub const ALL: [ThemeMode; 4] = [
        ThemeMode::Light,
        ThemeMode::Dark,
        ThemeMode::System,
        ThemeMode::Glass,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            ThemeMode::Light => "light",
            ThemeMode::Dark => "dark",
            ThemeMode::System => "system",
            ThemeMode::Glass => "glass",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            ThemeMode::Light => "Light",
            ThemeMode::Dark => "Dark",
            ThemeMode::System => "System",
            ThemeMode::Glass => "Glass",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "light" => Some(Self::Light),
            "dark" => Some(Self::Dark),
            "system" | "auto" => Some(Self::System),
            "glass" => Some(Self::Glass),
            _ => None,
        }
    }
    /// The concrete theme to render. `system` is the detected OS
    /// preference (`None` = unknown, see [`detect_environment`]).
    pub fn resolve(self, system: Option<SystemPreference>) -> ResolvedTheme {
        match self {
            ThemeMode::Light => ResolvedTheme::Light,
            ThemeMode::Dark => ResolvedTheme::Dark,
            ThemeMode::Glass => ResolvedTheme::Glass,
            ThemeMode::System => match system {
                Some(SystemPreference::Light) => ResolvedTheme::Light,
                Some(SystemPreference::Dark) => ResolvedTheme::Dark,
                None => ResolvedTheme::Glass,
            },
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SystemPreference {
    Light,
    Dark,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ResolvedTheme {
    Light,
    Dark,
    Glass,
}

impl ResolvedTheme {
    pub fn as_str(self) -> &'static str {
        match self {
            ResolvedTheme::Light => "light",
            ResolvedTheme::Dark => "dark",
            ResolvedTheme::Glass => "glass",
        }
    }
    pub fn is_dark_surface(self) -> bool {
        matches!(self, ResolvedTheme::Dark | ResolvedTheme::Glass)
    }
}

/// Design tokens for a resolved theme, mirroring `crates/ui`'s
/// `Theme::light/dark/glass` values at time of writing so the shell
/// integrator can paint the Settings panel (and any other chrome)
/// from the *selected* theme instead of hardcoded glass colours.
/// Glass `surface`/`content` here are the effective composited
/// colours (the dialog-surface tokens), because contrast maths needs
/// opaque colours; the renderer still paints translucency itself.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Palette {
    pub background: Rgb,
    pub surface: Rgb,
    pub content: Rgb,
    pub border: Rgb,
    pub text: Rgb,
    pub text_muted: Rgb,
    pub accent: Rgb,
    pub accent_text: Rgb,
}

pub fn effective_palette(theme: ResolvedTheme, accent: Rgb) -> Palette {
    let hex = |v: u32| Rgb::new((v >> 16) as u8, (v >> 8) as u8, v as u8);
    let mut p = match theme {
        ResolvedTheme::Light => Palette {
            background: hex(0xf3f3f3),
            surface: hex(0xf9f9f9),
            content: hex(0xffffff),
            border: hex(0xe2e2e2),
            text: hex(0x1b1b1b),
            text_muted: hex(0x545454),
            accent,
            accent_text: accent.best_text_on(),
        },
        ResolvedTheme::Dark => Palette {
            background: hex(0x202020),
            surface: hex(0x2b2b2b),
            content: hex(0x272727),
            border: hex(0x3d3d3d),
            text: hex(0xffffff),
            text_muted: hex(0xc8c8c8),
            accent,
            accent_text: accent.best_text_on(),
        },
        ResolvedTheme::Glass => Palette {
            background: hex(0x122238),
            surface: hex(0x1a3252),
            content: hex(0x162c47),
            border: hex(0x3d5a80),
            text: hex(0xffffff),
            text_muted: hex(0xd4d4d4),
            accent,
            accent_text: accent.best_text_on(),
        },
    };
    p.accent = accent;
    p.accent_text = accent.best_text_on();
    p
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AccentPreset {
    Orange,
    Blue,
    Green,
    Purple,
    Teal,
    Pink,
    Red,
    Yellow,
}

impl AccentPreset {
    pub const ALL: [AccentPreset; 8] = [
        AccentPreset::Orange,
        AccentPreset::Blue,
        AccentPreset::Green,
        AccentPreset::Purple,
        AccentPreset::Teal,
        AccentPreset::Pink,
        AccentPreset::Red,
        AccentPreset::Yellow,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            AccentPreset::Orange => "orange",
            AccentPreset::Blue => "blue",
            AccentPreset::Green => "green",
            AccentPreset::Purple => "purple",
            AccentPreset::Teal => "teal",
            AccentPreset::Pink => "pink",
            AccentPreset::Red => "red",
            AccentPreset::Yellow => "yellow",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        AccentPreset::ALL
            .iter()
            .copied()
            .find(|p| p.as_str() == text.trim().to_ascii_lowercase())
    }
    /// The first four match the shell's existing `accent_color` table
    /// in `main.rs` exactly, so existing configs keep their colour.
    pub fn color(self) -> Rgb {
        match self {
            AccentPreset::Orange => Rgb::new(0xf0, 0x64, 0x23),
            AccentPreset::Blue => Rgb::new(0x2f, 0x7d, 0xf6),
            AccentPreset::Green => Rgb::new(0x1f, 0xa8, 0x6b),
            AccentPreset::Purple => Rgb::new(0x8b, 0x5c, 0xf6),
            AccentPreset::Teal => Rgb::new(0x0e, 0xa5, 0xa4),
            AccentPreset::Pink => Rgb::new(0xec, 0x48, 0x99),
            AccentPreset::Red => Rgb::new(0xdc, 0x26, 0x26),
            AccentPreset::Yellow => Rgb::new(0xea, 0xb3, 0x08),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Accent {
    Preset(AccentPreset),
    Custom(Rgb),
}

impl Default for Accent {
    fn default() -> Self {
        Accent::Preset(AccentPreset::Orange)
    }
}

impl Accent {
    pub fn color(self) -> Rgb {
        match self {
            Accent::Preset(p) => p.color(),
            Accent::Custom(c) => c,
        }
    }
    /// Config spelling: preset name, or `#rrggbb` for custom.
    pub fn as_config_str(self) -> String {
        match self {
            Accent::Preset(p) => p.as_str().to_string(),
            Accent::Custom(c) => c.to_hex(),
        }
    }
    pub fn parse_config(text: &str) -> Option<Accent> {
        if let Some(p) = AccentPreset::parse(text) {
            return Some(Accent::Preset(p));
        }
        Rgb::parse_hex(text).map(Accent::Custom)
    }
}

/// Contrast verdict for an accent against a resolved theme: the
/// numbers the Settings row shows, and validation warns from.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct AccentContrast {
    pub ratio_vs_background: f32,
    pub ratio_vs_surface: f32,
    /// Label colour to draw on an accent fill, and its ratio.
    pub text_on_accent: Rgb,
    pub ratio_text_on_accent: f32,
    /// Accent clears WCAG 1.4.11 non-text 3:1 against both surfaces
    /// (focus rings, selected pills, toggle fills stay visible).
    pub passes_non_text: bool,
    /// Label on accent fill clears AA normal-text 4.5:1.
    pub passes_label_aa: bool,
}

pub fn accent_contrast(accent: Rgb, theme: ResolvedTheme) -> AccentContrast {
    let palette = effective_palette(theme, accent);
    let vs_bg = accent.contrast_ratio(palette.background);
    let vs_surface = accent.contrast_ratio(palette.surface);
    let text = accent.best_text_on();
    let label = accent.contrast_ratio(text);
    AccentContrast {
        ratio_vs_background: vs_bg,
        ratio_vs_surface: vs_surface,
        text_on_accent: text,
        ratio_text_on_accent: label,
        passes_non_text: vs_bg >= 3.0 && vs_surface >= 3.0,
        passes_label_aa: label >= 4.5,
    }
}

// ---------------------------------------------------------------------
// Wallpaper + lock screen
// ---------------------------------------------------------------------

/// Built-in gradient wallpapers. The first four are the shell's
/// existing `WALLPAPERS` names in `settings.rs`, unchanged.
pub const BUILTIN_WALLPAPERS: [&str; 6] =
    ["deep-sea", "sunset", "forest", "mono", "dawn", "midnight"];

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum WallpaperSource {
    Builtin(String),
    SolidColor(Rgb),
    Picture(String),
    Slideshow { folder: String },
}

impl Default for WallpaperSource {
    fn default() -> Self {
        WallpaperSource::Builtin("deep-sea".into())
    }
}

impl WallpaperSource {
    pub fn kind_str(&self) -> &'static str {
        match self {
            WallpaperSource::Builtin(_) => "builtin",
            WallpaperSource::SolidColor(_) => "solid",
            WallpaperSource::Picture(_) => "picture",
            WallpaperSource::Slideshow { .. } => "slideshow",
        }
    }
    pub fn describe(&self) -> String {
        match self {
            WallpaperSource::Builtin(name) => format!("Built-in: {name}"),
            WallpaperSource::SolidColor(c) => format!("Solid colour {c}"),
            WallpaperSource::Picture(p) => format!("Picture: {p}"),
            WallpaperSource::Slideshow { folder } => format!("Slideshow: {folder}"),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum WallpaperFit {
    /// Scale to cover, crop the overflow (Windows "Fill").
    #[default]
    Fill,
    /// Scale to fit entirely, letterbox with the background colour.
    Fit,
    Stretch,
    Tile,
    Center,
    /// One image spanned across all displays.
    Span,
}

impl WallpaperFit {
    pub const ALL: [WallpaperFit; 6] = [
        WallpaperFit::Fill,
        WallpaperFit::Fit,
        WallpaperFit::Stretch,
        WallpaperFit::Tile,
        WallpaperFit::Center,
        WallpaperFit::Span,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            WallpaperFit::Fill => "fill",
            WallpaperFit::Fit => "fit",
            WallpaperFit::Stretch => "stretch",
            WallpaperFit::Tile => "tile",
            WallpaperFit::Center => "center",
            WallpaperFit::Span => "span",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        WallpaperFit::ALL
            .iter()
            .copied()
            .find(|f| f.as_str() == text.trim().to_ascii_lowercase())
    }
}

/// Destination rectangle (x, y, w, h) for drawing an image of
/// `img_w`×`img_h` into a `screen_w`×`screen_h` display under `fit`.
/// Pure geometry for the renderer; `Tile` returns one tile at the
/// origin (the renderer repeats it), `Span` is `Fill` over the
/// combined display area the caller passes in. Zero sizes yield a
/// zero rect instead of dividing by zero.
pub fn wallpaper_dest_rect(
    fit: WallpaperFit,
    img_w: u32,
    img_h: u32,
    screen_w: u32,
    screen_h: u32,
) -> (i32, i32, u32, u32) {
    if img_w == 0 || img_h == 0 || screen_w == 0 || screen_h == 0 {
        return (0, 0, 0, 0);
    }
    let (iw, ih, sw, sh) = (img_w as f64, img_h as f64, screen_w as f64, screen_h as f64);
    match fit {
        WallpaperFit::Stretch => (0, 0, screen_w, screen_h),
        WallpaperFit::Tile => (0, 0, img_w, img_h),
        WallpaperFit::Center => (
            ((sw - iw) / 2.0).round() as i32,
            ((sh - ih) / 2.0).round() as i32,
            img_w,
            img_h,
        ),
        WallpaperFit::Fill | WallpaperFit::Span | WallpaperFit::Fit => {
            let scale = if fit == WallpaperFit::Fit {
                (sw / iw).min(sh / ih)
            } else {
                (sw / iw).max(sh / ih)
            };
            let (w, h) = ((iw * scale).round(), (ih * scale).round());
            (
                ((sw - w) / 2.0).round() as i32,
                ((sh - h) / 2.0).round() as i32,
                w.max(1.0) as u32,
                h.max(1.0) as u32,
            )
        }
    }
}

pub const SLIDESHOW_MIN_SECS: u32 = 30;
pub const SLIDESHOW_MAX_SECS: u32 = 86_400;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct WallpaperSettings {
    pub source: WallpaperSource,
    pub fit: WallpaperFit,
    /// Seconds per slide when the source is a slideshow.
    pub slideshow_interval_secs: u32,
    pub slideshow_shuffle: bool,
    /// Letterbox / solid fallback colour behind Fit/Center images.
    pub background_color: Rgb,
}

impl Default for WallpaperSettings {
    fn default() -> Self {
        Self {
            source: WallpaperSource::default(),
            fit: WallpaperFit::Fill,
            slideshow_interval_secs: 1800,
            slideshow_shuffle: false,
            background_color: Rgb::new(0x12, 0x22, 0x38),
        }
    }
}

impl WallpaperSettings {
    fn validate(&self, errors: &mut Vec<ValidationError>) {
        match &self.source {
            WallpaperSource::Builtin(name) => {
                if !BUILTIN_WALLPAPERS.contains(&name.as_str()) {
                    err(
                        errors,
                        "personalization.wallpaper",
                        "unknown_builtin_wallpaper",
                        format!(
                            "{name:?} is not a built-in wallpaper ({})",
                            BUILTIN_WALLPAPERS.join(", ")
                        ),
                    );
                }
            }
            WallpaperSource::SolidColor(_) => {}
            WallpaperSource::Picture(path) => {
                validate_image_path(errors, "personalization.wallpaper.path", path, false)
            }
            WallpaperSource::Slideshow { folder } => {
                validate_folder_path(errors, "personalization.wallpaper.folder", folder)
            }
        }
        check_range(
            errors,
            "personalization.wallpaper.slideshow_interval_secs",
            self.slideshow_interval_secs as i64,
            SLIDESHOW_MIN_SECS as i64,
            SLIDESHOW_MAX_SECS as i64,
        );
    }

    /// Which slide is showing after `elapsed_secs`, for a folder with
    /// `slide_count` images. Sequential mode is exact; shuffle mode is
    /// a deterministic xorshift walk seeded by `seed` (same seed +
    /// elapsed ⇒ same slide, so tests and multi-monitor sync agree),
    /// never repeating the previous slide when there is a choice.
    pub fn slide_index(&self, slide_count: usize, elapsed_secs: u64, seed: u64) -> Option<usize> {
        if slide_count == 0 {
            return None;
        }
        let step = elapsed_secs / u64::from(self.slideshow_interval_secs.max(1));
        if !self.slideshow_shuffle || slide_count == 1 {
            return Some((step % slide_count as u64) as usize);
        }
        let mut state = seed ^ 0x9e37_79b9_7f4a_7c15;
        let mut current = 0usize;
        for _ in 0..=step.min(1_000_000) {
            // xorshift64*
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            let next = (state.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 32) as usize % slide_count;
            current = if next == current && slide_count > 1 {
                (next + 1) % slide_count
            } else {
                next
            };
        }
        Some(current)
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub enum LockBackground {
    #[default]
    SameAsDesktop,
    Builtin(String),
    SolidColor(Rgb),
    Picture(String),
}

impl LockBackground {
    pub fn kind_str(&self) -> &'static str {
        match self {
            LockBackground::SameAsDesktop => "same_as_desktop",
            LockBackground::Builtin(_) => "builtin",
            LockBackground::SolidColor(_) => "solid",
            LockBackground::Picture(_) => "picture",
        }
    }
    pub fn describe(&self) -> String {
        match self {
            LockBackground::SameAsDesktop => "Same as desktop".into(),
            LockBackground::Builtin(name) => format!("Built-in: {name}"),
            LockBackground::SolidColor(c) => format!("Solid colour {c}"),
            LockBackground::Picture(p) => format!("Picture: {p}"),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LockScreenSettings {
    pub background: LockBackground,
    pub show_clock: bool,
    pub show_date: bool,
    /// Notification previews on the lock screen (content itself is a
    /// privacy setting; this is only whether the area exists).
    pub show_notifications: bool,
    /// Backdrop blur/dim over the background, percent.
    pub blur_pct: u8,
    pub dim_pct: u8,
}

impl Default for LockScreenSettings {
    fn default() -> Self {
        Self {
            background: LockBackground::SameAsDesktop,
            show_clock: true,
            show_date: true,
            show_notifications: false,
            blur_pct: 40,
            dim_pct: 25,
        }
    }
}

impl LockScreenSettings {
    fn validate(&self, errors: &mut Vec<ValidationError>) {
        match &self.background {
            LockBackground::Builtin(name) => {
                if !BUILTIN_WALLPAPERS.contains(&name.as_str()) {
                    err(
                        errors,
                        "personalization.lock_screen.background",
                        "unknown_builtin_wallpaper",
                        format!("{name:?} is not a built-in wallpaper"),
                    );
                }
            }
            LockBackground::Picture(path) => {
                validate_image_path(errors, "personalization.lock_screen.path", path, false)
            }
            LockBackground::SameAsDesktop | LockBackground::SolidColor(_) => {}
        }
        check_range(
            errors,
            "personalization.lock_screen.blur_pct",
            self.blur_pct as i64,
            0,
            100,
        );
        check_range(
            errors,
            "personalization.lock_screen.dim_pct",
            self.dim_pct as i64,
            0,
            100,
        );
    }
}

// ---------------------------------------------------------------------
// Start menu + taskbar/dock
// ---------------------------------------------------------------------

/// Start/launcher layout family. `Windows` = centred pinned grid +
/// recommended (Win11-like), `Linux` = full-screen app grid with
/// categories (GNOME/KDE-like), `Crabby` = the shell's own crab-first
/// launcher. Names describe layout lineage, not branding assets.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum StartMenuStyle {
    Windows,
    Linux,
    #[default]
    Crabby,
}

impl StartMenuStyle {
    pub const ALL: [StartMenuStyle; 3] = [
        StartMenuStyle::Windows,
        StartMenuStyle::Linux,
        StartMenuStyle::Crabby,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            StartMenuStyle::Windows => "windows",
            StartMenuStyle::Linux => "linux",
            StartMenuStyle::Crabby => "crabby",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            StartMenuStyle::Windows => "Windows",
            StartMenuStyle::Linux => "Linux",
            StartMenuStyle::Crabby => "Crabby",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        StartMenuStyle::ALL
            .iter()
            .copied()
            .find(|s| s.as_str() == text.trim().to_ascii_lowercase())
    }
}

/// The glyph on the Start button itself.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub enum StartIcon {
    /// Follows the style (window panes / grid dots / crab).
    #[default]
    StyleDefault,
    /// Always the Crabby crab, whatever the layout style.
    Crab,
    Custom(String),
}

impl StartIcon {
    pub fn kind_str(&self) -> &'static str {
        match self {
            StartIcon::StyleDefault => "style_default",
            StartIcon::Crab => "crab",
            StartIcon::Custom(_) => "custom",
        }
    }
    pub fn describe(&self) -> String {
        match self {
            StartIcon::StyleDefault => "Style default".into(),
            StartIcon::Crab => "Crabby crab".into(),
            StartIcon::Custom(p) => format!("Custom: {p}"),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum StartLayout {
    #[default]
    PinnedFirst,
    AllAppsFirst,
    Compact,
}

impl StartLayout {
    pub fn as_str(self) -> &'static str {
        match self {
            StartLayout::PinnedFirst => "pinned_first",
            StartLayout::AllAppsFirst => "all_apps_first",
            StartLayout::Compact => "compact",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "pinned_first" => Some(Self::PinnedFirst),
            "all_apps_first" => Some(Self::AllAppsFirst),
            "compact" => Some(Self::Compact),
            _ => None,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct StartMenuSettings {
    pub style: StartMenuStyle,
    pub icon: StartIcon,
    pub layout: StartLayout,
    pub show_recent_apps: bool,
    pub show_recommended_files: bool,
}

impl Default for StartMenuSettings {
    fn default() -> Self {
        Self {
            style: StartMenuStyle::Crabby,
            icon: StartIcon::StyleDefault,
            layout: StartLayout::PinnedFirst,
            show_recent_apps: true,
            show_recommended_files: false,
        }
    }
}

impl StartMenuSettings {
    fn validate(&self, errors: &mut Vec<ValidationError>) {
        if let StartIcon::Custom(path) = &self.icon {
            validate_image_path(errors, "personalization.start.icon_path", path, true);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum TaskbarPosition {
    #[default]
    Bottom,
    Top,
    Left,
    Right,
}

impl TaskbarPosition {
    pub const ALL: [TaskbarPosition; 4] = [
        TaskbarPosition::Bottom,
        TaskbarPosition::Top,
        TaskbarPosition::Left,
        TaskbarPosition::Right,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            TaskbarPosition::Bottom => "bottom",
            TaskbarPosition::Top => "top",
            TaskbarPosition::Left => "left",
            TaskbarPosition::Right => "right",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        TaskbarPosition::ALL
            .iter()
            .copied()
            .find(|p| p.as_str() == text.trim().to_ascii_lowercase())
    }
    pub fn is_vertical(self) -> bool {
        matches!(self, TaskbarPosition::Left | TaskbarPosition::Right)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum TaskbarAlignment {
    #[default]
    Left,
    Center,
}

impl TaskbarAlignment {
    pub fn as_str(self) -> &'static str {
        match self {
            TaskbarAlignment::Left => "left",
            TaskbarAlignment::Center => "center",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "left" | "start" => Some(Self::Left),
            "center" | "centre" => Some(Self::Center),
            _ => None,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PinnedApp {
    pub app_id: String,
    pub label: String,
}

pub const MAX_PINS: usize = 32;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TaskbarSettings {
    pub position: TaskbarPosition,
    pub alignment: TaskbarAlignment,
    pub auto_hide: bool,
    /// Pointer dwell at the screen edge before the bar reappears.
    pub auto_hide_delay_ms: u32,
    /// Bar thickness in px (height when horizontal, width when vertical).
    pub thickness_px: u16,
    pub show_labels: bool,
    /// Combine windows of one app into a single button.
    pub combine_buttons: bool,
    pub show_clock: bool,
    pub pins: Vec<PinnedApp>,
}

impl Default for TaskbarSettings {
    fn default() -> Self {
        Self {
            position: TaskbarPosition::Bottom,
            alignment: TaskbarAlignment::Left,
            auto_hide: false,
            auto_hide_delay_ms: 300,
            thickness_px: 48,
            show_labels: false,
            combine_buttons: true,
            show_clock: true,
            pins: Vec::new(),
        }
    }
}

impl TaskbarSettings {
    /// Pin `app_id`; re-pinning an existing app updates its label and
    /// keeps its position. Returns false when the pin cap is reached.
    pub fn pin(&mut self, app_id: &str, label: &str) -> bool {
        if let Some(existing) = self.pins.iter_mut().find(|p| p.app_id == app_id) {
            existing.label = label.to_string();
            return true;
        }
        if self.pins.len() >= MAX_PINS {
            return false;
        }
        self.pins.push(PinnedApp {
            app_id: app_id.to_string(),
            label: label.to_string(),
        });
        true
    }
    pub fn unpin(&mut self, app_id: &str) -> bool {
        let before = self.pins.len();
        self.pins.retain(|p| p.app_id != app_id);
        self.pins.len() != before
    }
    /// Move a pin to `new_index` (clamped). False if not pinned.
    pub fn move_pin(&mut self, app_id: &str, new_index: usize) -> bool {
        let Some(from) = self.pins.iter().position(|p| p.app_id == app_id) else {
            return false;
        };
        let pin = self.pins.remove(from);
        let to = new_index.min(self.pins.len());
        self.pins.insert(to, pin);
        true
    }

    fn validate(&self, errors: &mut Vec<ValidationError>) {
        check_range(
            errors,
            "personalization.taskbar.auto_hide_delay_ms",
            self.auto_hide_delay_ms as i64,
            0,
            5000,
        );
        check_range(
            errors,
            "personalization.taskbar.thickness_px",
            self.thickness_px as i64,
            32,
            96,
        );
        if self.pins.len() > MAX_PINS {
            err(
                errors,
                "personalization.taskbar.pins",
                "too_many_pins",
                format!("{} pins, max {MAX_PINS}", self.pins.len()),
            );
        }
        let mut seen: Vec<&str> = Vec::new();
        for pin in &self.pins {
            check_app_id(errors, "personalization.taskbar.pins", &pin.app_id);
            if seen.contains(&pin.app_id.as_str()) {
                err(
                    errors,
                    "personalization.taskbar.pins",
                    "duplicate_pin",
                    format!("{} is pinned twice", pin.app_id),
                );
            }
            seen.push(&pin.app_id);
            // Pin labels are display text, not names the platform
            // resolves: backslashes/quotes are fine, controls are not.
            if pin.label.trim().is_empty()
                || pin.label.len() > 64
                || pin.label.chars().any(|c| c.is_control())
            {
                err(
                    errors,
                    "personalization.taskbar.pins.label",
                    "invalid_label",
                    "pin label must be 1-64 printable characters".into(),
                );
            }
        }
    }
}

// ---------------------------------------------------------------------
// Fonts, cursor, colour filters, effects
// ---------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum FontWeight {
    Light,
    #[default]
    Regular,
    Medium,
    Bold,
}

impl FontWeight {
    pub fn as_str(self) -> &'static str {
        match self {
            FontWeight::Light => "light",
            FontWeight::Regular => "regular",
            FontWeight::Medium => "medium",
            FontWeight::Bold => "bold",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "light" => Some(Self::Light),
            "regular" | "normal" => Some(Self::Regular),
            "medium" => Some(Self::Medium),
            "bold" => Some(Self::Bold),
            _ => None,
        }
    }
    pub fn numeric(self) -> u16 {
        match self {
            FontWeight::Light => 300,
            FontWeight::Regular => 400,
            FontWeight::Medium => 500,
            FontWeight::Bold => 700,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FontSettings {
    pub family: String,
    pub monospace_family: String,
    /// Base UI size in tenths of a point (105 = 10.5pt), so the model
    /// stays `Eq` and config round-trips exactly.
    pub size_pt_x10: u16,
    pub weight: FontWeight,
    /// Text-only scaling (accessibility text size mirrors this).
    pub text_scale_pct: u16,
    /// Whole-UI scaling (chrome, icons, spacing).
    pub ui_scale_pct: u16,
}

impl Default for FontSettings {
    fn default() -> Self {
        Self {
            family: "Inter".into(),
            monospace_family: "JetBrains Mono".into(),
            size_pt_x10: 110,
            weight: FontWeight::Regular,
            text_scale_pct: 100,
            ui_scale_pct: 100,
        }
    }
}

impl FontSettings {
    pub fn size_pt(&self) -> f32 {
        self.size_pt_x10 as f32 / 10.0
    }
    /// Effective body-text size after text scaling, in points.
    pub fn effective_size_pt(&self) -> f32 {
        self.size_pt() * self.text_scale_pct as f32 / 100.0
    }
    fn validate(&self, errors: &mut Vec<ValidationError>) {
        check_display_name(errors, "personalization.font.family", &self.family, 64);
        check_display_name(
            errors,
            "personalization.font.monospace_family",
            &self.monospace_family,
            64,
        );
        check_range(
            errors,
            "personalization.font.size_pt_x10",
            self.size_pt_x10 as i64,
            80,
            240,
        );
        check_range(
            errors,
            "personalization.font.text_scale_pct",
            self.text_scale_pct as i64,
            80,
            200,
        );
        check_range(
            errors,
            "personalization.font.ui_scale_pct",
            self.ui_scale_pct as i64,
            80,
            200,
        );
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CursorSettings {
    /// Theme name as the platform knows it ("default", "Adwaita",
    /// "breeze_cursors", a Windows scheme name, ...). Existence is a
    /// backend concern; the model only bounds the name's shape.
    pub theme: String,
    pub size_px: u16,
    /// Optional tint for themes that support recolouring.
    pub color: Option<Rgb>,
}

impl Default for CursorSettings {
    fn default() -> Self {
        Self {
            theme: "default".into(),
            size_px: 24,
            color: None,
        }
    }
}

/// Cursor sizes platforms actually ship, in px.
pub const CURSOR_SIZES: [u16; 7] = [16, 24, 32, 40, 48, 64, 96];

impl CursorSettings {
    /// Nearest shipped size (ties round up, so "large cursor" never
    /// silently shrinks).
    pub fn snapped_size_px(&self) -> u16 {
        CURSOR_SIZES
            .iter()
            .copied()
            .min_by_key(|s| (i32::from(*s) - i32::from(self.size_px)).abs())
            .unwrap_or(24)
    }
    fn validate(&self, errors: &mut Vec<ValidationError>) {
        check_display_name(errors, "personalization.cursor.theme", &self.theme, 64);
        check_range(
            errors,
            "personalization.cursor.size_px",
            self.size_px as i64,
            16,
            96,
        );
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum ColorFilterKind {
    #[default]
    None,
    Grayscale,
    Inverted,
    /// Red-blind (protanopia) correction matrix.
    Protanopia,
    /// Green-blind (deuteranopia) correction matrix.
    Deuteranopia,
    /// Blue-blind (tritanopia) correction matrix.
    Tritanopia,
    /// Warm night filter (blue-light reduction).
    Warm,
}

impl ColorFilterKind {
    pub const ALL: [ColorFilterKind; 7] = [
        ColorFilterKind::None,
        ColorFilterKind::Grayscale,
        ColorFilterKind::Inverted,
        ColorFilterKind::Protanopia,
        ColorFilterKind::Deuteranopia,
        ColorFilterKind::Tritanopia,
        ColorFilterKind::Warm,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            ColorFilterKind::None => "none",
            ColorFilterKind::Grayscale => "grayscale",
            ColorFilterKind::Inverted => "inverted",
            ColorFilterKind::Protanopia => "protanopia",
            ColorFilterKind::Deuteranopia => "deuteranopia",
            ColorFilterKind::Tritanopia => "tritanopia",
            ColorFilterKind::Warm => "warm",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        ColorFilterKind::ALL
            .iter()
            .copied()
            .find(|k| k.as_str() == text.trim().to_ascii_lowercase())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ColorFilterSettings {
    pub kind: ColorFilterKind,
    /// Blend strength, percent. 0 with a kind set is a warning, not
    /// an error: it is how a UI slider passes through "off".
    pub intensity_pct: u8,
}

impl Default for ColorFilterSettings {
    fn default() -> Self {
        Self {
            kind: ColorFilterKind::None,
            intensity_pct: 100,
        }
    }
}

impl ColorFilterSettings {
    /// Apply the filter to one colour at the configured intensity.
    /// This is the CPU reference the compositor shader must match;
    /// the colour-vision matrices are the widely used simulation
    /// approximations (Machado-style, severity 1.0), labelled as
    /// simulation, not a medical correction claim.
    pub fn apply_to(self, color: Rgb) -> Rgb {
        if self.kind == ColorFilterKind::None || self.intensity_pct == 0 {
            return color;
        }
        let (r, g, b) = (
            color.r as f32 / 255.0,
            color.g as f32 / 255.0,
            color.b as f32 / 255.0,
        );
        let (fr, fg, fb) = match self.kind {
            ColorFilterKind::None => (r, g, b),
            ColorFilterKind::Grayscale => {
                let y = 0.2126 * r + 0.7152 * g + 0.0722 * b;
                (y, y, y)
            }
            ColorFilterKind::Inverted => (1.0 - r, 1.0 - g, 1.0 - b),
            ColorFilterKind::Protanopia => (
                0.567 * r + 0.433 * g,
                0.558 * r + 0.442 * g,
                0.242 * g + 0.758 * b,
            ),
            ColorFilterKind::Deuteranopia => (
                0.625 * r + 0.375 * g,
                0.700 * r + 0.300 * g,
                0.300 * g + 0.700 * b,
            ),
            ColorFilterKind::Tritanopia => (
                0.950 * r + 0.050 * g,
                0.433 * g + 0.567 * b,
                0.475 * g + 0.525 * b,
            ),
            ColorFilterKind::Warm => (r, g * 0.88, b * 0.62),
        };
        let t = self.intensity_pct as f32 / 100.0;
        let mix = |orig: f32, filtered: f32| {
            ((orig + (filtered - orig) * t).clamp(0.0, 1.0) * 255.0).round() as u8
        };
        Rgb::new(mix(r, fr), mix(g, fg), mix(b, fb))
    }
    fn validate(&self, errors: &mut Vec<ValidationError>) {
        check_range(
            errors,
            "personalization.color_filter.intensity_pct",
            self.intensity_pct as i64,
            0,
            100,
        );
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct EffectsSettings {
    pub transparency: bool,
    /// Chrome opacity when transparency is on, percent. Floored at
    /// 40 by validation: below that text over a busy wallpaper stops
    /// being readable no matter what the palette says.
    pub opacity_pct: u8,
    pub blur: bool,
    pub animations: bool,
    pub reduce_motion: bool,
}

impl Default for EffectsSettings {
    fn default() -> Self {
        Self {
            transparency: true,
            opacity_pct: 92,
            blur: true,
            animations: true,
            reduce_motion: false,
        }
    }
}

impl EffectsSettings {
    /// Animations actually run: reduce-motion always wins.
    pub fn effective_animations(&self) -> bool {
        self.animations && !self.reduce_motion
    }
    /// Opacity actually painted: transparency off means fully opaque.
    pub fn effective_opacity_pct(&self) -> u8 {
        if self.transparency {
            self.opacity_pct
        } else {
            100
        }
    }
    fn validate(&self, errors: &mut Vec<ValidationError>) {
        check_range(
            errors,
            "personalization.effects.opacity_pct",
            self.opacity_pct as i64,
            40,
            100,
        );
    }
}

/// Per-app override: `None` fields inherit the global setting.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AppThemeOverride {
    pub app_id: String,
    pub theme: Option<ThemeMode>,
    pub accent: Option<Accent>,
}

pub const MAX_APP_OVERRIDES: usize = 64;

// ---------------------------------------------------------------------
// Aggregate
// ---------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct PersonalizationSettings {
    pub theme: ThemeMode,
    pub accent: Accent,
    pub wallpaper: WallpaperSettings,
    pub start: StartMenuSettings,
    pub taskbar: TaskbarSettings,
    pub font: FontSettings,
    pub cursor: CursorSettings,
    pub lock_screen: LockScreenSettings,
    pub color_filter: ColorFilterSettings,
    pub effects: EffectsSettings,
    pub app_overrides: Vec<AppThemeOverride>,
}

/// A resettable slice of the settings (agent `ResetSection` + the
/// Settings page's per-section "Restore defaults").
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Section {
    ThemeAndAccent,
    Wallpaper,
    StartAndTaskbar,
    FontAndCursor,
    LockScreen,
    ColorAndEffects,
    AppOverrides,
    All,
}

impl Section {
    pub fn as_str(self) -> &'static str {
        match self {
            Section::ThemeAndAccent => "theme_and_accent",
            Section::Wallpaper => "wallpaper",
            Section::StartAndTaskbar => "start_and_taskbar",
            Section::FontAndCursor => "font_and_cursor",
            Section::LockScreen => "lock_screen",
            Section::ColorAndEffects => "color_and_effects",
            Section::AppOverrides => "app_overrides",
            Section::All => "all",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "theme_and_accent" | "theme" => Some(Self::ThemeAndAccent),
            "wallpaper" => Some(Self::Wallpaper),
            "start_and_taskbar" | "layout" => Some(Self::StartAndTaskbar),
            "font_and_cursor" => Some(Self::FontAndCursor),
            "lock_screen" => Some(Self::LockScreen),
            "color_and_effects" => Some(Self::ColorAndEffects),
            "app_overrides" => Some(Self::AppOverrides),
            "all" => Some(Self::All),
            _ => None,
        }
    }
}

impl PersonalizationSettings {
    pub fn reset_section(&mut self, section: Section) {
        let d = PersonalizationSettings::default();
        match section {
            Section::ThemeAndAccent => {
                self.theme = d.theme;
                self.accent = d.accent;
            }
            Section::Wallpaper => self.wallpaper = d.wallpaper,
            Section::StartAndTaskbar => {
                self.start = d.start;
                self.taskbar = d.taskbar;
            }
            Section::FontAndCursor => {
                self.font = d.font;
                self.cursor = d.cursor;
            }
            Section::LockScreen => self.lock_screen = d.lock_screen,
            Section::ColorAndEffects => {
                self.color_filter = d.color_filter;
                self.effects = d.effects;
            }
            Section::AppOverrides => self.app_overrides.clear(),
            Section::All => *self = d,
        }
    }

    /// Effective (theme, accent) for one app: override wins per-field,
    /// everything else inherits the global choice.
    pub fn effective_for_app(&self, app_id: &str) -> (ThemeMode, Accent) {
        match self.app_overrides.iter().find(|o| o.app_id == app_id) {
            Some(o) => (
                o.theme.unwrap_or(self.theme),
                o.accent.unwrap_or(self.accent),
            ),
            None => (self.theme, self.accent),
        }
    }

    pub fn set_app_override(
        &mut self,
        app_id: &str,
        theme: Option<ThemeMode>,
        accent: Option<Accent>,
    ) -> bool {
        if theme.is_none() && accent.is_none() {
            return self.remove_app_override(app_id);
        }
        if let Some(existing) = self.app_overrides.iter_mut().find(|o| o.app_id == app_id) {
            existing.theme = theme;
            existing.accent = accent;
            return true;
        }
        if self.app_overrides.len() >= MAX_APP_OVERRIDES {
            return false;
        }
        self.app_overrides.push(AppThemeOverride {
            app_id: app_id.to_string(),
            theme,
            accent,
        });
        true
    }

    pub fn remove_app_override(&mut self, app_id: &str) -> bool {
        let before = self.app_overrides.len();
        self.app_overrides.retain(|o| o.app_id != app_id);
        self.app_overrides.len() != before
    }

    /// Every hard problem, collected. Empty vec = legal.
    pub fn validate(&self) -> Vec<ValidationError> {
        let mut errors = Vec::new();
        self.wallpaper.validate(&mut errors);
        self.start.validate(&mut errors);
        self.taskbar.validate(&mut errors);
        self.font.validate(&mut errors);
        self.cursor.validate(&mut errors);
        self.lock_screen.validate(&mut errors);
        self.color_filter.validate(&mut errors);
        self.effects.validate(&mut errors);
        if self.app_overrides.len() > MAX_APP_OVERRIDES {
            err(
                &mut errors,
                "personalization.app_overrides",
                "too_many_overrides",
                format!(
                    "{} overrides, max {MAX_APP_OVERRIDES}",
                    self.app_overrides.len()
                ),
            );
        }
        let mut seen: Vec<&str> = Vec::new();
        for o in &self.app_overrides {
            check_app_id(&mut errors, "personalization.app_overrides", &o.app_id);
            if seen.contains(&o.app_id.as_str()) {
                err(
                    &mut errors,
                    "personalization.app_overrides",
                    "duplicate_override",
                    format!("{} has two overrides", o.app_id),
                );
            }
            seen.push(&o.app_id);
            if o.theme.is_none() && o.accent.is_none() {
                err(
                    &mut errors,
                    "personalization.app_overrides",
                    "empty_override",
                    format!("override for {} changes nothing", o.app_id),
                );
            }
        }
        errors
    }

    /// Legal-but-probably-unintended combinations. `system` is the
    /// detected OS preference, used to judge the accent against the
    /// theme that will actually render.
    pub fn warnings(&self, system: Option<SystemPreference>) -> Vec<ValidationWarning> {
        let mut out = Vec::new();
        let resolved = self.theme.resolve(system);
        let report = accent_contrast(self.accent.color(), resolved);
        if !report.passes_non_text {
            err(
                &mut out,
                "personalization.accent",
                "low_accent_contrast",
                format!(
                    "accent {} is {:.2}:1 on the {} background and {:.2}:1 on its surface; \
                     WCAG non-text minimum is 3.0:1, so focus rings and selected pills may vanish",
                    self.accent.color(),
                    report.ratio_vs_background,
                    resolved.as_str(),
                    report.ratio_vs_surface
                ),
            );
        }
        if self.effects.animations && self.effects.reduce_motion {
            err(
                &mut out,
                "personalization.effects.animations",
                "motion_conflict",
                "animations are on but reduce-motion wins; animations will not run".into(),
            );
        }
        if self.effects.blur && !self.effects.transparency {
            err(
                &mut out,
                "personalization.effects.blur",
                "blur_without_transparency",
                "blur has no visible effect while transparency is off".into(),
            );
        }
        if self.color_filter.kind != ColorFilterKind::None && self.color_filter.intensity_pct == 0 {
            err(
                &mut out,
                "personalization.color_filter.intensity_pct",
                "filter_at_zero_intensity",
                "a colour filter is selected at 0% intensity, so nothing changes".into(),
            );
        }
        if self.taskbar.auto_hide
            && self.taskbar.position.is_vertical()
            && self.taskbar.alignment == TaskbarAlignment::Center
        {
            err(
                &mut out,
                "personalization.taskbar.alignment",
                "centered_vertical_bar",
                "centre alignment on a vertical auto-hiding bar can make the reveal target hard to hit".into(),
            );
        }
        out
    }
}

// ---------------------------------------------------------------------
// Real readout: environment / desktop detection (honest, read-only)
// ---------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OsKind {
    Linux,
    Windows,
    MacOs,
    Other,
}

impl OsKind {
    pub fn current() -> OsKind {
        if cfg!(target_os = "windows") {
            OsKind::Windows
        } else if cfg!(target_os = "macos") {
            OsKind::MacOs
        } else if cfg!(target_os = "linux") {
            OsKind::Linux
        } else {
            OsKind::Other
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            OsKind::Linux => "linux",
            OsKind::Windows => "windows",
            OsKind::MacOs => "macos",
            OsKind::Other => "other",
        }
    }
}

/// What the surrounding desktop actually reports. Every field is
/// optional/`Unknown`-able: absence is reported, never filled in.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct EnvironmentSnapshot {
    pub os: OsKind,
    /// `XDG_CURRENT_DESKTOP` / `DESKTOP_SESSION`, verbatim.
    pub desktop: Option<String>,
    /// "wayland" / "x11" / `XDG_SESSION_TYPE` verbatim.
    pub session_type: Option<String>,
    pub system_preference: Option<SystemPreference>,
    /// Where the preference came from, for the row description:
    /// e.g. "GTK settings.ini", "KDE kdeglobals", "COLORFGBG hint",
    /// or why it is unknown.
    pub preference_source: String,
    pub gtk_theme: Option<String>,
    /// `XCURSOR_THEME` / `XCURSOR_SIZE`, when the session exports them.
    pub cursor_theme_env: Option<String>,
    pub cursor_size_env: Option<u16>,
}

/// `gtk-application-prefer-dark-theme` from a GTK settings.ini body.
pub fn parse_gtk_prefer_dark(settings_ini: &str) -> Option<SystemPreference> {
    for line in settings_ini.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            if key.trim() == "gtk-application-prefer-dark-theme" {
                return match value.trim().to_ascii_lowercase().as_str() {
                    "true" | "1" => Some(SystemPreference::Dark),
                    "false" | "0" => Some(SystemPreference::Light),
                    _ => None,
                };
            }
        }
    }
    None
}

/// KDE `ColorScheme=` name from kdeglobals: `…Dark…` reads as a dark
/// preference, anything else that names a scheme reads as light.
pub fn parse_kde_color_scheme(kdeglobals: &str) -> Option<SystemPreference> {
    for line in kdeglobals.lines() {
        let line = line.trim();
        if let Some((key, value)) = line.split_once('=') {
            if key.trim() == "ColorScheme" {
                let value = value.trim();
                if value.is_empty() {
                    return None;
                }
                return Some(if value.to_ascii_lowercase().contains("dark") {
                    SystemPreference::Dark
                } else {
                    SystemPreference::Light
                });
            }
        }
    }
    None
}

/// `COLORFGBG` is `fg;bg` with ANSI colour numbers: a dark background
/// index (0–6, 8) hints a dark terminal theme, a light one (7, 9–15)
/// hints light. A hint only — terminals are not the desktop.
pub fn parse_colorfgbg(value: &str) -> Option<SystemPreference> {
    let bg: u8 = value.rsplit(';').next()?.trim().parse().ok()?;
    match bg {
        0..=6 | 8 => Some(SystemPreference::Dark),
        7 | 9..=15 => Some(SystemPreference::Light),
        _ => None,
    }
}

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

/// Read the real environment. Linux: env vars, then
/// `~/.config/gtk-3.0/settings.ini`, then `~/.config/kdeglobals`,
/// then the `COLORFGBG` hint. Windows/macOS: this pure model does
/// not read the registry / `NSAppearance` (that is platform-layer
/// code with its own review), so the preference is honestly
/// `Unknown` there until the integrator supplies it.
pub fn detect_environment() -> EnvironmentSnapshot {
    let os = OsKind::current();
    let desktop = env_nonempty("XDG_CURRENT_DESKTOP").or_else(|| env_nonempty("DESKTOP_SESSION"));
    let session_type = env_nonempty("XDG_SESSION_TYPE").or_else(|| {
        if env_nonempty("WAYLAND_DISPLAY").is_some() {
            Some("wayland".into())
        } else if env_nonempty("DISPLAY").is_some() {
            Some("x11".into())
        } else {
            None
        }
    });
    let (system_preference, preference_source) = detect_system_preference(os);
    EnvironmentSnapshot {
        os,
        desktop,
        session_type,
        system_preference,
        preference_source,
        gtk_theme: env_nonempty("GTK_THEME"),
        cursor_theme_env: env_nonempty("XCURSOR_THEME"),
        cursor_size_env: env_nonempty("XCURSOR_SIZE").and_then(|v| v.trim().parse().ok()),
    }
}

fn detect_system_preference(os: OsKind) -> (Option<SystemPreference>, String) {
    match os {
        OsKind::Linux => {
            if let Some(home) = env_nonempty("HOME") {
                let gtk = format!("{}/.config/gtk-3.0/settings.ini", home.trim_end_matches('/'));
                if let Ok(text) = std::fs::read_to_string(&gtk) {
                    if let Some(p) = parse_gtk_prefer_dark(&text) {
                        return (Some(p), "GTK settings.ini".into());
                    }
                }
                let kde = format!("{}/.config/kdeglobals", home.trim_end_matches('/'));
                if let Ok(text) = std::fs::read_to_string(&kde) {
                    if let Some(p) = parse_kde_color_scheme(&text) {
                        return (Some(p), "KDE kdeglobals".into());
                    }
                }
            }
            if let Some(p) = env_nonempty("COLORFGBG").and_then(|v| parse_colorfgbg(&v)) {
                return (Some(p), "COLORFGBG terminal hint".into());
            }
            (
                None,
                "unknown: no GTK/KDE preference file or terminal hint found".into(),
            )
        }
        OsKind::Windows => (
            None,
            "unknown: registry AppsUseLightTheme is platform-layer readout, not probed by this model".into(),
        ),
        OsKind::MacOs => (
            None,
            "unknown: NSAppearance is platform-layer readout, not probed by this model".into(),
        ),
        OsKind::Other => (None, "unknown: unsupported OS for preference readout".into()),
    }
}

// ---------------------------------------------------------------------
// Honest apply plans (mechanism description; executor below runs it)
// ---------------------------------------------------------------------

/// What a platform backend would have to do to make a setting real.
/// `applied` is always `false` from this module: it describes the
/// mechanism and the honest status line for the UI, and the shell
/// integrator flips it only when a backend confirms.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ApplyPlan {
    pub applied: bool,
    pub mechanism: String,
    pub status_line: String,
}

/// Per-OS wallpaper mechanism. Crabby's own compositor/shell surface
/// can always paint built-in gradients and solid colours itself;
/// picture/slideshow wallpapers and *other* desktops' wallpapers are
/// backend work, and the plan says so instead of pretending.
pub fn wallpaper_apply_plan(
    os: OsKind,
    desktop: Option<&str>,
    source: &WallpaperSource,
) -> ApplyPlan {
    let crabby_paints = matches!(
        source,
        WallpaperSource::Builtin(_) | WallpaperSource::SolidColor(_)
    );
    let mechanism = match os {
        OsKind::Linux => {
            let de = desktop.unwrap_or("").to_ascii_lowercase();
            if de.contains("gnome") || de.contains("unity") || de.contains("budgie") {
                "gsettings set org.gnome.desktop.background picture-uri[-dark] (GNOME-family), \
                 or Crabby paints its own desktop surface"
                    .into()
            } else if de.contains("kde") || de.contains("plasma") {
                "Plasma wallpaper plugin via D-Bus evaluateScript, or Crabby paints its own desktop surface".into()
            } else if de.contains("sway") || de.contains("hyprland") || de.contains("wlroots") {
                "wlr-layer-shell background surface (swaybg-style) owned by Crabby Shell".into()
            } else {
                "Crabby Shell paints its own desktop surface; no known desktop wallpaper API detected".into()
            }
        }
        OsKind::Windows => {
            "SystemParametersInfoW(SPI_SETDESKWALLPAPER) + HKCU\\Control Panel\\Desktop WallpaperStyle/TileWallpaper".into()
        }
        OsKind::MacOs => "NSWorkspace.setDesktopImageURL for each NSScreen".into(),
        OsKind::Other => "no wallpaper backend known for this OS".into(),
    };
    ApplyPlan {
        applied: false,
        mechanism,
        status_line: if crabby_paints {
            "Stored; Crabby Shell paints built-in/solid wallpapers itself, backend confirmation pending".into()
        } else {
            "Stored only; picture/slideshow wallpaper is not applied by this model".into()
        },
    }
}

/// Cursor theme/size mechanism per OS (same honesty contract).
pub fn cursor_apply_plan(os: OsKind, cursor: &CursorSettings) -> ApplyPlan {
    let mechanism = match os {
        OsKind::Linux => format!(
            "XCURSOR_THEME={} XCURSOR_SIZE={} for new sessions; running compositor needs its own cursor reload",
            cursor.theme,
            cursor.snapped_size_px()
        ),
        OsKind::Windows => "HKCU\\Control Panel\\Cursors scheme + SystemParametersInfoW(SPI_SETCURSORS)".into(),
        OsKind::MacOs => "no public cursor-theme API; size via accessibility cursor scaling only".into(),
        OsKind::Other => "no cursor backend known for this OS".into(),
    };
    ApplyPlan {
        applied: false,
        mechanism,
        status_line: "Stored only; cursor theme/size is not applied by this model".into(),
    }
}

// ---------------------------------------------------------------------
// Persistence key mapping (for the settings.toml integrator)
// ---------------------------------------------------------------------

impl PersonalizationSettings {
    /// Flat `personalization.*` key/value pairs matching the existing
    /// `settings.rs` naming (`personalization.theme/accent/wallpaper`
    /// keep their current spellings for the values they already
    /// support). Pins/overrides are `;`-joined `app_id=label` /
    /// `app_id:theme:accent` lists — the integrator may prefer JSON
    /// export for those; both spellings are documented.
    pub fn to_key_values(&self) -> Vec<(&'static str, String)> {
        let wallpaper = match &self.wallpaper.source {
            WallpaperSource::Builtin(name) => name.clone(),
            WallpaperSource::SolidColor(c) => format!("solid:{}", c.to_hex()),
            WallpaperSource::Picture(p) => format!("picture:{p}"),
            WallpaperSource::Slideshow { folder } => format!("slideshow:{folder}"),
        };
        let lock = match &self.lock_screen.background {
            LockBackground::SameAsDesktop => "same_as_desktop".to_string(),
            LockBackground::Builtin(name) => name.clone(),
            LockBackground::SolidColor(c) => format!("solid:{}", c.to_hex()),
            LockBackground::Picture(p) => format!("picture:{p}"),
        };
        let start_icon = match &self.start.icon {
            StartIcon::StyleDefault => "style_default".to_string(),
            StartIcon::Crab => "crab".to_string(),
            StartIcon::Custom(p) => format!("custom:{p}"),
        };
        vec![
            ("personalization.theme", self.theme.as_str().into()),
            ("personalization.accent", self.accent.as_config_str()),
            ("personalization.wallpaper", wallpaper),
            (
                "personalization.wallpaper.fit",
                self.wallpaper.fit.as_str().into(),
            ),
            (
                "personalization.wallpaper.slideshow_interval_secs",
                self.wallpaper.slideshow_interval_secs.to_string(),
            ),
            (
                "personalization.wallpaper.slideshow_shuffle",
                self.wallpaper.slideshow_shuffle.to_string(),
            ),
            (
                "personalization.wallpaper.background_color",
                self.wallpaper.background_color.to_hex(),
            ),
            (
                "personalization.start.style",
                self.start.style.as_str().into(),
            ),
            ("personalization.start.icon", start_icon),
            (
                "personalization.start.layout",
                self.start.layout.as_str().into(),
            ),
            (
                "personalization.start.show_recent_apps",
                self.start.show_recent_apps.to_string(),
            ),
            (
                "personalization.start.show_recommended_files",
                self.start.show_recommended_files.to_string(),
            ),
            (
                "personalization.taskbar.position",
                self.taskbar.position.as_str().into(),
            ),
            (
                "personalization.taskbar.alignment",
                self.taskbar.alignment.as_str().into(),
            ),
            (
                "personalization.taskbar.auto_hide",
                self.taskbar.auto_hide.to_string(),
            ),
            (
                "personalization.taskbar.auto_hide_delay_ms",
                self.taskbar.auto_hide_delay_ms.to_string(),
            ),
            (
                "personalization.taskbar.thickness_px",
                self.taskbar.thickness_px.to_string(),
            ),
            (
                "personalization.taskbar.show_labels",
                self.taskbar.show_labels.to_string(),
            ),
            (
                "personalization.taskbar.combine_buttons",
                self.taskbar.combine_buttons.to_string(),
            ),
            (
                "personalization.taskbar.show_clock",
                self.taskbar.show_clock.to_string(),
            ),
            (
                "personalization.taskbar.pins",
                self.taskbar
                    .pins
                    .iter()
                    .map(|p| format!("{}={}", p.app_id, p.label))
                    .collect::<Vec<_>>()
                    .join(";"),
            ),
            ("personalization.font.family", self.font.family.clone()),
            (
                "personalization.font.monospace_family",
                self.font.monospace_family.clone(),
            ),
            (
                "personalization.font.size_pt_x10",
                self.font.size_pt_x10.to_string(),
            ),
            (
                "personalization.font.weight",
                self.font.weight.as_str().into(),
            ),
            (
                "personalization.font.text_scale_pct",
                self.font.text_scale_pct.to_string(),
            ),
            (
                "personalization.font.ui_scale_pct",
                self.font.ui_scale_pct.to_string(),
            ),
            ("personalization.cursor.theme", self.cursor.theme.clone()),
            (
                "personalization.cursor.size_px",
                self.cursor.size_px.to_string(),
            ),
            (
                "personalization.cursor.color",
                self.cursor.color.map(|c| c.to_hex()).unwrap_or_default(),
            ),
            ("personalization.lock_screen.background", lock),
            (
                "personalization.lock_screen.show_clock",
                self.lock_screen.show_clock.to_string(),
            ),
            (
                "personalization.lock_screen.show_date",
                self.lock_screen.show_date.to_string(),
            ),
            (
                "personalization.lock_screen.show_notifications",
                self.lock_screen.show_notifications.to_string(),
            ),
            (
                "personalization.lock_screen.blur_pct",
                self.lock_screen.blur_pct.to_string(),
            ),
            (
                "personalization.lock_screen.dim_pct",
                self.lock_screen.dim_pct.to_string(),
            ),
            (
                "personalization.color_filter.kind",
                self.color_filter.kind.as_str().into(),
            ),
            (
                "personalization.color_filter.intensity_pct",
                self.color_filter.intensity_pct.to_string(),
            ),
            (
                "personalization.effects.transparency",
                self.effects.transparency.to_string(),
            ),
            (
                "personalization.effects.opacity_pct",
                self.effects.opacity_pct.to_string(),
            ),
            (
                "personalization.effects.blur",
                self.effects.blur.to_string(),
            ),
            (
                "personalization.effects.animations",
                self.effects.animations.to_string(),
            ),
            (
                "personalization.effects.reduce_motion",
                self.effects.reduce_motion.to_string(),
            ),
            (
                "personalization.app_overrides",
                self.app_overrides
                    .iter()
                    .map(|o| {
                        format!(
                            "{}:{}:{}",
                            o.app_id,
                            o.theme.map(|t| t.as_str()).unwrap_or(""),
                            o.accent.map(|a| a.as_config_str()).unwrap_or_default()
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(";"),
            ),
        ]
    }

    /// Inverse of [`Self::to_key_values`]: unknown keys are ignored,
    /// unparsable values fall back to defaults (the `settings.rs`
    /// load contract: a hand-edited file can never break startup).
    /// The result is *not* validated here; call [`Self::validate`].
    pub fn from_key_values<'a>(pairs: impl IntoIterator<Item = (&'a str, &'a str)>) -> Self {
        let mut s = PersonalizationSettings::default();
        for (key, value) in pairs {
            let v = value.trim();
            match key {
                "personalization.theme" => {
                    if let Some(t) = ThemeMode::parse(v) {
                        s.theme = t;
                    }
                }
                "personalization.accent" => {
                    if let Some(a) = Accent::parse_config(v) {
                        s.accent = a;
                    }
                }
                "personalization.wallpaper" => {
                    s.wallpaper.source = parse_wallpaper_value(v).unwrap_or_default();
                }
                "personalization.wallpaper.fit" => {
                    if let Some(f) = WallpaperFit::parse(v) {
                        s.wallpaper.fit = f;
                    }
                }
                "personalization.wallpaper.slideshow_interval_secs" => {
                    if let Ok(n) = v.parse() {
                        s.wallpaper.slideshow_interval_secs = n;
                    }
                }
                "personalization.wallpaper.slideshow_shuffle" => {
                    s.wallpaper.slideshow_shuffle = parse_bool(v, s.wallpaper.slideshow_shuffle)
                }
                "personalization.wallpaper.background_color" => {
                    if let Some(c) = Rgb::parse_hex(v) {
                        s.wallpaper.background_color = c;
                    }
                }
                "personalization.start.style" => {
                    if let Some(st) = StartMenuStyle::parse(v) {
                        s.start.style = st;
                    }
                }
                "personalization.start.icon" => {
                    s.start.icon = if v == "crab" {
                        StartIcon::Crab
                    } else if let Some(p) = v.strip_prefix("custom:") {
                        StartIcon::Custom(p.to_string())
                    } else {
                        StartIcon::StyleDefault
                    };
                }
                "personalization.start.layout" => {
                    if let Some(l) = StartLayout::parse(v) {
                        s.start.layout = l;
                    }
                }
                "personalization.start.show_recent_apps" => {
                    s.start.show_recent_apps = parse_bool(v, s.start.show_recent_apps)
                }
                "personalization.start.show_recommended_files" => {
                    s.start.show_recommended_files = parse_bool(v, s.start.show_recommended_files)
                }
                "personalization.taskbar.position" => {
                    if let Some(p) = TaskbarPosition::parse(v) {
                        s.taskbar.position = p;
                    }
                }
                "personalization.taskbar.alignment" => {
                    if let Some(a) = TaskbarAlignment::parse(v) {
                        s.taskbar.alignment = a;
                    }
                }
                "personalization.taskbar.auto_hide" => {
                    s.taskbar.auto_hide = parse_bool(v, s.taskbar.auto_hide)
                }
                "personalization.taskbar.auto_hide_delay_ms" => {
                    if let Ok(n) = v.parse() {
                        s.taskbar.auto_hide_delay_ms = n;
                    }
                }
                "personalization.taskbar.thickness_px" => {
                    if let Ok(n) = v.parse() {
                        s.taskbar.thickness_px = n;
                    }
                }
                "personalization.taskbar.show_labels" => {
                    s.taskbar.show_labels = parse_bool(v, s.taskbar.show_labels)
                }
                "personalization.taskbar.combine_buttons" => {
                    s.taskbar.combine_buttons = parse_bool(v, s.taskbar.combine_buttons)
                }
                "personalization.taskbar.show_clock" => {
                    s.taskbar.show_clock = parse_bool(v, s.taskbar.show_clock)
                }
                "personalization.taskbar.pins" => {
                    s.taskbar.pins = v
                        .split(';')
                        .filter(|e| !e.trim().is_empty())
                        .filter_map(|e| {
                            let (id, label) = e.split_once('=')?;
                            Some(PinnedApp {
                                app_id: id.trim().to_string(),
                                label: label.trim().to_string(),
                            })
                        })
                        .collect();
                }
                "personalization.font.family" if !v.is_empty() => s.font.family = v.to_string(),
                "personalization.font.monospace_family" if !v.is_empty() => {
                    s.font.monospace_family = v.to_string()
                }
                "personalization.font.size_pt_x10" => {
                    if let Ok(n) = v.parse() {
                        s.font.size_pt_x10 = n;
                    }
                }
                "personalization.font.weight" => {
                    if let Some(w) = FontWeight::parse(v) {
                        s.font.weight = w;
                    }
                }
                "personalization.font.text_scale_pct" => {
                    if let Ok(n) = v.parse() {
                        s.font.text_scale_pct = n;
                    }
                }
                "personalization.font.ui_scale_pct" => {
                    if let Ok(n) = v.parse() {
                        s.font.ui_scale_pct = n;
                    }
                }
                "personalization.cursor.theme" if !v.is_empty() => s.cursor.theme = v.to_string(),
                "personalization.cursor.size_px" => {
                    if let Ok(n) = v.parse() {
                        s.cursor.size_px = n;
                    }
                }
                "personalization.cursor.color" => s.cursor.color = Rgb::parse_hex(v),
                "personalization.lock_screen.background" => {
                    s.lock_screen.background = parse_lock_value(v);
                }
                "personalization.lock_screen.show_clock" => {
                    s.lock_screen.show_clock = parse_bool(v, s.lock_screen.show_clock)
                }
                "personalization.lock_screen.show_date" => {
                    s.lock_screen.show_date = parse_bool(v, s.lock_screen.show_date)
                }
                "personalization.lock_screen.show_notifications" => {
                    s.lock_screen.show_notifications =
                        parse_bool(v, s.lock_screen.show_notifications)
                }
                "personalization.lock_screen.blur_pct" => {
                    if let Ok(n) = v.parse() {
                        s.lock_screen.blur_pct = n;
                    }
                }
                "personalization.lock_screen.dim_pct" => {
                    if let Ok(n) = v.parse() {
                        s.lock_screen.dim_pct = n;
                    }
                }
                "personalization.color_filter.kind" => {
                    if let Some(k) = ColorFilterKind::parse(v) {
                        s.color_filter.kind = k;
                    }
                }
                "personalization.color_filter.intensity_pct" => {
                    if let Ok(n) = v.parse() {
                        s.color_filter.intensity_pct = n;
                    }
                }
                "personalization.effects.transparency" => {
                    s.effects.transparency = parse_bool(v, s.effects.transparency)
                }
                "personalization.effects.opacity_pct" => {
                    if let Ok(n) = v.parse() {
                        s.effects.opacity_pct = n;
                    }
                }
                "personalization.effects.blur" => s.effects.blur = parse_bool(v, s.effects.blur),
                "personalization.effects.animations" => {
                    s.effects.animations = parse_bool(v, s.effects.animations)
                }
                "personalization.effects.reduce_motion" => {
                    s.effects.reduce_motion = parse_bool(v, s.effects.reduce_motion)
                }
                "personalization.app_overrides" => {
                    s.app_overrides = v
                        .split(';')
                        .filter(|e| !e.trim().is_empty())
                        .filter_map(|e| {
                            let mut parts = e.splitn(3, ':');
                            let app_id = parts.next()?.trim().to_string();
                            let theme = parts.next().and_then(ThemeMode::parse);
                            let accent = parts.next().and_then(Accent::parse_config);
                            Some(AppThemeOverride {
                                app_id,
                                theme,
                                accent,
                            })
                        })
                        .collect();
                }
                _ => {}
            }
        }
        s
    }
}

fn parse_bool(value: &str, fallback: bool) -> bool {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => true,
        "false" | "0" | "no" | "off" => false,
        _ => fallback,
    }
}

fn parse_wallpaper_value(v: &str) -> Option<WallpaperSource> {
    if let Some(hex) = v.strip_prefix("solid:") {
        return Rgb::parse_hex(hex).map(WallpaperSource::SolidColor);
    }
    if let Some(path) = v.strip_prefix("picture:") {
        return Some(WallpaperSource::Picture(path.to_string()));
    }
    if let Some(folder) = v.strip_prefix("slideshow:") {
        return Some(WallpaperSource::Slideshow {
            folder: folder.to_string(),
        });
    }
    if BUILTIN_WALLPAPERS.contains(&v) {
        return Some(WallpaperSource::Builtin(v.to_string()));
    }
    None
}

fn parse_lock_value(v: &str) -> LockBackground {
    if let Some(hex) = v.strip_prefix("solid:") {
        if let Some(c) = Rgb::parse_hex(hex) {
            return LockBackground::SolidColor(c);
        }
    }
    if let Some(path) = v.strip_prefix("picture:") {
        return LockBackground::Picture(path.to_string());
    }
    if BUILTIN_WALLPAPERS.contains(&v) {
        return LockBackground::Builtin(v.to_string());
    }
    LockBackground::SameAsDesktop
}

// ---------------------------------------------------------------------
// Settings rows (the model the shell renders)
// ---------------------------------------------------------------------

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
    /// Percent/px stepper; `frac` drives the mini bar.
    Stepper {
        label: String,
        frac: f32,
    },
    /// Colour swatch row: current colour + its contrast verdict.
    Swatch {
        color: Rgb,
        detail: String,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub id: &'static str,
    pub label: String,
    pub desc: String,
    pub kind: RowKind,
}

fn info(id: &'static str, label: &str, desc: String, value: String) -> Row {
    Row {
        id,
        label: label.into(),
        desc,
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
fn choice(
    id: &'static str,
    label: &str,
    desc: String,
    options: Vec<String>,
    selected: usize,
) -> Row {
    Row {
        id,
        label: label.into(),
        desc,
        kind: RowKind::Choice { options, selected },
    }
}
fn stepper(id: &'static str, label: &str, desc: &str, value_label: String, frac: f32) -> Row {
    Row {
        id,
        label: label.into(),
        desc: desc.into(),
        kind: RowKind::Stepper {
            label: value_label,
            frac: frac.clamp(0.0, 1.0),
        },
    }
}

/// The Personalization page rows, in display order. Descriptions are
/// honest about application: theme/accent paint shell chrome today
/// (Settings panel itself pending — see module docs), the rest are
/// stored preferences until their backends land.
pub fn rows(s: &PersonalizationSettings, env: &EnvironmentSnapshot) -> Vec<Row> {
    let resolved = s.theme.resolve(env.system_preference);
    let report = accent_contrast(s.accent.color(), resolved);
    let theme_selected = ThemeMode::ALL
        .iter()
        .position(|t| *t == s.theme)
        .unwrap_or(3);
    let accent_options: Vec<String> = AccentPreset::ALL
        .iter()
        .map(|p| {
            let name = p.as_str();
            let mut c = name.chars();
            match c.next() {
                Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
                None => String::new(),
            }
        })
        .collect();
    let accent_selected = match s.accent {
        Accent::Preset(p) => AccentPreset::ALL.iter().position(|x| *x == p).unwrap_or(0),
        Accent::Custom(_) => usize::MAX, // no preset selected; swatch row shows the colour
    };
    let system_desc = match (s.theme, env.system_preference) {
        (ThemeMode::System, Some(p)) => format!(
            "Following the system ({:?}, via {}); applies to shell chrome, Settings panel theming pending",
            p, env.preference_source
        ),
        (ThemeMode::System, None) => format!(
            "System preference {}; falling back to Glass",
            env.preference_source
        ),
        _ => "Applies to shell chrome; Settings panel theming pending".into(),
    };
    vec![
        choice(
            "personalization.theme",
            "Theme",
            system_desc,
            ThemeMode::ALL
                .iter()
                .map(|t| t.label().to_string())
                .collect(),
            theme_selected,
        ),
        choice(
            "personalization.accent",
            "Accent colour",
            format!(
                "Applies to shell highlights; {:.2}:1 on the {} background{}",
                report.ratio_vs_background,
                resolved.as_str(),
                if report.passes_non_text {
                    ""
                } else {
                    " (below the 3:1 visibility minimum)"
                }
            ),
            accent_options,
            accent_selected.min(AccentPreset::ALL.len() - 1),
        ),
        Row {
            id: "personalization.accent.custom",
            label: "Custom accent".into(),
            desc: "Any #rrggbb colour; label text picks black/white for contrast".into(),
            kind: RowKind::Swatch {
                color: s.accent.color(),
                detail: format!(
                    "{} · text on accent {} at {:.2}:1",
                    s.accent.color(),
                    report.text_on_accent,
                    report.ratio_text_on_accent
                ),
            },
        },
        choice(
            "personalization.wallpaper",
            "Wallpaper",
            format!(
                "{}; picture/solid/slideshow sources apply through the personalization backend",
                wallpaper_apply_plan(env.os, env.desktop.as_deref(), &s.wallpaper.source)
                    .status_line
            ),
            // The four names the core row offers (dispatch target);
            // dawn/midnight stay model-only built-ins.
            ["deep-sea", "sunset", "forest", "mono"]
                .iter()
                .map(|n| n.to_string())
                .collect(),
            match &s.wallpaper.source {
                WallpaperSource::Builtin(name) => ["deep-sea", "sunset", "forest", "mono"]
                    .iter()
                    .position(|n| n == name)
                    .unwrap_or(0),
                _ => 0,
            },
        ),
        choice(
            "personalization.wallpaper.fit",
            "Wallpaper fit",
            "How a picture fills the screen (stored)".into(),
            WallpaperFit::ALL
                .iter()
                .map(|f| f.as_str().to_string())
                .collect(),
            WallpaperFit::ALL
                .iter()
                .position(|f| *f == s.wallpaper.fit)
                .unwrap_or(0),
        ),
        stepper(
            "personalization.wallpaper.slideshow_interval_secs",
            "Slideshow interval",
            "Seconds per slide when a slideshow folder is chosen (stored)",
            format!("{} min", s.wallpaper.slideshow_interval_secs / 60),
            s.wallpaper.slideshow_interval_secs as f32 / SLIDESHOW_MAX_SECS as f32,
        ),
        choice(
            "personalization.start.style",
            "Start menu style",
            "Layout family for the launcher (stored; shell layout pending)".into(),
            StartMenuStyle::ALL
                .iter()
                .map(|st| st.label().to_string())
                .collect(),
            StartMenuStyle::ALL
                .iter()
                .position(|st| *st == s.start.style)
                .unwrap_or(2),
        ),
        info(
            "personalization.start.icon",
            "Start button icon",
            "Crabby crab, style default, or a custom image (stored)".into(),
            s.start.icon.describe(),
        ),
        choice(
            "personalization.taskbar.position",
            "Taskbar position",
            "Edge the taskbar/dock sits on (stored; shell layout pending)".into(),
            TaskbarPosition::ALL
                .iter()
                .map(|p| p.as_str().to_string())
                .collect(),
            TaskbarPosition::ALL
                .iter()
                .position(|p| *p == s.taskbar.position)
                .unwrap_or(0),
        ),
        choice(
            "personalization.taskbar.alignment",
            "Taskbar alignment",
            "Pinned/running apps from the start edge or centred (stored)".into(),
            vec!["Left".into(), "Center".into()],
            match s.taskbar.alignment {
                TaskbarAlignment::Left => 0,
                TaskbarAlignment::Center => 1,
            },
        ),
        toggle(
            "personalization.taskbar.auto_hide",
            "Auto-hide taskbar",
            "Stored; shell layout pending",
            s.taskbar.auto_hide,
        ),
        info(
            "personalization.taskbar.pins",
            "Pinned apps",
            "Apps pinned to the taskbar, in order".into(),
            if s.taskbar.pins.is_empty() {
                "None pinned".into()
            } else {
                s.taskbar
                    .pins
                    .iter()
                    .map(|p| p.label.clone())
                    .collect::<Vec<_>>()
                    .join(", ")
            },
        ),
        info(
            "personalization.font.family",
            "Font",
            "UI font family (stored; text engine wiring pending)".into(),
            format!("{} {:.1}pt", s.font.family, s.font.size_pt()),
        ),
        stepper(
            "personalization.font.text_scale_pct",
            "Text size",
            "Text-only scaling (stored)",
            format!("{}%", s.font.text_scale_pct),
            s.font.text_scale_pct as f32 / 200.0,
        ),
        stepper(
            "personalization.font.ui_scale_pct",
            "UI scale",
            "Whole-interface scaling (stored)".into(),
            format!("{}%", s.font.ui_scale_pct),
            s.font.ui_scale_pct as f32 / 200.0,
        ),
        info(
            "personalization.cursor",
            "Cursor",
            cursor_apply_plan(env.os, &s.cursor).status_line,
            format!("{} · {}px", s.cursor.theme, s.cursor.snapped_size_px()),
        ),
        info(
            "personalization.lock_screen.background",
            "Lock screen background",
            "Stored; lock screen wiring pending".into(),
            s.lock_screen.background.describe(),
        ),
        toggle(
            "personalization.lock_screen.show_notifications",
            "Lock screen notifications",
            "Show the notification area on the lock screen (stored)",
            s.lock_screen.show_notifications,
        ),
        choice(
            "personalization.color_filter.kind",
            "Colour filter",
            "Display colour filter (stored; compositor shader pending)".into(),
            ColorFilterKind::ALL
                .iter()
                .map(|k| k.as_str().to_string())
                .collect(),
            ColorFilterKind::ALL
                .iter()
                .position(|k| *k == s.color_filter.kind)
                .unwrap_or(0),
        ),
        toggle(
            "personalization.effects.transparency",
            "Transparency",
            "Translucent chrome over the wallpaper (stored)",
            s.effects.transparency,
        ),
        stepper(
            "personalization.effects.opacity_pct",
            "Chrome opacity",
            "Opacity when transparency is on (stored)",
            format!("{}%", s.effects.effective_opacity_pct()),
            s.effects.effective_opacity_pct() as f32 / 100.0,
        ),
        toggle(
            "personalization.effects.animations",
            "Animations",
            "Window and shell animations (stored)",
            s.effects.animations,
        ),
        toggle(
            "personalization.effects.reduce_motion",
            "Reduce motion",
            "Overrides Animations when on (stored)",
            s.effects.reduce_motion,
        ),
        info(
            "personalization.app_overrides",
            "Per-app themes",
            "Apps with their own theme/accent override".into(),
            if s.app_overrides.is_empty() {
                "None".into()
            } else {
                format!("{} app(s)", s.app_overrides.len())
            },
        ),
        info(
            "personalization.environment",
            "Detected desktop",
            format!("Preference source: {}", env.preference_source),
            format!(
                "{} · {} · {}",
                env.os.as_str(),
                env.desktop.as_deref().unwrap_or("desktop unknown"),
                env.session_type.as_deref().unwrap_or("session unknown")
            ),
        ),
    ]
}

// ---------------------------------------------------------------------
// Theme JSON import/export (hand-rolled, pure std, size/depth capped)
// ---------------------------------------------------------------------

pub const THEME_JSON_SCHEMA: u32 = 1;
const MAX_JSON_BYTES: usize = 256 * 1024;
const MAX_JSON_DEPTH: usize = 32;

fn json_escape(text: &str, out: &mut String) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Export the full personalization model as a theme file. The format
/// is the contract in `docs/SETTINGS_PERSONALIZATION.md`: schema-
/// versioned, every field spelled out, colours as `#rrggbb`.
pub fn export_theme_json(s: &PersonalizationSettings) -> String {
    let mut o = String::new();
    let esc = |o: &mut String, v: &str| json_escape(v, o);
    o.push_str("{\n");
    o.push_str(&format!(
        "  \"schema\": {THEME_JSON_SCHEMA},\n  \"kind\": \"crabby-personalization-theme\",\n"
    ));
    o.push_str("  \"theme\": ");
    esc(&mut o, s.theme.as_str());
    o.push_str(",\n  \"accent\": ");
    esc(&mut o, &s.accent.as_config_str());
    // Wallpaper
    o.push_str(",\n  \"wallpaper\": {\"kind\": ");
    esc(&mut o, s.wallpaper.source.kind_str());
    match &s.wallpaper.source {
        WallpaperSource::Builtin(name) => {
            o.push_str(", \"name\": ");
            esc(&mut o, name);
        }
        WallpaperSource::SolidColor(c) => {
            o.push_str(", \"color\": ");
            esc(&mut o, &c.to_hex());
        }
        WallpaperSource::Picture(p) => {
            o.push_str(", \"path\": ");
            esc(&mut o, p);
        }
        WallpaperSource::Slideshow { folder } => {
            o.push_str(", \"folder\": ");
            esc(&mut o, folder);
        }
    }
    o.push_str(&format!(
        ", \"fit\": \"{}\", \"slideshow_interval_secs\": {}, \"slideshow_shuffle\": {}, \"background_color\": \"{}\"}},\n",
        s.wallpaper.fit.as_str(),
        s.wallpaper.slideshow_interval_secs,
        s.wallpaper.slideshow_shuffle,
        s.wallpaper.background_color.to_hex()
    ));
    // Start
    o.push_str(&format!(
        "  \"start\": {{\"style\": \"{}\", \"layout\": \"{}\", \"show_recent_apps\": {}, \"show_recommended_files\": {}, \"icon\": {{\"kind\": \"{}\"",
        s.start.style.as_str(),
        s.start.layout.as_str(),
        s.start.show_recent_apps,
        s.start.show_recommended_files,
        s.start.icon.kind_str()
    ));
    if let StartIcon::Custom(p) = &s.start.icon {
        o.push_str(", \"path\": ");
        esc(&mut o, p);
    }
    o.push_str("}},\n");
    // Taskbar
    o.push_str(&format!(
        "  \"taskbar\": {{\"position\": \"{}\", \"alignment\": \"{}\", \"auto_hide\": {}, \"auto_hide_delay_ms\": {}, \"thickness_px\": {}, \"show_labels\": {}, \"combine_buttons\": {}, \"show_clock\": {}, \"pins\": [",
        s.taskbar.position.as_str(),
        s.taskbar.alignment.as_str(),
        s.taskbar.auto_hide,
        s.taskbar.auto_hide_delay_ms,
        s.taskbar.thickness_px,
        s.taskbar.show_labels,
        s.taskbar.combine_buttons,
        s.taskbar.show_clock
    ));
    for (i, pin) in s.taskbar.pins.iter().enumerate() {
        if i > 0 {
            o.push_str(", ");
        }
        o.push_str("{\"app_id\": ");
        esc(&mut o, &pin.app_id);
        o.push_str(", \"label\": ");
        esc(&mut o, &pin.label);
        o.push('}');
    }
    o.push_str("]},\n");
    // Font + cursor
    o.push_str("  \"font\": {\"family\": ");
    esc(&mut o, &s.font.family);
    o.push_str(", \"monospace_family\": ");
    esc(&mut o, &s.font.monospace_family);
    o.push_str(&format!(
        ", \"size_pt_x10\": {}, \"weight\": \"{}\", \"text_scale_pct\": {}, \"ui_scale_pct\": {}}},\n",
        s.font.size_pt_x10,
        s.font.weight.as_str(),
        s.font.text_scale_pct,
        s.font.ui_scale_pct
    ));
    o.push_str("  \"cursor\": {\"theme\": ");
    esc(&mut o, &s.cursor.theme);
    o.push_str(&format!(", \"size_px\": {}", s.cursor.size_px));
    if let Some(c) = s.cursor.color {
        o.push_str(&format!(", \"color\": \"{}\"", c.to_hex()));
    }
    o.push_str("},\n");
    // Lock screen
    o.push_str("  \"lock_screen\": {\"background\": {\"kind\": ");
    esc(&mut o, s.lock_screen.background.kind_str());
    match &s.lock_screen.background {
        LockBackground::Builtin(name) => {
            o.push_str(", \"name\": ");
            esc(&mut o, name);
        }
        LockBackground::SolidColor(c) => {
            o.push_str(", \"color\": ");
            esc(&mut o, &c.to_hex());
        }
        LockBackground::Picture(p) => {
            o.push_str(", \"path\": ");
            esc(&mut o, p);
        }
        LockBackground::SameAsDesktop => {}
    }
    o.push_str(&format!(
        "}}, \"show_clock\": {}, \"show_date\": {}, \"show_notifications\": {}, \"blur_pct\": {}, \"dim_pct\": {}}},\n",
        s.lock_screen.show_clock,
        s.lock_screen.show_date,
        s.lock_screen.show_notifications,
        s.lock_screen.blur_pct,
        s.lock_screen.dim_pct
    ));
    o.push_str(&format!(
        "  \"color_filter\": {{\"kind\": \"{}\", \"intensity_pct\": {}}},\n",
        s.color_filter.kind.as_str(),
        s.color_filter.intensity_pct
    ));
    o.push_str(&format!(
        "  \"effects\": {{\"transparency\": {}, \"opacity_pct\": {}, \"blur\": {}, \"animations\": {}, \"reduce_motion\": {}}},\n",
        s.effects.transparency,
        s.effects.opacity_pct,
        s.effects.blur,
        s.effects.animations,
        s.effects.reduce_motion
    ));
    o.push_str("  \"app_overrides\": [");
    for (i, ov) in s.app_overrides.iter().enumerate() {
        if i > 0 {
            o.push_str(", ");
        }
        o.push_str("{\"app_id\": ");
        esc(&mut o, &ov.app_id);
        if let Some(t) = ov.theme {
            o.push_str(&format!(", \"theme\": \"{}\"", t.as_str()));
        }
        if let Some(a) = ov.accent {
            o.push_str(", \"accent\": ");
            esc(&mut o, &a.as_config_str());
        }
        o.push('}');
    }
    o.push_str("]\n}\n");
    o
}

#[derive(Clone, Debug, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
    fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }
    fn as_i64(&self) -> Option<i64> {
        match self {
            Json::Num(n) if n.fract() == 0.0 && *n >= -9.0e15 && *n <= 9.0e15 => Some(*n as i64),
            _ => None,
        }
    }
    fn as_arr(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(a) => Some(a),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn parse(text: &'a str) -> Result<Json, String> {
        if text.len() > MAX_JSON_BYTES {
            return Err(format!(
                "theme file is {} bytes, max {MAX_JSON_BYTES}",
                text.len()
            ));
        }
        let mut p = JsonParser {
            bytes: text.as_bytes(),
            pos: 0,
        };
        let value = p.value(0)?;
        p.ws();
        if p.pos != p.bytes.len() {
            return Err(format!("trailing data at byte {}", p.pos));
        }
        Ok(value)
    }
    fn ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.pos += 1;
        }
    }
    fn peek(&mut self) -> Result<u8, String> {
        self.ws();
        self.bytes
            .get(self.pos)
            .copied()
            .ok_or_else(|| "unexpected end of JSON".to_string())
    }
    fn expect(&mut self, byte: u8) -> Result<(), String> {
        if self.peek()? == byte {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!("expected {:?} at byte {}", byte as char, self.pos))
        }
    }
    fn literal(&mut self, word: &str, value: Json) -> Result<Json, String> {
        if self.bytes[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(value)
        } else {
            Err(format!("invalid literal at byte {}", self.pos))
        }
    }
    fn value(&mut self, depth: usize) -> Result<Json, String> {
        if depth > MAX_JSON_DEPTH {
            return Err(format!("JSON nested deeper than {MAX_JSON_DEPTH}"));
        }
        match self.peek()? {
            b'{' => {
                self.pos += 1;
                let mut pairs = Vec::new();
                if self.peek()? == b'}' {
                    self.pos += 1;
                    return Ok(Json::Obj(pairs));
                }
                loop {
                    let key = match self.value(depth + 1)? {
                        Json::Str(s) => s,
                        _ => {
                            return Err(format!("object key must be a string at byte {}", self.pos))
                        }
                    };
                    self.expect(b':')?;
                    let val = self.value(depth + 1)?;
                    pairs.push((key, val));
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b'}' => {
                            self.pos += 1;
                            return Ok(Json::Obj(pairs));
                        }
                        c => {
                            return Err(format!(
                                "expected , or }} at byte {}, got {:?}",
                                self.pos, c as char
                            ))
                        }
                    }
                }
            }
            b'[' => {
                self.pos += 1;
                let mut items = Vec::new();
                if self.peek()? == b']' {
                    self.pos += 1;
                    return Ok(Json::Arr(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b']' => {
                            self.pos += 1;
                            return Ok(Json::Arr(items));
                        }
                        c => {
                            return Err(format!(
                                "expected , or ] at byte {}, got {:?}",
                                self.pos, c as char
                            ))
                        }
                    }
                }
            }
            b'"' => Ok(Json::Str(self.string()?)),
            b't' => self.literal("true", Json::Bool(true)),
            b'f' => self.literal("false", Json::Bool(false)),
            b'n' => self.literal("null", Json::Null),
            b'-' | b'0'..=b'9' => self.number(),
            c => Err(format!("unexpected {:?} at byte {}", c as char, self.pos)),
        }
    }
    fn number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        while self.pos < self.bytes.len()
            && matches!(
                self.bytes[self.pos],
                b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9'
            )
        {
            self.pos += 1;
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .ok()
            .and_then(|t| t.parse::<f64>().ok())
            .filter(|n| n.is_finite())
            .map(Json::Num)
            .ok_or_else(|| format!("invalid number at byte {start}"))
    }
    fn hex4(&mut self) -> Result<u32, String> {
        let mut value = 0u32;
        for _ in 0..4 {
            let c = *self
                .bytes
                .get(self.pos)
                .ok_or_else(|| "truncated \\u escape".to_string())?;
            self.pos += 1;
            let digit = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => return Err("invalid \\u escape".into()),
            };
            value = value * 16 + u32::from(digit);
        }
        Ok(value)
    }
    fn string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let byte = *self
                .bytes
                .get(self.pos)
                .ok_or_else(|| "unterminated string".to_string())?;
            self.pos += 1;
            match byte {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = *self
                        .bytes
                        .get(self.pos)
                        .ok_or_else(|| "unterminated escape".to_string())?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let first = self.hex4()?;
                            if (0xd800..0xdc00).contains(&first)
                                && self.bytes[self.pos..].starts_with(b"\\u")
                            {
                                self.pos += 2;
                                let second = self.hex4()?;
                                if (0xdc00..0xe000).contains(&second) {
                                    let cp =
                                        0x1_0000 + ((first - 0xd800) << 10) + (second - 0xdc00);
                                    out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
                                    continue;
                                }
                                out.push('\u{fffd}');
                                out.push(char::from_u32(second).unwrap_or('\u{fffd}'));
                            } else {
                                out.push(char::from_u32(first).unwrap_or('\u{fffd}'));
                            }
                        }
                        _ => return Err(format!("invalid escape at byte {}", self.pos)),
                    }
                }
                _ => {
                    // Re-decode one UTF-8 char starting at byte.
                    let start = self.pos - 1;
                    let rest = &self.bytes[start..];
                    let text = std::str::from_utf8(rest)
                        .map_err(|_| format!("invalid UTF-8 at byte {start}"))?;
                    let c = text.chars().next().ok_or("unterminated string")?;
                    if (c as u32) < 0x20 {
                        return Err(format!("control character in string at byte {start}"));
                    }
                    out.push(c);
                    self.pos = start + c.len_utf8();
                }
            }
        }
    }
}

fn json_err(message: String) -> Vec<ValidationError> {
    vec![ValidationError {
        field: "personalization.theme_json",
        code: "invalid_theme_json",
        message,
    }]
}

/// Import a theme file produced by [`export_theme_json`] (or written
/// by hand to the same schema). Missing fields fall back to defaults;
/// unknown fields are ignored for forward compatibility; a newer
/// schema version, wrong types, or a model that fails
/// [`PersonalizationSettings::validate`] are rejected as a whole —
/// import never half-applies.
pub fn import_theme_json(text: &str) -> Result<PersonalizationSettings, Vec<ValidationError>> {
    let root = JsonParser::parse(text).map_err(json_err)?;
    if !matches!(root, Json::Obj(_)) {
        return Err(json_err("theme file must be a JSON object".into()));
    }
    if let Some(schema) = root.get("schema") {
        match schema.as_i64() {
            Some(n) if n >= 1 && n <= i64::from(THEME_JSON_SCHEMA) => {}
            Some(n) => {
                return Err(json_err(format!(
                    "theme schema {n} is newer than supported {THEME_JSON_SCHEMA}"
                )))
            }
            None => return Err(json_err("\"schema\" must be an integer".into())),
        }
    }
    let mut s = PersonalizationSettings::default();
    let mut problems: Vec<ValidationError> = Vec::new();
    let mut bad = |field: &'static str, what: &str| {
        problems.push(ValidationError {
            field,
            code: "invalid_theme_json",
            message: format!("{what} has the wrong type or an unknown value"),
        });
    };
    if let Some(v) = root.get("theme") {
        match v.as_str().and_then(ThemeMode::parse) {
            Some(t) => s.theme = t,
            None => bad("personalization.theme", "\"theme\""),
        }
    }
    if let Some(v) = root.get("accent") {
        match v.as_str().and_then(Accent::parse_config) {
            Some(a) => s.accent = a,
            None => bad(
                "personalization.accent",
                "\"accent\" (preset name or #rrggbb)",
            ),
        }
    }
    if let Some(w) = root.get("wallpaper") {
        match w.get("kind").and_then(Json::as_str) {
            Some("builtin") => match w.get("name").and_then(Json::as_str) {
                Some(name) => s.wallpaper.source = WallpaperSource::Builtin(name.into()),
                None => bad("personalization.wallpaper", "\"wallpaper.name\""),
            },
            Some("solid") => match w
                .get("color")
                .and_then(Json::as_str)
                .and_then(Rgb::parse_hex)
            {
                Some(c) => s.wallpaper.source = WallpaperSource::SolidColor(c),
                None => bad("personalization.wallpaper", "\"wallpaper.color\" (#rrggbb)"),
            },
            Some("picture") => match w.get("path").and_then(Json::as_str) {
                Some(p) => s.wallpaper.source = WallpaperSource::Picture(p.into()),
                None => bad("personalization.wallpaper", "\"wallpaper.path\""),
            },
            Some("slideshow") => match w.get("folder").and_then(Json::as_str) {
                Some(f) => s.wallpaper.source = WallpaperSource::Slideshow { folder: f.into() },
                None => bad("personalization.wallpaper", "\"wallpaper.folder\""),
            },
            _ => bad("personalization.wallpaper", "\"wallpaper.kind\""),
        }
        if let Some(v) = w.get("fit") {
            match v.as_str().and_then(WallpaperFit::parse) {
                Some(f) => s.wallpaper.fit = f,
                None => bad("personalization.wallpaper.fit", "\"wallpaper.fit\""),
            }
        }
        if let Some(v) = w.get("slideshow_interval_secs") {
            match v.as_i64() {
                Some(n) => {
                    s.wallpaper.slideshow_interval_secs = n.clamp(0, i64::from(u32::MAX)) as u32
                }
                None => bad(
                    "personalization.wallpaper.slideshow_interval_secs",
                    "interval",
                ),
            }
        }
        if let Some(v) = w.get("slideshow_shuffle") {
            match v.as_bool() {
                Some(b) => s.wallpaper.slideshow_shuffle = b,
                None => bad("personalization.wallpaper.slideshow_shuffle", "shuffle"),
            }
        }
        if let Some(v) = w.get("background_color") {
            match v.as_str().and_then(Rgb::parse_hex) {
                Some(c) => s.wallpaper.background_color = c,
                None => bad(
                    "personalization.wallpaper.background_color",
                    "background colour",
                ),
            }
        }
    }
    if let Some(st) = root.get("start") {
        if let Some(v) = st.get("style") {
            match v.as_str().and_then(StartMenuStyle::parse) {
                Some(x) => s.start.style = x,
                None => bad("personalization.start.style", "\"start.style\""),
            }
        }
        if let Some(v) = st.get("layout") {
            match v.as_str().and_then(StartLayout::parse) {
                Some(x) => s.start.layout = x,
                None => bad("personalization.start.layout", "\"start.layout\""),
            }
        }
        if let Some(b) = st.get("show_recent_apps").and_then(Json::as_bool) {
            s.start.show_recent_apps = b;
        }
        if let Some(b) = st.get("show_recommended_files").and_then(Json::as_bool) {
            s.start.show_recommended_files = b;
        }
        if let Some(icon) = st.get("icon") {
            match icon.get("kind").and_then(Json::as_str) {
                Some("style_default") => s.start.icon = StartIcon::StyleDefault,
                Some("crab") => s.start.icon = StartIcon::Crab,
                Some("custom") => match icon.get("path").and_then(Json::as_str) {
                    Some(p) => s.start.icon = StartIcon::Custom(p.into()),
                    None => bad("personalization.start.icon_path", "\"start.icon.path\""),
                },
                _ => bad("personalization.start.icon", "\"start.icon.kind\""),
            }
        }
    }
    if let Some(tb) = root.get("taskbar") {
        if let Some(v) = tb.get("position") {
            match v.as_str().and_then(TaskbarPosition::parse) {
                Some(p) => s.taskbar.position = p,
                None => bad("personalization.taskbar.position", "\"taskbar.position\""),
            }
        }
        if let Some(v) = tb.get("alignment") {
            match v.as_str().and_then(TaskbarAlignment::parse) {
                Some(a) => s.taskbar.alignment = a,
                None => bad("personalization.taskbar.alignment", "\"taskbar.alignment\""),
            }
        }
        for (key, slot) in [
            ("auto_hide", &mut s.taskbar.auto_hide),
            ("show_labels", &mut s.taskbar.show_labels),
            ("combine_buttons", &mut s.taskbar.combine_buttons),
            ("show_clock", &mut s.taskbar.show_clock),
        ] {
            if let Some(b) = tb.get(key).and_then(Json::as_bool) {
                *slot = b;
            }
        }
        if let Some(n) = tb.get("auto_hide_delay_ms").and_then(Json::as_i64) {
            s.taskbar.auto_hide_delay_ms = n.clamp(0, i64::from(u32::MAX)) as u32;
        }
        if let Some(n) = tb.get("thickness_px").and_then(Json::as_i64) {
            s.taskbar.thickness_px = n.clamp(0, i64::from(u16::MAX)) as u16;
        }
        if let Some(pins) = tb.get("pins") {
            match pins.as_arr() {
                Some(items) => {
                    s.taskbar.pins.clear();
                    for item in items {
                        match (
                            item.get("app_id").and_then(Json::as_str),
                            item.get("label").and_then(Json::as_str),
                        ) {
                            (Some(id), Some(label)) => s.taskbar.pins.push(PinnedApp {
                                app_id: id.into(),
                                label: label.into(),
                            }),
                            _ => bad("personalization.taskbar.pins", "pin entry"),
                        }
                    }
                }
                None => bad("personalization.taskbar.pins", "\"taskbar.pins\""),
            }
        }
    }
    if let Some(f) = root.get("font") {
        if let Some(v) = f.get("family").and_then(Json::as_str) {
            s.font.family = v.into();
        }
        if let Some(v) = f.get("monospace_family").and_then(Json::as_str) {
            s.font.monospace_family = v.into();
        }
        if let Some(n) = f.get("size_pt_x10").and_then(Json::as_i64) {
            s.font.size_pt_x10 = n.clamp(0, i64::from(u16::MAX)) as u16;
        }
        if let Some(v) = f.get("weight") {
            match v.as_str().and_then(FontWeight::parse) {
                Some(w) => s.font.weight = w,
                None => bad("personalization.font.weight", "\"font.weight\""),
            }
        }
        if let Some(n) = f.get("text_scale_pct").and_then(Json::as_i64) {
            s.font.text_scale_pct = n.clamp(0, i64::from(u16::MAX)) as u16;
        }
        if let Some(n) = f.get("ui_scale_pct").and_then(Json::as_i64) {
            s.font.ui_scale_pct = n.clamp(0, i64::from(u16::MAX)) as u16;
        }
    }
    if let Some(c) = root.get("cursor") {
        if let Some(v) = c.get("theme").and_then(Json::as_str) {
            s.cursor.theme = v.into();
        }
        if let Some(n) = c.get("size_px").and_then(Json::as_i64) {
            s.cursor.size_px = n.clamp(0, i64::from(u16::MAX)) as u16;
        }
        if let Some(v) = c.get("color") {
            match v.as_str().and_then(Rgb::parse_hex) {
                Some(col) => s.cursor.color = Some(col),
                None => bad("personalization.cursor.color", "\"cursor.color\""),
            }
        }
    }
    if let Some(l) = root.get("lock_screen") {
        if let Some(bg) = l.get("background") {
            match bg.get("kind").and_then(Json::as_str) {
                Some("same_as_desktop") => s.lock_screen.background = LockBackground::SameAsDesktop,
                Some("builtin") => match bg.get("name").and_then(Json::as_str) {
                    Some(n) => s.lock_screen.background = LockBackground::Builtin(n.into()),
                    None => bad(
                        "personalization.lock_screen.background",
                        "lock background name",
                    ),
                },
                Some("solid") => {
                    match bg
                        .get("color")
                        .and_then(Json::as_str)
                        .and_then(Rgb::parse_hex)
                    {
                        Some(c) => s.lock_screen.background = LockBackground::SolidColor(c),
                        None => bad("personalization.lock_screen.background", "lock colour"),
                    }
                }
                Some("picture") => match bg.get("path").and_then(Json::as_str) {
                    Some(p) => s.lock_screen.background = LockBackground::Picture(p.into()),
                    None => bad("personalization.lock_screen.path", "lock picture path"),
                },
                _ => bad(
                    "personalization.lock_screen.background",
                    "\"lock_screen.background.kind\"",
                ),
            }
        }
        for (key, slot) in [
            ("show_clock", &mut s.lock_screen.show_clock),
            ("show_date", &mut s.lock_screen.show_date),
            ("show_notifications", &mut s.lock_screen.show_notifications),
        ] {
            if let Some(b) = l.get(key).and_then(Json::as_bool) {
                *slot = b;
            }
        }
        if let Some(n) = l.get("blur_pct").and_then(Json::as_i64) {
            s.lock_screen.blur_pct = n.clamp(0, 255) as u8;
        }
        if let Some(n) = l.get("dim_pct").and_then(Json::as_i64) {
            s.lock_screen.dim_pct = n.clamp(0, 255) as u8;
        }
    }
    if let Some(cf) = root.get("color_filter") {
        if let Some(v) = cf.get("kind") {
            match v.as_str().and_then(ColorFilterKind::parse) {
                Some(k) => s.color_filter.kind = k,
                None => bad("personalization.color_filter.kind", "\"color_filter.kind\""),
            }
        }
        if let Some(n) = cf.get("intensity_pct").and_then(Json::as_i64) {
            s.color_filter.intensity_pct = n.clamp(0, 255) as u8;
        }
    }
    if let Some(e) = root.get("effects") {
        for (key, slot) in [
            ("transparency", &mut s.effects.transparency),
            ("blur", &mut s.effects.blur),
            ("animations", &mut s.effects.animations),
            ("reduce_motion", &mut s.effects.reduce_motion),
        ] {
            if let Some(b) = e.get(key).and_then(Json::as_bool) {
                *slot = b;
            }
        }
        if let Some(n) = e.get("opacity_pct").and_then(Json::as_i64) {
            s.effects.opacity_pct = n.clamp(0, 255) as u8;
        }
    }
    if let Some(overrides) = root.get("app_overrides") {
        match overrides.as_arr() {
            Some(items) => {
                s.app_overrides.clear();
                for item in items {
                    let Some(app_id) = item.get("app_id").and_then(Json::as_str) else {
                        bad("personalization.app_overrides", "override entry");
                        continue;
                    };
                    let theme = match item.get("theme") {
                        Some(v) => match v.as_str().and_then(ThemeMode::parse) {
                            Some(t) => Some(t),
                            None => {
                                bad("personalization.app_overrides", "override theme");
                                None
                            }
                        },
                        None => None,
                    };
                    let accent = match item.get("accent") {
                        Some(v) => match v.as_str().and_then(Accent::parse_config) {
                            Some(a) => Some(a),
                            None => {
                                bad("personalization.app_overrides", "override accent");
                                None
                            }
                        },
                        None => None,
                    };
                    s.app_overrides.push(AppThemeOverride {
                        app_id: app_id.into(),
                        theme,
                        accent,
                    });
                }
            }
            None => bad("personalization.app_overrides", "\"app_overrides\""),
        }
    }
    problems.extend(s.validate());
    if problems.is_empty() {
        Ok(s)
    } else {
        Err(problems)
    }
}

// ---------------------------------------------------------------------
// Semantic agent actions, permissions, audit, undo
// ---------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AgentPermission {
    ReadPersonalization,
    /// Theme, accent, colour filter, effects, per-app overrides.
    ModifyAppearance,
    /// Wallpaper + lock-screen background.
    ModifyWallpaper,
    /// Start style/icon, taskbar position/alignment/pins.
    ModifyLayout,
    /// Fonts, scaling, cursor.
    ModifyTextAndCursor,
    /// Import a whole theme file (export only needs Read).
    ImportTheme,
    /// Reset a section / everything. Separate on purpose: undo
    /// covers one change, reset can discard a lot of user setup.
    ResetPersonalization,
}

impl AgentPermission {
    pub fn label(self) -> &'static str {
        match self {
            AgentPermission::ReadPersonalization => "read personalization settings",
            AgentPermission::ModifyAppearance => "change theme/accent/effects",
            AgentPermission::ModifyWallpaper => "change wallpaper/lock-screen background",
            AgentPermission::ModifyLayout => "change Start/taskbar layout and pins",
            AgentPermission::ModifyTextAndCursor => "change fonts, scaling, and cursor",
            AgentPermission::ImportTheme => "import a theme file",
            AgentPermission::ResetPersonalization => "reset personalization settings",
        }
    }
}

/// Typed, semantic actions an agent may request. Each maps to one
/// user-visible change; there is deliberately no "write config key",
/// "run shell command", or "set wallpaper from URL" escape hatch.
/// Paths are validated by the same rules as the UI (local, absolute,
/// image extension, no traversal).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum PersonalizationAction {
    SetTheme {
        theme: ThemeMode,
    },
    SetAccentPreset {
        preset: AccentPreset,
    },
    /// `#rrggbb` (or `#rgb`); parsed + contrast-warned, never raw.
    SetAccentCustom {
        hex: String,
    },
    SetWallpaperBuiltin {
        name: String,
    },
    SetWallpaperSolid {
        hex: String,
    },
    SetWallpaperPicture {
        path: String,
        fit: Option<WallpaperFit>,
    },
    SetWallpaperSlideshow {
        folder: String,
        interval_secs: u32,
        shuffle: bool,
    },
    SetWallpaperFit {
        fit: WallpaperFit,
    },
    SetStartStyle {
        style: StartMenuStyle,
    },
    SetStartIcon {
        icon: StartIcon,
    },
    SetTaskbarPosition {
        position: TaskbarPosition,
    },
    SetTaskbarAlignment {
        alignment: TaskbarAlignment,
    },
    SetTaskbarAutoHide {
        auto_hide: bool,
    },
    PinApp {
        app_id: String,
        label: String,
    },
    UnpinApp {
        app_id: String,
    },
    MovePin {
        app_id: String,
        new_index: usize,
    },
    SetFont {
        family: String,
        size_pt_x10: u16,
    },
    SetTextScale {
        pct: u16,
    },
    SetUiScale {
        pct: u16,
    },
    SetCursor {
        theme: String,
        size_px: u16,
    },
    SetLockBackground {
        background: LockBackground,
    },
    SetColorFilter {
        kind: ColorFilterKind,
        intensity_pct: u8,
    },
    SetTransparency {
        transparency: bool,
        opacity_pct: u8,
    },
    SetReduceMotion {
        reduce_motion: bool,
    },
    SetAnimations {
        animations: bool,
    },
    SetAppOverride {
        app_id: String,
        theme: Option<ThemeMode>,
        accent: Option<Accent>,
    },
    RemoveAppOverride {
        app_id: String,
    },
    ImportThemeJson {
        json: String,
    },
    ResetSection {
        section: Section,
    },
}

impl PersonalizationAction {
    pub fn required_permission(&self) -> AgentPermission {
        use PersonalizationAction::*;
        match self {
            SetTheme { .. }
            | SetAccentPreset { .. }
            | SetAccentCustom { .. }
            | SetColorFilter { .. }
            | SetTransparency { .. }
            | SetReduceMotion { .. }
            | SetAnimations { .. }
            | SetAppOverride { .. }
            | RemoveAppOverride { .. } => AgentPermission::ModifyAppearance,
            SetWallpaperBuiltin { .. }
            | SetWallpaperSolid { .. }
            | SetWallpaperPicture { .. }
            | SetWallpaperSlideshow { .. }
            | SetWallpaperFit { .. }
            | SetLockBackground { .. } => AgentPermission::ModifyWallpaper,
            SetStartStyle { .. }
            | SetStartIcon { .. }
            | SetTaskbarPosition { .. }
            | SetTaskbarAlignment { .. }
            | SetTaskbarAutoHide { .. }
            | PinApp { .. }
            | UnpinApp { .. }
            | MovePin { .. } => AgentPermission::ModifyLayout,
            SetFont { .. } | SetTextScale { .. } | SetUiScale { .. } | SetCursor { .. } => {
                AgentPermission::ModifyTextAndCursor
            }
            ImportThemeJson { .. } => AgentPermission::ImportTheme,
            ResetSection { .. } => AgentPermission::ResetPersonalization,
        }
    }

    /// Changes a UI should confirm before an agent applies them:
    /// bulk replacement, and anything pointing at a user file.
    pub fn requires_confirmation(&self) -> bool {
        use PersonalizationAction::*;
        matches!(
            self,
            ImportThemeJson { .. }
                | ResetSection { .. }
                | SetWallpaperPicture { .. }
                | SetWallpaperSlideshow { .. }
                | SetStartIcon {
                    icon: StartIcon::Custom(_)
                }
                | SetLockBackground {
                    background: LockBackground::Picture(_)
                }
        )
    }

    pub fn describe(&self) -> String {
        use PersonalizationAction::*;
        match self {
            SetTheme { theme } => format!("Set theme: {}", theme.label()),
            SetAccentPreset { preset } => format!("Set accent: {}", preset.as_str()),
            SetAccentCustom { hex } => format!("Set custom accent: {hex}"),
            SetWallpaperBuiltin { name } => format!("Set wallpaper: built-in {name}"),
            SetWallpaperSolid { hex } => format!("Set wallpaper: solid {hex}"),
            SetWallpaperPicture { path, .. } => format!("Set wallpaper picture: {path}"),
            SetWallpaperSlideshow {
                folder,
                interval_secs,
                ..
            } => {
                format!("Set wallpaper slideshow: {folder} every {interval_secs}s")
            }
            SetWallpaperFit { fit } => format!("Set wallpaper fit: {}", fit.as_str()),
            SetStartStyle { style } => format!("Set Start menu style: {}", style.label()),
            SetStartIcon { icon } => format!("Set Start icon: {}", icon.describe()),
            SetTaskbarPosition { position } => {
                format!("Set taskbar position: {}", position.as_str())
            }
            SetTaskbarAlignment { alignment } => {
                format!("Set taskbar alignment: {}", alignment.as_str())
            }
            SetTaskbarAutoHide { auto_hide } => {
                format!(
                    "Set taskbar auto-hide: {}",
                    if *auto_hide { "on" } else { "off" }
                )
            }
            PinApp { app_id, .. } => format!("Pin {app_id} to the taskbar"),
            UnpinApp { app_id } => format!("Unpin {app_id} from the taskbar"),
            MovePin { app_id, new_index } => format!("Move pin {app_id} to position {new_index}"),
            SetFont {
                family,
                size_pt_x10,
            } => {
                format!("Set font: {family} {:.1}pt", *size_pt_x10 as f32 / 10.0)
            }
            SetTextScale { pct } => format!("Set text scale: {pct}%"),
            SetUiScale { pct } => format!("Set UI scale: {pct}%"),
            SetCursor { theme, size_px } => format!("Set cursor: {theme} {size_px}px"),
            SetLockBackground { background } => {
                format!("Set lock screen background: {}", background.describe())
            }
            SetColorFilter {
                kind,
                intensity_pct,
            } => {
                format!("Set colour filter: {} at {intensity_pct}%", kind.as_str())
            }
            SetTransparency {
                transparency,
                opacity_pct,
            } => format!(
                "Set transparency: {} (opacity {opacity_pct}%)",
                if *transparency { "on" } else { "off" }
            ),
            SetReduceMotion { reduce_motion } => format!(
                "Set reduce motion: {}",
                if *reduce_motion { "on" } else { "off" }
            ),
            SetAnimations { animations } => {
                format!("Set animations: {}", if *animations { "on" } else { "off" })
            }
            SetAppOverride { app_id, .. } => format!("Set per-app theme override: {app_id}"),
            RemoveAppOverride { app_id } => format!("Remove per-app theme override: {app_id}"),
            ImportThemeJson { .. } => "Import theme file".into(),
            ResetSection { section } => {
                format!("Reset personalization section: {}", section.as_str())
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AuditOutcome {
    /// Model updated; a backend still has to apply it for real.
    ModelOnly,
    /// Read-only access (get/export); nothing changed.
    ReadOnly,
    /// Rejected (permission or validation); nothing changed.
    Rejected,
    /// The previous change was undone.
    Undone,
}

/// One audit-log entry. The caller supplies the timestamp and actor
/// so this module stays pure and deterministic in tests. Imported
/// theme JSON and file contents are never copied into the log —
/// only the action description (which names paths the user picked).
#[derive(Clone, PartialEq, Eq, Debug)]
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

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum AgentError {
    PermissionDenied(AgentPermission),
    Validation(Vec<ValidationError>),
    UnknownKey(String),
    NothingToUndo,
    /// Pin/override cap reached, or the named pin/override is absent.
    NotApplied(String),
}

impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AgentError::PermissionDenied(p) => write!(f, "missing permission: {}", p.label()),
            AgentError::Validation(errors) => {
                write!(f, "invalid personalization: ")?;
                for (i, e) in errors.iter().enumerate() {
                    if i > 0 {
                        write!(f, "; ")?;
                    }
                    write!(f, "{e}")?;
                }
                Ok(())
            }
            AgentError::UnknownKey(k) => write!(f, "unknown personalization key: {k}"),
            AgentError::NothingToUndo => write!(f, "nothing to undo"),
            AgentError::NotApplied(why) => write!(f, "not applied: {why}"),
        }
    }
}

impl std::error::Error for AgentError {}

/// Keys an agent may read with [`PersonalizationStore::agent_get`].
pub const AGENT_GET_KEYS: [&str; 16] = [
    "theme",
    "accent",
    "wallpaper",
    "wallpaper.fit",
    "start.style",
    "start.icon",
    "taskbar.position",
    "taskbar.alignment",
    "taskbar.auto_hide",
    "taskbar.pins",
    "font",
    "cursor",
    "lock_screen.background",
    "color_filter",
    "effects",
    "app_overrides",
];

struct UndoSlot {
    previous: PersonalizationSettings,
    /// Undoing requires the same permission the change required, so
    /// a read-only agent cannot revert the user's own change.
    permission: AgentPermission,
    description: String,
}

/// Settings + audit log + single-step undo. The shell owns one of
/// these; user interactions and agent actions both go through it so
/// the audit trail and undo cover everything, whoever acted.
pub struct PersonalizationStore {
    pub settings: PersonalizationSettings,
    pub audit: Vec<AuditEntry>,
    undo: Option<UndoSlot>,
}

impl Default for PersonalizationStore {
    fn default() -> Self {
        Self::new(PersonalizationSettings::default())
    }
}

impl PersonalizationStore {
    pub fn new(settings: PersonalizationSettings) -> Self {
        Self {
            settings,
            audit: Vec::new(),
            undo: None,
        }
    }

    pub fn can_undo(&self) -> bool {
        self.undo.is_some()
    }

    fn record(
        &mut self,
        actor: &str,
        timestamp_unix: u64,
        action: String,
        permission: AgentPermission,
        outcome: AuditOutcome,
        detail: Option<String>,
    ) -> AuditEntry {
        let entry = AuditEntry {
            timestamp_unix,
            actor: actor.to_string(),
            action,
            permission,
            outcome,
            detail,
        };
        self.audit.push(entry.clone());
        entry
    }

    /// Read one value by key. Requires Read; the read itself is
    /// audited (who looked at the user's setup, when).
    pub fn agent_get(
        &mut self,
        key: &str,
        granted: &[AgentPermission],
        actor: &str,
        timestamp_unix: u64,
    ) -> Result<String, AgentError> {
        if !granted.contains(&AgentPermission::ReadPersonalization) {
            self.record(
                actor,
                timestamp_unix,
                format!("Get {key}"),
                AgentPermission::ReadPersonalization,
                AuditOutcome::Rejected,
                Some("permission denied".into()),
            );
            return Err(AgentError::PermissionDenied(
                AgentPermission::ReadPersonalization,
            ));
        }
        let s = &self.settings;
        let value = match key {
            "theme" => s.theme.as_str().to_string(),
            "accent" => s.accent.as_config_str(),
            "wallpaper" => s.wallpaper.source.describe(),
            "wallpaper.fit" => s.wallpaper.fit.as_str().to_string(),
            "start.style" => s.start.style.as_str().to_string(),
            "start.icon" => s.start.icon.describe(),
            "taskbar.position" => s.taskbar.position.as_str().to_string(),
            "taskbar.alignment" => s.taskbar.alignment.as_str().to_string(),
            "taskbar.auto_hide" => s.taskbar.auto_hide.to_string(),
            "taskbar.pins" => s
                .taskbar
                .pins
                .iter()
                .map(|p| p.app_id.clone())
                .collect::<Vec<_>>()
                .join(","),
            "font" => format!("{} {:.1}pt", s.font.family, s.font.size_pt()),
            "cursor" => format!("{} {}px", s.cursor.theme, s.cursor.snapped_size_px()),
            "lock_screen.background" => s.lock_screen.background.describe(),
            "color_filter" => format!(
                "{} {}%",
                s.color_filter.kind.as_str(),
                s.color_filter.intensity_pct
            ),
            "effects" => format!(
                "transparency={} opacity={}% animations={} reduce_motion={}",
                s.effects.transparency,
                s.effects.effective_opacity_pct(),
                s.effects.effective_animations(),
                s.effects.reduce_motion
            ),
            "app_overrides" => s
                .app_overrides
                .iter()
                .map(|o| o.app_id.clone())
                .collect::<Vec<_>>()
                .join(","),
            _ => {
                self.record(
                    actor,
                    timestamp_unix,
                    format!("Get {key}"),
                    AgentPermission::ReadPersonalization,
                    AuditOutcome::Rejected,
                    Some("unknown key".into()),
                );
                return Err(AgentError::UnknownKey(key.to_string()));
            }
        };
        self.record(
            actor,
            timestamp_unix,
            format!("Get {key}"),
            AgentPermission::ReadPersonalization,
            AuditOutcome::ReadOnly,
            None,
        );
        Ok(value)
    }

    /// Export the theme JSON. Requires Read; audited as a read.
    pub fn agent_export(
        &mut self,
        granted: &[AgentPermission],
        actor: &str,
        timestamp_unix: u64,
    ) -> Result<String, AgentError> {
        if !granted.contains(&AgentPermission::ReadPersonalization) {
            self.record(
                actor,
                timestamp_unix,
                "Export theme file".into(),
                AgentPermission::ReadPersonalization,
                AuditOutcome::Rejected,
                Some("permission denied".into()),
            );
            return Err(AgentError::PermissionDenied(
                AgentPermission::ReadPersonalization,
            ));
        }
        self.record(
            actor,
            timestamp_unix,
            "Export theme file".into(),
            AgentPermission::ReadPersonalization,
            AuditOutcome::ReadOnly,
            None,
        );
        Ok(export_theme_json(&self.settings))
    }

    /// Apply one agent action: check permission, mutate a copy,
    /// validate the result, and only then commit (saving the prior
    /// state as the single undo step). Denials and validation
    /// failures are audited as Rejected and change nothing.
    pub fn apply_agent(
        &mut self,
        action: &PersonalizationAction,
        granted: &[AgentPermission],
        actor: &str,
        timestamp_unix: u64,
    ) -> Result<AuditEntry, AgentError> {
        let permission = action.required_permission();
        if !granted.contains(&permission) {
            self.record(
                actor,
                timestamp_unix,
                action.describe(),
                permission,
                AuditOutcome::Rejected,
                Some("permission denied".into()),
            );
            return Err(AgentError::PermissionDenied(permission));
        }
        let mut next = self.settings.clone();
        if let Err(e) = mutate(&mut next, action) {
            self.record(
                actor,
                timestamp_unix,
                action.describe(),
                permission,
                AuditOutcome::Rejected,
                Some(e.to_string()),
            );
            return Err(e);
        }
        let errors = next.validate();
        if !errors.is_empty() {
            let e = AgentError::Validation(errors);
            self.record(
                actor,
                timestamp_unix,
                action.describe(),
                permission,
                AuditOutcome::Rejected,
                Some(e.to_string()),
            );
            return Err(e);
        }
        let previous = std::mem::replace(&mut self.settings, next);
        self.undo = Some(UndoSlot {
            previous,
            permission,
            description: action.describe(),
        });
        Ok(self.record(
            actor,
            timestamp_unix,
            action.describe(),
            permission,
            AuditOutcome::ModelOnly,
            Some("model updated; platform backend must apply and confirm".into()),
        ))
    }

    /// Undo the last committed change (whoever made it through this
    /// store). Single-step by design: undoing clears the slot, there
    /// is no redo, and a second undo is `NothingToUndo`. Requires
    /// the permission the original change required.
    pub fn undo_last(
        &mut self,
        granted: &[AgentPermission],
        actor: &str,
        timestamp_unix: u64,
    ) -> Result<AuditEntry, AgentError> {
        let Some(slot) = &self.undo else {
            return Err(AgentError::NothingToUndo);
        };
        let (permission, description) = (slot.permission, slot.description.clone());
        if !granted.contains(&permission) {
            self.record(
                actor,
                timestamp_unix,
                format!("Undo: {description}"),
                permission,
                AuditOutcome::Rejected,
                Some("permission denied".into()),
            );
            return Err(AgentError::PermissionDenied(permission));
        }
        let slot = self.undo.take().expect("checked above");
        self.settings = slot.previous;
        Ok(self.record(
            actor,
            timestamp_unix,
            format!("Undo: {description}"),
            permission,
            AuditOutcome::Undone,
            None,
        ))
    }
}

fn mutate(
    s: &mut PersonalizationSettings,
    action: &PersonalizationAction,
) -> Result<(), AgentError> {
    use PersonalizationAction::*;
    let bad_hex = |field: &'static str, hex: &str| {
        AgentError::Validation(vec![ValidationError {
            field,
            code: "invalid_hex_color",
            message: format!("{hex:?} is not a #rgb or #rrggbb colour"),
        }])
    };
    match action {
        SetTheme { theme } => s.theme = *theme,
        SetAccentPreset { preset } => s.accent = Accent::Preset(*preset),
        SetAccentCustom { hex } => {
            s.accent = Accent::Custom(
                Rgb::parse_hex(hex).ok_or_else(|| bad_hex("personalization.accent", hex))?,
            )
        }
        SetWallpaperBuiltin { name } => s.wallpaper.source = WallpaperSource::Builtin(name.clone()),
        SetWallpaperSolid { hex } => {
            s.wallpaper.source = WallpaperSource::SolidColor(
                Rgb::parse_hex(hex).ok_or_else(|| bad_hex("personalization.wallpaper", hex))?,
            )
        }
        SetWallpaperPicture { path, fit } => {
            s.wallpaper.source = WallpaperSource::Picture(path.clone());
            if let Some(f) = fit {
                s.wallpaper.fit = *f;
            }
        }
        SetWallpaperSlideshow {
            folder,
            interval_secs,
            shuffle,
        } => {
            s.wallpaper.source = WallpaperSource::Slideshow {
                folder: folder.clone(),
            };
            s.wallpaper.slideshow_interval_secs = *interval_secs;
            s.wallpaper.slideshow_shuffle = *shuffle;
        }
        SetWallpaperFit { fit } => s.wallpaper.fit = *fit,
        SetStartStyle { style } => s.start.style = *style,
        SetStartIcon { icon } => s.start.icon = icon.clone(),
        SetTaskbarPosition { position } => s.taskbar.position = *position,
        SetTaskbarAlignment { alignment } => s.taskbar.alignment = *alignment,
        SetTaskbarAutoHide { auto_hide } => s.taskbar.auto_hide = *auto_hide,
        PinApp { app_id, label } => {
            if !s.taskbar.pin(app_id, label) {
                return Err(AgentError::NotApplied(format!(
                    "pin limit of {MAX_PINS} reached"
                )));
            }
        }
        UnpinApp { app_id } => {
            if !s.taskbar.unpin(app_id) {
                return Err(AgentError::NotApplied(format!("{app_id} is not pinned")));
            }
        }
        MovePin { app_id, new_index } => {
            if !s.taskbar.move_pin(app_id, *new_index) {
                return Err(AgentError::NotApplied(format!("{app_id} is not pinned")));
            }
        }
        SetFont {
            family,
            size_pt_x10,
        } => {
            s.font.family = family.clone();
            s.font.size_pt_x10 = *size_pt_x10;
        }
        SetTextScale { pct } => s.font.text_scale_pct = *pct,
        SetUiScale { pct } => s.font.ui_scale_pct = *pct,
        SetCursor { theme, size_px } => {
            s.cursor.theme = theme.clone();
            s.cursor.size_px = *size_px;
        }
        SetLockBackground { background } => s.lock_screen.background = background.clone(),
        SetColorFilter {
            kind,
            intensity_pct,
        } => {
            s.color_filter.kind = *kind;
            s.color_filter.intensity_pct = *intensity_pct;
        }
        SetTransparency {
            transparency,
            opacity_pct,
        } => {
            s.effects.transparency = *transparency;
            s.effects.opacity_pct = *opacity_pct;
        }
        SetReduceMotion { reduce_motion } => s.effects.reduce_motion = *reduce_motion,
        SetAnimations { animations } => s.effects.animations = *animations,
        SetAppOverride {
            app_id,
            theme,
            accent,
        } => {
            if !s.set_app_override(app_id, *theme, *accent) {
                return Err(AgentError::NotApplied(format!(
                    "per-app override limit of {MAX_APP_OVERRIDES} reached"
                )));
            }
        }
        RemoveAppOverride { app_id } => {
            if !s.remove_app_override(app_id) {
                return Err(AgentError::NotApplied(format!(
                    "{app_id} has no theme override"
                )));
            }
        }
        ImportThemeJson { json } => {
            *s = import_theme_json(json).map_err(AgentError::Validation)?;
        }
        ResetSection { section } => s.reset_section(*section),
    }
    Ok(())
}

// ---------------------------------------------------------------------
// Backend executor: personalization apply (real, allowlisted argv)
// ---------------------------------------------------------------------
//
// The model above stores choices; this section applies them to the
// host desktop through stock unprivileged tools only, mirroring the
// network/power/sound executors: argv arrays (never a shell), values
// validated before they enter an argv, read-back verification where
// the tool reports state, and honest Unavailable/Refused outcomes
// instead of a fake "applied". Crabby's own Light/Dark/Glass chrome
// is painted by the shell itself; what runs here is the *host*
// desktop (GNOME/KDE/sway/Hyprland/feh on Linux, HKCU registry +
// rundll32 refresh on Windows, `defaults`/`osascript` on macOS).
// Glass has no host equivalent: it maps to the host dark preference
// and the message says so. System leaves the host preference alone.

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

pub const PERSONALIZATION_BACKEND_PROGRAMS: &[&str] = &[
    "gsettings",
    "plasma-apply-wallpaperimage",
    "plasma-apply-colorscheme",
    "kwriteconfig6",
    "kwriteconfig5",
    "swaymsg",
    "hyprctl",
    "feh",
    "nitrogen",
    "reg",
    "rundll32",
    "defaults",
    "osascript",
];

type Runner<'a> = &'a dyn crate::settings_backends::CommandRunner;

fn run_argv(
    runner: Runner<'_>,
    attempted: &mut Vec<Vec<String>>,
    argv: &[&str],
) -> Result<crate::settings_backends::CommandOutput, String> {
    debug_assert!(PERSONALIZATION_BACKEND_PROGRAMS.contains(&argv[0]));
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

/// A path safe to hand to a desktop tool: absolute, bounded, no
/// control characters or quote/backslash (the last two would break
/// the fixed AppleScript template on macOS; argv tools do not need
/// them either, and refusing beats escaping guesswork).
fn valid_apply_path(path: &str) -> bool {
    (path.starts_with('/') || (path.len() > 3 && path.as_bytes()[1] == b':'))
        && path.len() <= 1024
        && !path
            .chars()
            .any(|c| c.is_control() || c == '"' || c == '\\' && path.starts_with('/'))
        && !path.contains('\n')
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b' ' | b'+'))
}

/// `file://` URI with percent-encoding for everything outside the
/// unreserved set plus `/` (GNOME picture-uri wants a URI, and a
/// raw space/`#` in a filename would silently point elsewhere).
pub fn file_uri(path: &str) -> String {
    let mut out = String::from("file://");
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// GNOME `accent-color` is a named enum, not a hex value: map to
/// the nearest named accent and report the substitution honestly.
pub fn gnome_accent_name(color: Rgb) -> &'static str {
    const NAMED: &[(&str, Rgb)] = &[
        ("blue", Rgb::new(0x35, 0x84, 0xe4)),
        ("teal", Rgb::new(0x21, 0x90, 0xa4)),
        ("green", Rgb::new(0x3a, 0x94, 0x4a)),
        ("yellow", Rgb::new(0xc8, 0x88, 0x00)),
        ("orange", Rgb::new(0xed, 0x5b, 0x00)),
        ("red", Rgb::new(0xe6, 0x2d, 0x42)),
        ("pink", Rgb::new(0xd5, 0x61, 0x99)),
        ("purple", Rgb::new(0x91, 0x41, 0xac)),
        ("slate", Rgb::new(0x6f, 0x83, 0x96)),
    ];
    NAMED
        .iter()
        .min_by_key(|(_, c)| {
            let d = |a: u8, b: u8| (i32::from(a) - i32::from(b)).pow(2);
            d(color.r, c.r) + d(color.g, c.g) + d(color.b, c.b)
        })
        .map(|(n, _)| *n)
        .unwrap_or("blue")
}

/// macOS `AppleAccentColor` integer for the nearest system accent
/// (-1 graphite, 0 red, 1 orange, 2 yellow, 3 green, 4 blue,
/// 5 purple, 6 pink).
pub fn macos_accent_code(color: Rgb) -> i32 {
    const NAMED: &[(i32, Rgb)] = &[
        (-1, Rgb::new(0x8e, 0x8e, 0x93)),
        (0, Rgb::new(0xff, 0x3b, 0x30)),
        (1, Rgb::new(0xff, 0x95, 0x00)),
        (2, Rgb::new(0xff, 0xcc, 0x00)),
        (3, Rgb::new(0x28, 0xcd, 0x41)),
        (4, Rgb::new(0x00, 0x7a, 0xff)),
        (5, Rgb::new(0xaf, 0x52, 0xde)),
        (6, Rgb::new(0xff, 0x2d, 0x55)),
    ];
    NAMED
        .iter()
        .min_by_key(|(_, c)| {
            let d = |a: u8, b: u8| (i32::from(a) - i32::from(b)).pow(2);
            d(color.r, c.r) + d(color.g, c.g) + d(color.b, c.b)
        })
        .map(|(n, _)| *n)
        .unwrap_or(4)
}

/// Windows `AccentColor` DWORD is ABGR with an opaque alpha byte.
pub fn windows_accent_dword(color: Rgb) -> u32 {
    0xFF00_0000 | (u32::from(color.b) << 16) | (u32::from(color.g) << 8) | u32::from(color.r)
}

fn gsettings_set(
    runner: Runner<'_>,
    attempted: &mut Vec<Vec<String>>,
    schema: &str,
    key: &str,
    value: &str,
) -> Result<(), String> {
    match run_argv(runner, attempted, &["gsettings", "set", schema, key, value]) {
        Ok(out) if out.success => Ok(()),
        Ok(out) => Err(last_line(&out.stderr)),
        Err(e) => Err(e),
    }
}

fn gsettings_get(
    runner: Runner<'_>,
    attempted: &mut Vec<Vec<String>>,
    schema: &str,
    key: &str,
) -> Option<String> {
    match run_argv(runner, attempted, &["gsettings", "get", schema, key]) {
        Ok(out) if out.success => Some(out.stdout.trim().trim_matches('\'').to_string()),
        _ => None,
    }
}

/// Apply the host light/dark preference. Glass maps to host dark
/// (Crabby paints Glass itself); System is a deliberate no-op
/// success only in the sense that nothing was asked of the host.
pub fn apply_theme_with(runner: Runner<'_>, os: OsKind, theme: ThemeMode) -> ExecOutcome {
    let mut attempted = Vec::new();
    let dark = match theme {
        ThemeMode::Dark | ThemeMode::Glass => true,
        ThemeMode::Light => false,
        ThemeMode::System => {
            return ExecOutcome::new(
                ExecStatus::Applied,
                "Theme follows the system; host preference left unchanged".into(),
                attempted,
            )
        }
    };
    let note = if theme == ThemeMode::Glass {
        " (Glass is Crabby chrome; host set to dark)"
    } else {
        ""
    };
    match os {
        OsKind::Linux => {
            let scheme = if dark { "prefer-dark" } else { "prefer-light" };
            // KDE first when its tool answers, else GNOME-family.
            let kde_scheme = if dark { "BreezeDark" } else { "BreezeLight" };
            if let Ok(out) = run_argv(
                runner,
                &mut attempted,
                &["plasma-apply-colorscheme", kde_scheme],
            ) {
                if out.success {
                    return ExecOutcome::new(
                        ExecStatus::Applied,
                        format!(
                            "Host theme set to {kde_scheme} via plasma-apply-colorscheme{note}"
                        ),
                        attempted,
                    );
                }
            }
            match gsettings_set(
                runner,
                &mut attempted,
                "org.gnome.desktop.interface",
                "color-scheme",
                scheme,
            ) {
                Ok(()) => {
                    let back = gsettings_get(
                        runner,
                        &mut attempted,
                        "org.gnome.desktop.interface",
                        "color-scheme",
                    );
                    if back.as_deref() == Some(scheme) {
                        ExecOutcome::new(
                            ExecStatus::Applied,
                            format!("Host theme set to {scheme} via gsettings (read back){note}"),
                            attempted,
                        )
                    } else {
                        ExecOutcome::new(
                            ExecStatus::Failed,
                            format!(
                                "gsettings color-scheme read-back mismatch: wanted {scheme}, got {}",
                                back.as_deref().unwrap_or("no answer")
                            ),
                            attempted,
                        )
                    }
                }
                Err(e) => ExecOutcome::new(
                    ExecStatus::Unavailable,
                    format!("no KDE/GNOME theme backend answered ({e}); host theme unchanged"),
                    attempted,
                ),
            }
        }
        OsKind::Windows => {
            let value = if dark { "0" } else { "1" };
            for name in ["AppsUseLightTheme", "SystemUsesLightTheme"] {
                match run_argv(
                    runner,
                    &mut attempted,
                    &[
                        "reg",
                        "add",
                        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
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
                            format!("reg unavailable: {e}; host theme unchanged"),
                            attempted,
                        )
                    }
                }
            }
            ExecOutcome::new(
                ExecStatus::Applied,
                format!(
                    "Windows {} theme written to HKCU Personalize{note}",
                    if dark { "dark" } else { "light" }
                ),
                attempted,
            )
        }
        OsKind::MacOs => {
            let argv: Vec<&str> = if dark {
                vec![
                    "defaults",
                    "write",
                    "-g",
                    "AppleInterfaceStyle",
                    "-string",
                    "Dark",
                ]
            } else {
                vec!["defaults", "delete", "-g", "AppleInterfaceStyle"]
            };
            match run_argv(runner, &mut attempted, &argv) {
                Ok(out) if out.success || !dark => ExecOutcome::new(
                    ExecStatus::Applied,
                    format!(
                        "macOS {} appearance written via defaults{note}",
                        if dark { "dark" } else { "light" }
                    ),
                    attempted,
                ),
                Ok(out) => ExecOutcome::new(
                    ExecStatus::Failed,
                    format!("defaults failed: {}", last_line(&out.stderr)),
                    attempted,
                ),
                Err(e) => ExecOutcome::new(
                    ExecStatus::Unavailable,
                    format!("defaults unavailable: {e}; host theme unchanged"),
                    attempted,
                ),
            }
        }
        OsKind::Other => ExecOutcome::new(
            ExecStatus::Refused,
            "no host theme backend known for this OS; Crabby chrome still follows the setting"
                .into(),
            attempted,
        ),
    }
}

/// Apply the accent colour to the host desktop (nearest named
/// accent where the host only offers named accents).
pub fn apply_accent_with(runner: Runner<'_>, os: OsKind, accent: Accent) -> ExecOutcome {
    let mut attempted = Vec::new();
    let color = accent.color();
    match os {
        OsKind::Linux => {
            let name = gnome_accent_name(color);
            match gsettings_set(
                runner,
                &mut attempted,
                "org.gnome.desktop.interface",
                "accent-color",
                name,
            ) {
                Ok(()) => {
                    let back = gsettings_get(
                        runner,
                        &mut attempted,
                        "org.gnome.desktop.interface",
                        "accent-color",
                    );
                    if back.as_deref() == Some(name) {
                        ExecOutcome::new(
                            ExecStatus::Applied,
                            format!(
                                "Host accent set to GNOME {name} (nearest to {color}, read back)"
                            ),
                            attempted,
                        )
                    } else {
                        ExecOutcome::new(
                            ExecStatus::Failed,
                            format!(
                                "gsettings accent-color read-back mismatch: wanted {name}, got {}",
                                back.as_deref().unwrap_or("no answer")
                            ),
                            attempted,
                        )
                    }
                }
                Err(e) => ExecOutcome::new(
                    ExecStatus::Unavailable,
                    format!("gsettings accent-color unavailable ({e}); host accent unchanged"),
                    attempted,
                ),
            }
        }
        OsKind::Windows => {
            let dword = windows_accent_dword(color).to_string();
            match run_argv(
                runner,
                &mut attempted,
                &[
                    "reg",
                    "add",
                    r"HKCU\Software\Microsoft\Windows\DWM",
                    "/v",
                    "AccentColor",
                    "/t",
                    "REG_DWORD",
                    "/d",
                    &dword,
                    "/f",
                ],
            ) {
                Ok(out) if out.success => ExecOutcome::new(
                    ExecStatus::Applied,
                    format!("Windows accent {color} written to HKCU DWM AccentColor"),
                    attempted,
                ),
                Ok(out) => ExecOutcome::new(
                    ExecStatus::Failed,
                    format!("reg add AccentColor failed: {}", last_line(&out.stderr)),
                    attempted,
                ),
                Err(e) => ExecOutcome::new(
                    ExecStatus::Unavailable,
                    format!("reg unavailable: {e}; host accent unchanged"),
                    attempted,
                ),
            }
        }
        OsKind::MacOs => {
            let code = macos_accent_code(color).to_string();
            match run_argv(
                runner,
                &mut attempted,
                &["defaults", "write", "-g", "AppleAccentColor", "-int", &code],
            ) {
                Ok(out) if out.success => ExecOutcome::new(
                    ExecStatus::Applied,
                    format!("macOS accent set via defaults AppleAccentColor={code} (nearest to {color})"),
                    attempted,
                ),
                Ok(out) => ExecOutcome::new(
                    ExecStatus::Failed,
                    format!("defaults failed: {}", last_line(&out.stderr)),
                    attempted,
                ),
                Err(e) => ExecOutcome::new(
                    ExecStatus::Unavailable,
                    format!("defaults unavailable: {e}; host accent unchanged"),
                    attempted,
                ),
            }
        }
        OsKind::Other => ExecOutcome::new(
            ExecStatus::Refused,
            "no host accent backend known for this OS".into(),
            attempted,
        ),
    }
}

fn gnome_picture_options(fit: WallpaperFit) -> &'static str {
    match fit {
        WallpaperFit::Fill | WallpaperFit::Span => "zoom",
        WallpaperFit::Fit => "scaled",
        WallpaperFit::Stretch => "stretched",
        WallpaperFit::Tile => "wallpaper",
        WallpaperFit::Center => "centered",
    }
}

fn windows_wallpaper_style(fit: WallpaperFit) -> (&'static str, &'static str) {
    // (WallpaperStyle, TileWallpaper)
    match fit {
        WallpaperFit::Fill => ("10", "0"),
        WallpaperFit::Fit => ("6", "0"),
        WallpaperFit::Stretch => ("2", "0"),
        WallpaperFit::Tile => ("0", "1"),
        WallpaperFit::Center => ("0", "0"),
        WallpaperFit::Span => ("22", "0"),
    }
}

/// Apply a wallpaper to the host desktop. Built-in gradients are
/// Crabby-painted (Applied with that exact meaning); picture and
/// solid sources go to the host tool for the detected desktop,
/// with fallbacks; slideshow applies its first sorted image and
/// says the rotation itself stays with Crabby.
pub fn apply_wallpaper_with(
    runner: Runner<'_>,
    os: OsKind,
    desktop: Option<&str>,
    wallpaper: &WallpaperSettings,
) -> ExecOutcome {
    let mut attempted = Vec::new();
    let (path, slideshow_note) = match &wallpaper.source {
        WallpaperSource::Builtin(name) => {
            return ExecOutcome::new(
                ExecStatus::Applied,
                format!("Built-in wallpaper {name} is painted by Crabby Shell itself"),
                attempted,
            )
        }
        WallpaperSource::SolidColor(color) => {
            return apply_solid_wallpaper(runner, os, *color, attempted)
        }
        WallpaperSource::Picture(p) => (p.clone(), ""),
        WallpaperSource::Slideshow { folder } => {
            if !valid_apply_path(folder) {
                return ExecOutcome::new(
                    ExecStatus::Refused,
                    "slideshow folder is not a safe absolute path; nothing applied".into(),
                    attempted,
                );
            }
            let mut images: Vec<String> = std::fs::read_dir(folder)
                .map(|entries| {
                    entries
                        .filter_map(|e| e.ok())
                        .map(|e| e.path())
                        .filter(|p| {
                            p.extension()
                                .and_then(|x| x.to_str())
                                .map(|x| {
                                    matches!(
                                        x.to_ascii_lowercase().as_str(),
                                        "png" | "jpg" | "jpeg" | "webp" | "bmp"
                                    )
                                })
                                .unwrap_or(false)
                        })
                        .map(|p| p.to_string_lossy().into_owned())
                        .collect()
                })
                .unwrap_or_default();
            images.sort();
            match images.into_iter().next() {
                Some(first) => (
                    first,
                    " (first slideshow image; rotation stays with Crabby)",
                ),
                None => {
                    return ExecOutcome::new(
                        ExecStatus::Unavailable,
                        format!("no images found in slideshow folder {folder}; nothing applied"),
                        attempted,
                    )
                }
            }
        }
    };
    if !valid_apply_path(&path) {
        return ExecOutcome::new(
            ExecStatus::Refused,
            "wallpaper path is not a safe absolute path; nothing applied".into(),
            attempted,
        );
    }
    if !std::path::Path::new(&path).is_file() {
        return ExecOutcome::new(
            ExecStatus::Unavailable,
            format!("wallpaper file {path} does not exist; nothing applied"),
            attempted,
        );
    }
    match os {
        OsKind::Linux => {
            let de = desktop.unwrap_or("").to_ascii_lowercase();
            let uri = file_uri(&path);
            // Ordered by detected desktop, each falling through on
            // absence/failure so a misdetected session still lands.
            let chain: Vec<(&str, Vec<String>)>;
            let gnome = (
                "gsettings",
                vec![
                    "gsettings".into(),
                    "set".into(),
                    "org.gnome.desktop.background".into(),
                    "picture-uri".into(),
                    uri.clone(),
                ],
            );
            let kde = (
                "plasma-apply-wallpaperimage",
                vec!["plasma-apply-wallpaperimage".into(), path.clone()],
            );
            let sway_mode = match wallpaper.fit {
                WallpaperFit::Fill | WallpaperFit::Span => "fill",
                WallpaperFit::Fit => "fit",
                WallpaperFit::Stretch => "stretch",
                WallpaperFit::Tile => "tile",
                WallpaperFit::Center => "center",
            };
            let sway = (
                "swaymsg",
                vec![
                    "swaymsg".into(),
                    "output".into(),
                    "*".into(),
                    "bg".into(),
                    path.clone(),
                    sway_mode.into(),
                ],
            );
            let feh_flag = match wallpaper.fit {
                WallpaperFit::Fill | WallpaperFit::Span => "--bg-fill",
                WallpaperFit::Fit => "--bg-max",
                WallpaperFit::Stretch => "--bg-scale",
                WallpaperFit::Tile => "--bg-tile",
                WallpaperFit::Center => "--bg-center",
            };
            let feh = ("feh", vec!["feh".into(), feh_flag.into(), path.clone()]);
            if de.contains("kde") || de.contains("plasma") {
                chain = vec![kde, gnome, feh];
            } else if de.contains("sway") || de.contains("wlroots") {
                chain = vec![sway, feh, gnome];
            } else if de.contains("hyprland") {
                chain = vec![
                    (
                        "hyprctl",
                        vec![
                            "hyprctl".into(),
                            "hyprpaper".into(),
                            "wallpaper".into(),
                            format!(",{path}"),
                        ],
                    ),
                    feh,
                    gnome,
                ];
            } else {
                chain = vec![gnome, kde, sway, feh];
            }
            let mut last = String::new();
            for (tool, argv) in chain {
                let refs: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
                match run_argv(runner, &mut attempted, &refs) {
                    Ok(out) if out.success => {
                        if tool == "gsettings" {
                            // Dark variant + fit + read-back.
                            let _ = gsettings_set(
                                runner,
                                &mut attempted,
                                "org.gnome.desktop.background",
                                "picture-uri-dark",
                                &uri,
                            );
                            let _ = gsettings_set(
                                runner,
                                &mut attempted,
                                "org.gnome.desktop.background",
                                "picture-options",
                                gnome_picture_options(wallpaper.fit),
                            );
                            let back = gsettings_get(
                                runner,
                                &mut attempted,
                                "org.gnome.desktop.background",
                                "picture-uri",
                            );
                            if back.as_deref() != Some(uri.as_str()) {
                                return ExecOutcome::new(
                                    ExecStatus::Failed,
                                    format!(
                                        "gsettings picture-uri read-back mismatch: wanted {uri}, got {}",
                                        back.as_deref().unwrap_or("no answer")
                                    ),
                                    attempted,
                                );
                            }
                        }
                        return ExecOutcome::new(
                            ExecStatus::Applied,
                            format!("Wallpaper applied via {tool}: {path}{slideshow_note}"),
                            attempted,
                        );
                    }
                    Ok(out) => last = last_line(&out.stderr),
                    Err(e) => last = e,
                }
            }
            ExecOutcome::new(
                ExecStatus::Unavailable,
                format!("no wallpaper backend answered ({last}); host wallpaper unchanged"),
                attempted,
            )
        }
        OsKind::Windows => {
            let (style, tile) = windows_wallpaper_style(wallpaper.fit);
            for (name, value) in [
                ("Wallpaper", path.as_str()),
                ("WallpaperStyle", style),
                ("TileWallpaper", tile),
            ] {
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
                        "REG_SZ",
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
                            format!("reg unavailable: {e}; host wallpaper unchanged"),
                            attempted,
                        )
                    }
                }
            }
            // Refresh the desktop so the change shows without sign-out.
            let _ = run_argv(
                runner,
                &mut attempted,
                &["rundll32", "user32.dll,UpdatePerUserSystemParameters"],
            );
            ExecOutcome::new(
                ExecStatus::Applied,
                format!("Windows wallpaper written to HKCU Desktop and refreshed: {path}{slideshow_note}"),
                attempted,
            )
        }
        OsKind::MacOs => {
            // Fixed template; path validated quote/backslash-free.
            let script = format!(
                "tell application \"System Events\" to tell every desktop to set picture to \"{path}\""
            );
            match run_argv(runner, &mut attempted, &["osascript", "-e", &script]) {
                Ok(out) if out.success => ExecOutcome::new(
                    ExecStatus::Applied,
                    format!("macOS wallpaper set on every desktop via osascript: {path}{slideshow_note}"),
                    attempted,
                ),
                Ok(out) => ExecOutcome::new(
                    ExecStatus::Failed,
                    format!("osascript failed: {}", last_line(&out.stderr)),
                    attempted,
                ),
                Err(e) => ExecOutcome::new(
                    ExecStatus::Unavailable,
                    format!("osascript unavailable: {e}; host wallpaper unchanged"),
                    attempted,
                ),
            }
        }
        OsKind::Other => ExecOutcome::new(
            ExecStatus::Refused,
            "no host wallpaper backend known for this OS".into(),
            attempted,
        ),
    }
}

fn apply_solid_wallpaper(
    runner: Runner<'_>,
    os: OsKind,
    color: Rgb,
    mut attempted: Vec<Vec<String>>,
) -> ExecOutcome {
    match os {
        OsKind::Linux => {
            let hex = color.to_hex();
            let set = gsettings_set(
                runner,
                &mut attempted,
                "org.gnome.desktop.background",
                "primary-color",
                &hex,
            )
            .and_then(|()| {
                gsettings_set(
                    runner,
                    &mut attempted,
                    "org.gnome.desktop.background",
                    "picture-options",
                    "none",
                )
            });
            match set {
                Ok(()) => ExecOutcome::new(
                    ExecStatus::Applied,
                    format!("Solid wallpaper {hex} applied via gsettings"),
                    attempted,
                ),
                Err(e) => ExecOutcome::new(
                    ExecStatus::Unavailable,
                    format!(
                        "gsettings unavailable ({e}); Crabby still paints the solid colour itself"
                    ),
                    attempted,
                ),
            }
        }
        OsKind::Windows => {
            // Desktop BackgroundColor is "R G B" under HKCU\Control Panel\Colors.
            let value = format!("{} {} {}", color.r, color.g, color.b);
            match run_argv(
                runner,
                &mut attempted,
                &[
                    "reg",
                    "add",
                    r"HKCU\Control Panel\Colors",
                    "/v",
                    "Background",
                    "/t",
                    "REG_SZ",
                    "/d",
                    &value,
                    "/f",
                ],
            ) {
                Ok(out) if out.success => ExecOutcome::new(
                    ExecStatus::Applied,
                    format!("Windows desktop background colour set to {value} (shows where no picture covers it)"),
                    attempted,
                ),
                Ok(out) => ExecOutcome::new(
                    ExecStatus::Failed,
                    format!("reg add Background failed: {}", last_line(&out.stderr)),
                    attempted,
                ),
                Err(e) => ExecOutcome::new(
                    ExecStatus::Unavailable,
                    format!("reg unavailable: {e}; host background unchanged"),
                    attempted,
                ),
            }
        }
        OsKind::MacOs => ExecOutcome::new(
            ExecStatus::Refused,
            "macOS has no stock solid-colour desktop command; Crabby paints it on its own surface"
                .into(),
            attempted,
        ),
        OsKind::Other => ExecOutcome::new(
            ExecStatus::Refused,
            "no host wallpaper backend known for this OS".into(),
            attempted,
        ),
    }
}

/// Apply cursor theme/size (Linux gsettings + KDE config; Windows
/// base size; macOS refuses — no public cursor-theme API).
pub fn apply_cursor_with(runner: Runner<'_>, os: OsKind, cursor: &CursorSettings) -> ExecOutcome {
    let mut attempted = Vec::new();
    if !valid_name(&cursor.theme) {
        return ExecOutcome::new(
            ExecStatus::Refused,
            "cursor theme name has an unsafe shape; nothing applied".into(),
            attempted,
        );
    }
    let size = cursor.snapped_size_px().to_string();
    match os {
        OsKind::Linux => {
            let gnome = gsettings_set(
                runner,
                &mut attempted,
                "org.gnome.desktop.interface",
                "cursor-theme",
                &cursor.theme,
            )
            .and_then(|()| {
                gsettings_set(
                    runner,
                    &mut attempted,
                    "org.gnome.desktop.interface",
                    "cursor-size",
                    &size,
                )
            });
            match gnome {
                Ok(()) => ExecOutcome::new(
                    ExecStatus::Applied,
                    format!(
                        "Cursor {} at {}px applied via gsettings (new sessions; running apps may keep the old cursor)",
                        cursor.theme, size
                    ),
                    attempted,
                ),
                Err(e) => {
                    // KDE fallback: kcminputrc Mouse cursorTheme/cursorSize.
                    for tool in ["kwriteconfig6", "kwriteconfig5"] {
                        let theme_argv = [
                            tool,
                            "--file",
                            "kcminputrc",
                            "--group",
                            "Mouse",
                            "--key",
                            "cursorTheme",
                            cursor.theme.as_str(),
                        ];
                        if let Ok(out) = run_argv(runner, &mut attempted, &theme_argv) {
                            if out.success {
                                let _ = run_argv(
                                    runner,
                                    &mut attempted,
                                    &[
                                        tool,
                                        "--file",
                                        "kcminputrc",
                                        "--group",
                                        "Mouse",
                                        "--key",
                                        "cursorSize",
                                        &size,
                                    ],
                                );
                                return ExecOutcome::new(
                                    ExecStatus::Applied,
                                    format!(
                                        "Cursor {} at {}px written to kcminputrc via {tool} (applies on next login)",
                                        cursor.theme, size
                                    ),
                                    attempted,
                                );
                            }
                        }
                    }
                    ExecOutcome::new(
                        ExecStatus::Unavailable,
                        format!("no cursor backend answered ({e}); host cursor unchanged"),
                        attempted,
                    )
                }
            }
        }
        OsKind::Windows => match run_argv(
            runner,
            &mut attempted,
            &[
                "reg",
                "add",
                r"HKCU\Control Panel\Cursors",
                "/v",
                "CursorBaseSize",
                "/t",
                "REG_DWORD",
                "/d",
                &size,
                "/f",
            ],
        ) {
            Ok(out) if out.success => ExecOutcome::new(
                ExecStatus::Applied,
                format!("Windows cursor base size set to {size}px (theme scheme left to Windows)"),
                attempted,
            ),
            Ok(out) => ExecOutcome::new(
                ExecStatus::Failed,
                format!("reg add CursorBaseSize failed: {}", last_line(&out.stderr)),
                attempted,
            ),
            Err(e) => ExecOutcome::new(
                ExecStatus::Unavailable,
                format!("reg unavailable: {e}; host cursor unchanged"),
                attempted,
            ),
        },
        OsKind::MacOs => ExecOutcome::new(
            ExecStatus::Refused,
            "macOS has no public cursor theme/size command; setting stored for Crabby surfaces"
                .into(),
            attempted,
        ),
        OsKind::Other => ExecOutcome::new(
            ExecStatus::Refused,
            "no host cursor backend known for this OS".into(),
            attempted,
        ),
    }
}

/// Apply font family/size + text scaling (GNOME gsettings; other
/// hosts refuse honestly rather than writing unverifiable keys).
pub fn apply_font_with(runner: Runner<'_>, os: OsKind, font: &FontSettings) -> ExecOutcome {
    let mut attempted = Vec::new();
    if !valid_name(&font.family) || !valid_name(&font.monospace_family) {
        return ExecOutcome::new(
            ExecStatus::Refused,
            "font family name has an unsafe shape; nothing applied".into(),
            attempted,
        );
    }
    match os {
        OsKind::Linux => {
            let size = font.size_pt();
            let ui_font = format!("{} {}", font.family, trim_float(size));
            let mono_font = format!("{} {}", font.monospace_family, trim_float(size));
            let scale = trim_float(f32::from(font.text_scale_pct) / 100.0);
            let result = gsettings_set(
                runner,
                &mut attempted,
                "org.gnome.desktop.interface",
                "font-name",
                &ui_font,
            )
            .and_then(|()| {
                gsettings_set(
                    runner,
                    &mut attempted,
                    "org.gnome.desktop.interface",
                    "monospace-font-name",
                    &mono_font,
                )
            })
            .and_then(|()| {
                gsettings_set(
                    runner,
                    &mut attempted,
                    "org.gnome.desktop.interface",
                    "text-scaling-factor",
                    &scale,
                )
            });
            match result {
                Ok(()) => ExecOutcome::new(
                    ExecStatus::Applied,
                    format!("Host font {ui_font}, mono {mono_font}, text scale {scale} applied via gsettings"),
                    attempted,
                ),
                Err(e) => ExecOutcome::new(
                    ExecStatus::Unavailable,
                    format!("gsettings font keys unavailable ({e}); host font unchanged"),
                    attempted,
                ),
            }
        }
        OsKind::Windows | OsKind::MacOs | OsKind::Other => ExecOutcome::new(
            ExecStatus::Refused,
            "no stock host font command on this OS; Crabby chrome uses the setting itself".into(),
            attempted,
        ),
    }
}

fn trim_float(v: f32) -> String {
    let s = format!("{v:.2}");
    s.trim_end_matches('0').trim_end_matches('.').to_string()
}

/// Apply the whole personalization model: theme, accent,
/// wallpaper, cursor, font. Partial success is reported as such
/// (Failed only when nothing applied; the message names each leg).
pub fn apply_personalization_with(
    runner: Runner<'_>,
    os: OsKind,
    desktop: Option<&str>,
    settings: &PersonalizationSettings,
) -> ExecOutcome {
    let legs = [
        ("theme", apply_theme_with(runner, os, settings.theme)),
        ("accent", apply_accent_with(runner, os, settings.accent)),
        (
            "wallpaper",
            apply_wallpaper_with(runner, os, desktop, &settings.wallpaper),
        ),
        ("cursor", apply_cursor_with(runner, os, &settings.cursor)),
        ("font", apply_font_with(runner, os, &settings.font)),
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
        format!(
            "Personalization {applied}/{} applied — {detail}",
            legs.len()
        ),
        attempted,
    )
}

// ---------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------

// ---------------------------------------------------------------------
// Host executor round 2: Personalization extras -> host
// ---------------------------------------------------------------------
// `apply_personalization_with` already covers theme/accent/
// wallpaper/cursor/font. This covers the rest of the page: effects
// (transparency/animations/reduce-motion), Start recent/recommended,
// taskbar alignment/auto-hide/labels/clock, lock-screen clock/
// notifications, and color filters. Linux: GNOME interface /
// shell / screensaver schemas (read back). Windows: HKCU
// Personalize/Explorer Advanced values Explorer reads. macOS:
// defaults for transparency/motion; Start/taskbar/lock extras are
// Crabby-shell surfaces there and are refused. Opacity/blur
// percentages, Start layout/icon, taskbar thickness/pins and
// per-app theme overrides have no host equivalent anywhere.

use crate::settings_backends::{CommandRunner, HostApply, HostOutcome};

pub fn apply_personalization_extras_host_with(
    runner: &dyn CommandRunner,
    os: OsKind,
    s: &PersonalizationSettings,
) -> HostOutcome {
    let mut a = HostApply::new();
    let fx = &s.effects;
    match os {
        OsKind::Linux => {
            let iface = "org.gnome.desktop.interface";
            a.gsettings_bool(
                runner,
                "animations",
                iface,
                "enable-animations",
                fx.animations && !fx.reduce_motion,
            );
            a.gsettings_bool(
                runner,
                "transparency (GNOME shell)",
                "org.gnome.shell",
                "disable-transparency",
                !fx.transparency,
            );
            a.gsettings_bool(
                runner,
                "clock in top bar",
                iface,
                "clock-show-weekday",
                s.taskbar.show_clock,
            );
            a.gsettings_bool(
                runner,
                "recent files in shell search",
                "org.gnome.desktop.privacy",
                "remember-recent-files",
                s.start.show_recent_apps || s.start.show_recommended_files,
            );
            a.gsettings_bool(
                runner,
                "lock-screen notifications",
                "org.gnome.desktop.notifications",
                "show-in-lock-screen",
                s.lock_screen.show_notifications,
            );
            a.gsettings_bool(
                runner,
                "lock-screen clock date",
                iface,
                "clock-show-date",
                s.lock_screen.show_date,
            );
            a.leg_refused(
                "taskbar position/alignment/auto-hide/labels",
                "GNOME has no taskbar; Crabby shell owns its bar geometry",
            );
            a.leg_refused("color filter",
                "GNOME color filters are a magnifier/compositor feature with no stock setting; Crabby compositor applies it");
        }
        OsKind::Windows => {
            let personalize = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize";
            a.reg_dword(
                runner,
                "transparency effects",
                personalize,
                "EnableTransparency",
                u32::from(fx.transparency),
            );
            let advanced = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced";
            a.reg_dword(
                runner,
                "taskbar alignment",
                advanced,
                "TaskbarAl",
                match s.taskbar.alignment {
                    TaskbarAlignment::Left => 0,
                    TaskbarAlignment::Center => 1,
                },
            );
            a.reg_dword(
                runner,
                "taskbar labels",
                advanced,
                "TaskbarGlomLevel",
                if s.taskbar.combine_buttons { 0 } else { 2 },
            );
            a.reg_dword(
                runner,
                "recent apps in Start",
                advanced,
                "Start_TrackProgs",
                u32::from(s.start.show_recent_apps),
            );
            a.reg_dword(
                runner,
                "recommended files in Start",
                advanced,
                "Start_IrisRecommendations",
                u32::from(s.start.show_recommended_files),
            );
            a.reg_dword(
                runner,
                "recent documents in Start",
                advanced,
                "Start_TrackDocs",
                u32::from(s.start.show_recommended_files),
            );
            a.leg_refused("animations/reduce motion",
                "Windows animation flags live in the binary UserPreferencesMask; not rewriting an undocumented binary blob");
            // Color filtering: documented Accessibility values.
            let filter = r"HKCU\Software\Microsoft\ColorFiltering";
            a.reg_dword(
                runner,
                "color filter active",
                filter,
                "Active",
                u32::from(s.color_filter.kind != ColorFilterKind::None),
            );
            if s.color_filter.kind != ColorFilterKind::None {
                a.reg_dword(
                    runner,
                    "color filter type",
                    filter,
                    "FilterType",
                    match s.color_filter.kind {
                        ColorFilterKind::Grayscale => 0,
                        ColorFilterKind::Inverted => 1,
                        ColorFilterKind::Protanopia => 3,
                        ColorFilterKind::Deuteranopia => 4,
                        ColorFilterKind::Tritanopia => 5,
                        ColorFilterKind::Warm | ColorFilterKind::None => 0,
                    },
                );
                if s.color_filter.kind == ColorFilterKind::Warm {
                    a.leg_refused("warm color filter",
                        "Windows color filtering has no warm/blue-light type; Night Light is a Display setting");
                }
            }
            a.leg_refused(
                "taskbar position and auto-hide",
                "stored in the binary StuckRects3 value; not rewriting an undocumented binary blob",
            );
            a.leg_refused("lock-screen clock/notifications",
                "Windows lock-screen content has no documented stock command; Crabby lock screen applies its own");
        }
        OsKind::MacOs => {
            a.defaults_bool(
                runner,
                "reduce transparency",
                "com.apple.universalaccess",
                "reduceTransparency",
                !fx.transparency,
            );
            a.defaults_bool(
                runner,
                "reduce motion",
                "com.apple.universalaccess",
                "reduceMotion",
                fx.reduce_motion || !fx.animations,
            );
            a.defaults_bool(
                runner,
                "dock auto-hide",
                "com.apple.dock",
                "autohide",
                s.taskbar.auto_hide,
            );
            a.defaults(
                runner,
                "dock position",
                "com.apple.dock",
                "orientation",
                "-string",
                match s.taskbar.position {
                    TaskbarPosition::Bottom => "bottom",
                    TaskbarPosition::Left => "left",
                    TaskbarPosition::Right => "right",
                    TaskbarPosition::Top => "bottom",
                },
            );
            if s.taskbar.position == TaskbarPosition::Top {
                a.leg_refused(
                    "dock at top",
                    "macOS Dock cannot sit at the top; bottom applied instead",
                );
            }
            a.defaults_bool(
                runner,
                "recent apps in Dock",
                "com.apple.dock",
                "show-recents",
                s.start.show_recent_apps,
            );
            a.leg_refused(
                "color filter",
                "macOS color filters have no stock defaults writer; Crabby compositor applies it",
            );
            a.leg_refused(
                "lock-screen clock/notifications",
                "no stock macOS command; Crabby lock screen applies its own",
            );
        }
        OsKind::Other => {
            a.leg_refused(
                "personalization extras",
                "no host personalization backend known for this OS",
            );
        }
    }
    if os != OsKind::Other {
        a.leg_refused("opacity and blur percentages",
            "host transparency is a boolean everywhere; exact chrome opacity/blur is Crabby-shell rendering");
        a.leg_refused(
            "start layout/icon and taskbar thickness/pins",
            "Crabby-shell surfaces with no host equivalent",
        );
        if !s.app_overrides.is_empty() {
            a.leg_refused(
                "per-app theme overrides",
                "no host per-app theme setting; Crabby shell applies overrides to its own windows",
            );
        }
    }
    a.finish("Personalization extras")
}

#[cfg(test)]
mod host_round2_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, HostStatus, MockRunner};

    #[test]
    fn linux_extras_gsettings_and_windows_registry() {
        let s = PersonalizationSettings::default();
        let probe = apply_personalization_extras_host_with(&MockRunner::new(), OsKind::Linux, &s);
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
        let out = apply_personalization_extras_host_with(&mock, OsKind::Linux, &s);
        assert!(out.applied_legs >= 6, "{}", out.message);
        assert!(out.message.contains("taskbar position"), "{}", out.message);

        let mut s = PersonalizationSettings::default();
        s.color_filter.kind = ColorFilterKind::Deuteranopia;
        let out = apply_personalization_extras_host_with(&MockRunner::new(), OsKind::Windows, &s);
        assert!(out.attempted.iter().all(|a| a[0] == "reg"));
        assert!(out
            .attempted
            .iter()
            .any(|a| a.contains(&"FilterType".to_string())));
        assert!(out.message.contains("StuckRects3"), "{}", out.message);
    }

    #[test]
    fn mac_and_other_extras_honesty() {
        let mut s = PersonalizationSettings::default();
        s.taskbar.position = TaskbarPosition::Top;
        let out = apply_personalization_extras_host_with(&MockRunner::new(), OsKind::MacOs, &s);
        assert!(out.attempted.iter().all(|a| a[0] == "defaults"));
        assert!(out.message.contains("dock at top"), "{}", out.message);
        let out = apply_personalization_extras_host_with(&MockRunner::new(), OsKind::Other, &s);
        assert_eq!(out.status, HostStatus::Refused);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env_stub(preference: Option<SystemPreference>) -> EnvironmentSnapshot {
        EnvironmentSnapshot {
            os: OsKind::Linux,
            desktop: Some("GNOME".into()),
            session_type: Some("wayland".into()),
            system_preference: preference,
            preference_source: "test stub".into(),
            gtk_theme: None,
            cursor_theme_env: None,
            cursor_size_env: None,
        }
    }

    #[test]
    fn defaults_are_valid_and_match_existing_shell() {
        let s = PersonalizationSettings::default();
        assert!(s.validate().is_empty(), "{:?}", s.validate());
        // Existing settings.rs defaults: glass / orange / deep-sea.
        assert_eq!(s.theme, ThemeMode::Glass);
        assert_eq!(s.accent, Accent::Preset(AccentPreset::Orange));
        assert_eq!(
            s.wallpaper.source,
            WallpaperSource::Builtin("deep-sea".into())
        );
        assert_eq!(AccentPreset::Orange.color(), Rgb::new(0xf0, 0x64, 0x23));
        assert_eq!(AccentPreset::Blue.color(), Rgb::new(0x2f, 0x7d, 0xf6));
    }

    #[test]
    fn hex_parsing_is_strict() {
        assert_eq!(Rgb::parse_hex("#f06423"), Some(Rgb::new(0xf0, 0x64, 0x23)));
        assert_eq!(Rgb::parse_hex("F06423"), Some(Rgb::new(0xf0, 0x64, 0x23)));
        assert_eq!(Rgb::parse_hex("#abc"), Some(Rgb::new(0xaa, 0xbb, 0xcc)));
        for bad in [
            "",
            "#abcd",
            "#aabbccdd",
            "orange",
            "rgb(1,2,3)",
            "#gggggg",
            "#12",
        ] {
            assert_eq!(Rgb::parse_hex(bad), None, "{bad}");
        }
        assert_eq!(Rgb::new(0xf0, 0x64, 0x23).to_hex(), "#f06423");
    }

    #[test]
    fn wcag_contrast_maths() {
        assert!((Rgb::BLACK.contrast_ratio(Rgb::WHITE) - 21.0).abs() < 0.01);
        assert!((Rgb::WHITE.contrast_ratio(Rgb::WHITE) - 1.0).abs() < 0.001);
        // Symmetry.
        let a = Rgb::new(0x2f, 0x7d, 0xf6);
        assert!((a.contrast_ratio(Rgb::WHITE) - Rgb::WHITE.contrast_ratio(a)).abs() < 0.001);
        assert_eq!(
            contrast_rating(Rgb::BLACK, Rgb::WHITE, TextUsage::Normal),
            Some(WcagLevel::Aaa)
        );
        assert_eq!(
            contrast_rating(Rgb::new(0x77, 0x77, 0x77), Rgb::WHITE, TextUsage::Normal),
            None
        );
        // Best label colour always clears AA on any fill.
        for preset in AccentPreset::ALL {
            let c = preset.color();
            assert!(c.contrast_ratio(c.best_text_on()) >= 4.5, "{preset:?}");
        }
        for v in [0u8, 64, 128, 192, 255] {
            let grey = Rgb::new(v, v, v);
            assert!(grey.contrast_ratio(grey.best_text_on()) >= 4.5, "grey {v}");
        }
    }

    #[test]
    fn accent_contrast_against_each_theme() {
        // Crab orange is visible on glass/dark, weaker on light.
        let glass = accent_contrast(AccentPreset::Orange.color(), ResolvedTheme::Glass);
        assert!(glass.passes_non_text, "{glass:?}");
        assert!(glass.passes_label_aa);
        let light = accent_contrast(AccentPreset::Yellow.color(), ResolvedTheme::Light);
        assert!(
            !light.passes_non_text,
            "yellow on light must warn: {light:?}"
        );
        // Palette text itself is AA on its own background everywhere:
        // this is the contract the Settings-panel fix must preserve.
        for theme in [
            ResolvedTheme::Light,
            ResolvedTheme::Dark,
            ResolvedTheme::Glass,
        ] {
            let p = effective_palette(theme, AccentPreset::Orange.color());
            assert!(
                p.text.contrast_ratio(p.background) >= 4.5,
                "{theme:?} text on background"
            );
            assert!(
                p.text_muted.contrast_ratio(p.surface) >= 4.5,
                "{theme:?} muted on surface"
            );
        }
    }

    #[test]
    fn theme_resolution_and_system_fallback() {
        assert_eq!(ThemeMode::Light.resolve(None), ResolvedTheme::Light);
        assert_eq!(
            ThemeMode::System.resolve(Some(SystemPreference::Dark)),
            ResolvedTheme::Dark
        );
        assert_eq!(
            ThemeMode::System.resolve(Some(SystemPreference::Light)),
            ResolvedTheme::Light
        );
        // Unknown system preference falls back to Glass, documented.
        assert_eq!(ThemeMode::System.resolve(None), ResolvedTheme::Glass);
        assert_eq!(ThemeMode::parse("auto"), Some(ThemeMode::System));
        assert_eq!(ThemeMode::parse("neon"), None);
    }

    #[test]
    fn wallpaper_path_validation() {
        let check = |path: &str| {
            let mut errors = Vec::new();
            validate_image_path(&mut errors, "f", path, false);
            errors
        };
        assert!(check("/home/u/Pictures/wall.png").is_empty());
        assert!(check("~/Pictures/wall.JPG").is_empty());
        assert!(check("C:\\Users\\u\\wall.webp").is_empty());
        assert_eq!(check("Pictures/wall.png")[0].code, "relative_path");
        assert_eq!(check("/home/u/../etc/wall.png")[0].code, "parent_traversal");
        assert_eq!(
            check("https://example.com/wall.png")[0].code,
            "url_not_allowed"
        );
        assert_eq!(check("/home/u/wall.exe")[0].code, "bad_extension");
        assert_eq!(check("")[0].code, "empty_path");
        assert_eq!(check("/home/u/wa\u{7}ll.png")[0].code, "control_characters");
        // Icons additionally allow svg/ico, wallpaper does not.
        let mut errors = Vec::new();
        validate_image_path(&mut errors, "f", "/home/u/crab.svg", true);
        assert!(errors.is_empty());
        assert_eq!(check("/home/u/crab.svg")[0].code, "bad_extension");
        // Folder validation: no extension demanded, traversal refused.
        let mut errors = Vec::new();
        validate_folder_path(&mut errors, "f", "~/Pictures/Wallpapers");
        assert!(errors.is_empty(), "{errors:?}");
        let mut errors = Vec::new();
        validate_folder_path(&mut errors, "f", "/home/u/../etc");
        assert_eq!(errors[0].code, "parent_traversal");
    }

    #[test]
    fn wallpaper_geometry() {
        // Fill: 800x600 into 1920x1080 crops vertically.
        let (x, y, w, h) = wallpaper_dest_rect(WallpaperFit::Fill, 800, 600, 1920, 1080);
        assert_eq!((x, w), (0, 1920));
        assert!(h > 1080 && y < 0);
        // Fit: letterboxed, fully visible.
        let (x, y, w, h) = wallpaper_dest_rect(WallpaperFit::Fit, 800, 600, 1920, 1080);
        assert_eq!((y, h), (0, 1080));
        assert!(w < 1920 && x > 0);
        assert_eq!(
            wallpaper_dest_rect(WallpaperFit::Stretch, 800, 600, 1920, 1080),
            (0, 0, 1920, 1080)
        );
        assert_eq!(
            wallpaper_dest_rect(WallpaperFit::Center, 800, 600, 1920, 1080),
            (560, 240, 800, 600)
        );
        assert_eq!(
            wallpaper_dest_rect(WallpaperFit::Tile, 800, 600, 1920, 1080),
            (0, 0, 800, 600)
        );
        assert_eq!(
            wallpaper_dest_rect(WallpaperFit::Fill, 0, 600, 1920, 1080),
            (0, 0, 0, 0)
        );
    }

    #[test]
    fn slideshow_index_sequential_and_shuffle() {
        let mut w = WallpaperSettings {
            slideshow_interval_secs: 60,
            ..Default::default()
        };
        assert_eq!(w.slide_index(0, 0, 1), None);
        assert_eq!(w.slide_index(3, 0, 1), Some(0));
        assert_eq!(w.slide_index(3, 61, 1), Some(1));
        assert_eq!(w.slide_index(3, 180, 1), Some(0));
        w.slideshow_shuffle = true;
        // Deterministic for a seed, in range, no immediate repeats.
        let mut previous = None;
        for step in 0..20u64 {
            let idx = w.slide_index(5, step * 60, 42).unwrap();
            assert!(idx < 5);
            assert_eq!(idx, w.slide_index(5, step * 60, 42).unwrap());
            assert_ne!(Some(idx), previous);
            previous = Some(idx);
        }
    }

    #[test]
    fn validation_collects_every_problem() {
        let mut s = PersonalizationSettings::default();
        s.wallpaper.source = WallpaperSource::Picture("relative.bmp.exe".into());
        s.wallpaper.slideshow_interval_secs = 5;
        s.font.size_pt_x10 = 500;
        s.cursor.size_px = 8;
        s.effects.opacity_pct = 10;
        s.taskbar.pins = vec![
            PinnedApp {
                app_id: "bad id!".into(),
                label: "X".into(),
            },
            PinnedApp {
                app_id: "org.example.App".into(),
                label: "A".into(),
            },
            PinnedApp {
                app_id: "org.example.App".into(),
                label: "A2".into(),
            },
        ];
        s.app_overrides = vec![AppThemeOverride {
            app_id: "org.example.App".into(),
            theme: None,
            accent: None,
        }];
        let errors = s.validate();
        let codes: Vec<&str> = errors.iter().map(|e| e.code).collect();
        for expected in [
            "relative_path",
            "bad_extension",
            "out_of_range",
            "invalid_app_id",
            "duplicate_pin",
            "empty_override",
        ] {
            assert!(codes.contains(&expected), "missing {expected} in {codes:?}");
        }
        assert!(errors.len() >= 8, "{errors:?}");
    }

    #[test]
    fn warnings_are_not_errors() {
        let mut s = PersonalizationSettings::default();
        s.theme = ThemeMode::Light;
        s.accent = Accent::Preset(AccentPreset::Yellow);
        s.effects.reduce_motion = true; // animations still on
        s.effects.transparency = false; // blur still on
        s.color_filter = ColorFilterSettings {
            kind: ColorFilterKind::Grayscale,
            intensity_pct: 0,
        };
        assert!(s.validate().is_empty());
        let codes: Vec<&str> = s.warnings(None).iter().map(|w| w.code).collect();
        for expected in [
            "low_accent_contrast",
            "motion_conflict",
            "blur_without_transparency",
            "filter_at_zero_intensity",
        ] {
            assert!(codes.contains(&expected), "missing {expected} in {codes:?}");
        }
        // Reduce-motion wins; transparency off means opaque.
        assert!(!s.effects.effective_animations());
        assert_eq!(s.effects.effective_opacity_pct(), 100);
    }

    #[test]
    fn pins_and_overrides_behaviour() {
        let mut s = PersonalizationSettings::default();
        assert!(s.taskbar.pin("org.example.Files", "Files"));
        assert!(s.taskbar.pin("org.example.Terminal", "Terminal"));
        // Re-pin updates label, keeps position.
        assert!(s.taskbar.pin("org.example.Files", "CrabbyFiles"));
        assert_eq!(s.taskbar.pins.len(), 2);
        assert_eq!(s.taskbar.pins[0].label, "CrabbyFiles");
        assert!(s.taskbar.move_pin("org.example.Terminal", 0));
        assert_eq!(s.taskbar.pins[0].app_id, "org.example.Terminal");
        assert!(!s.taskbar.move_pin("org.example.Missing", 0));
        assert!(s.taskbar.unpin("org.example.Files"));
        assert!(!s.taskbar.unpin("org.example.Files"));

        assert!(s.set_app_override("org.example.Terminal", Some(ThemeMode::Dark), None));
        let (theme, accent) = s.effective_for_app("org.example.Terminal");
        assert_eq!(theme, ThemeMode::Dark);
        assert_eq!(accent, s.accent); // inherits
        let (theme, _) = s.effective_for_app("org.example.Other");
        assert_eq!(theme, ThemeMode::Glass);
        // Clearing both fields removes the override.
        assert!(s.set_app_override("org.example.Terminal", None, None));
        assert!(s.app_overrides.is_empty());
        assert!(s.validate().is_empty());
    }

    #[test]
    fn color_filter_reference_maths() {
        let grey = ColorFilterSettings {
            kind: ColorFilterKind::Grayscale,
            intensity_pct: 100,
        };
        let out = grey.apply_to(Rgb::new(255, 0, 0));
        assert_eq!(out.r, out.g);
        assert_eq!(out.g, out.b);
        let inverted = ColorFilterSettings {
            kind: ColorFilterKind::Inverted,
            intensity_pct: 100,
        };
        assert_eq!(inverted.apply_to(Rgb::BLACK), Rgb::WHITE);
        let half = ColorFilterSettings {
            kind: ColorFilterKind::Inverted,
            intensity_pct: 50,
        };
        assert_eq!(half.apply_to(Rgb::BLACK), Rgb::new(128, 128, 128));
        let off = ColorFilterSettings::default();
        assert_eq!(off.apply_to(Rgb::new(1, 2, 3)), Rgb::new(1, 2, 3));
        let warm = ColorFilterSettings {
            kind: ColorFilterKind::Warm,
            intensity_pct: 100,
        };
        let warmed = warm.apply_to(Rgb::WHITE);
        assert_eq!(warmed.r, 255);
        assert!(warmed.b < warmed.g && warmed.g < 255);
    }

    #[test]
    fn cursor_and_font_helpers() {
        let cursor = CursorSettings {
            size_px: 30,
            ..Default::default()
        };
        assert_eq!(cursor.snapped_size_px(), 32);
        let font = FontSettings {
            size_pt_x10: 110,
            text_scale_pct: 130,
            ..Default::default()
        };
        assert!((font.effective_size_pt() - 14.3).abs() < 0.01);
    }

    #[test]
    fn environment_parsers() {
        assert_eq!(
            parse_gtk_prefer_dark("[Settings]\ngtk-application-prefer-dark-theme=true\n"),
            Some(SystemPreference::Dark)
        );
        assert_eq!(
            parse_gtk_prefer_dark("# gtk-application-prefer-dark-theme=true\ngtk-theme-name=X\n"),
            None
        );
        assert_eq!(
            parse_kde_color_scheme("[General]\nColorScheme=BreezeDark\n"),
            Some(SystemPreference::Dark)
        );
        assert_eq!(
            parse_kde_color_scheme("ColorScheme=BreezeLight\n"),
            Some(SystemPreference::Light)
        );
        assert_eq!(parse_colorfgbg("15;0"), Some(SystemPreference::Dark));
        assert_eq!(parse_colorfgbg("0;15"), Some(SystemPreference::Light));
        assert_eq!(parse_colorfgbg("nonsense"), None);
        // Real detection never panics and labels its source.
        let env = detect_environment();
        assert!(!env.preference_source.is_empty());
    }

    #[test]
    fn apply_plans_are_honest_stubs() {
        for os in [OsKind::Linux, OsKind::Windows, OsKind::MacOs, OsKind::Other] {
            let plan = wallpaper_apply_plan(
                os,
                Some("GNOME"),
                &WallpaperSource::Picture("/home/u/w.png".into()),
            );
            assert!(!plan.applied, "{os:?} must not claim applied");
            assert!(
                plan.status_line.contains("not applied"),
                "{os:?}: {}",
                plan.status_line
            );
            assert!(!plan.mechanism.is_empty());
        }
        let gnome = wallpaper_apply_plan(OsKind::Linux, Some("GNOME"), &WallpaperSource::default());
        assert!(gnome.mechanism.contains("gsettings"));
        let sway = wallpaper_apply_plan(OsKind::Linux, Some("sway"), &WallpaperSource::default());
        assert!(sway.mechanism.contains("layer-shell"));
        let cursor = cursor_apply_plan(OsKind::Linux, &CursorSettings::default());
        assert!(!cursor.applied && cursor.mechanism.contains("XCURSOR_THEME"));
    }

    #[test]
    fn key_values_round_trip() {
        let mut s = PersonalizationSettings::default();
        s.theme = ThemeMode::System;
        s.accent = Accent::Custom(Rgb::new(0x12, 0x34, 0x56));
        s.wallpaper.source = WallpaperSource::Slideshow {
            folder: "~/Pictures/Walls".into(),
        };
        s.start.style = StartMenuStyle::Windows;
        s.start.icon = StartIcon::Custom("~/icons/crab.png".into());
        s.taskbar.position = TaskbarPosition::Left;
        s.taskbar.pin("org.example.Files", "Files");
        s.set_app_override(
            "org.example.Terminal",
            Some(ThemeMode::Dark),
            Some(Accent::Preset(AccentPreset::Teal)),
        );
        let pairs = s.to_key_values();
        let back =
            PersonalizationSettings::from_key_values(pairs.iter().map(|(k, v)| (*k, v.as_str())));
        assert_eq!(back, s);
        // Existing settings.rs spellings survive untouched.
        let legacy = PersonalizationSettings::from_key_values([
            ("personalization.theme", "dark"),
            ("personalization.accent", "blue"),
            ("personalization.wallpaper", "sunset"),
            ("personalization.theme", "neon"), // later junk: parse fails, keeps dark? no:
        ]);
        // from_key_values applies in order; unparsable values are skipped.
        assert_eq!(legacy.theme, ThemeMode::Dark);
        assert_eq!(legacy.accent, Accent::Preset(AccentPreset::Blue));
        assert_eq!(
            legacy.wallpaper.source,
            WallpaperSource::Builtin("sunset".into())
        );
    }

    #[test]
    fn theme_json_round_trip() {
        let mut s = PersonalizationSettings::default();
        s.theme = ThemeMode::Light;
        s.accent = Accent::Custom(Rgb::new(0x0e, 0xa5, 0xa4));
        s.wallpaper.source = WallpaperSource::Picture("~/Pictures/\"quoted\" wall.png".into());
        s.start.style = StartMenuStyle::Linux;
        s.start.icon = StartIcon::Crab;
        s.taskbar.alignment = TaskbarAlignment::Center;
        s.taskbar.pin("org.example.Files", "Files \\ Crabby");
        s.font.family = "Noto Sans".into();
        s.lock_screen.background = LockBackground::SolidColor(Rgb::new(0x10, 0x10, 0x18));
        s.color_filter = ColorFilterSettings {
            kind: ColorFilterKind::Deuteranopia,
            intensity_pct: 80,
        };
        s.set_app_override("org.example.Terminal", Some(ThemeMode::Dark), None);
        assert!(s.validate().is_empty(), "{:?}", s.validate());
        let json = export_theme_json(&s);
        let back = import_theme_json(&json).expect("round trip");
        assert_eq!(back, s);
        // Defaults round-trip too.
        let d = PersonalizationSettings::default();
        assert_eq!(import_theme_json(&export_theme_json(&d)).unwrap(), d);
    }

    #[test]
    fn theme_json_import_rejects_bad_files_wholesale() {
        assert!(import_theme_json("not json").is_err());
        assert!(import_theme_json("[1,2]").is_err());
        assert!(import_theme_json("{\"schema\": 99}").is_err());
        assert!(import_theme_json("{\"theme\": \"neon\"}").is_err());
        assert!(import_theme_json("{\"accent\": \"#zzzzzz\"}").is_err());
        assert!(import_theme_json(
            "{\"wallpaper\": {\"kind\": \"picture\", \"path\": \"https://x/y.png\"}}"
        )
        .is_err());
        assert!(import_theme_json("{\"font\": {\"size_pt_x10\": 9999}}").is_err());
        // Unknown fields ignored; missing fields default.
        let s = import_theme_json(
            "{\"schema\": 1, \"future_field\": {\"x\": [1,2,3]}, \"theme\": \"dark\"}",
        )
        .unwrap();
        assert_eq!(s.theme, ThemeMode::Dark);
        assert_eq!(s.accent, Accent::default());
        // Depth + size caps.
        let deep = format!("{{\"a\": {}1{}}}", "[".repeat(64), "]".repeat(64));
        assert!(import_theme_json(&deep).is_err());
        let big = format!("{{\"theme\": \"{}\"}}", "x".repeat(MAX_JSON_BYTES));
        assert!(import_theme_json(&big).is_err());
        // Unicode escapes incl. surrogate pairs.
        let s =
            import_theme_json("{\"font\": {\"family\": \"Noto \\u00e9 \\ud83e\\udd80\"}}").unwrap();
        assert_eq!(s.font.family, "Noto é 🦀");
    }

    #[test]
    fn rows_cover_the_page_and_stay_honest() {
        let s = PersonalizationSettings::default();
        let page = rows(&s, &env_stub(Some(SystemPreference::Dark)));
        assert!(page.len() >= 20, "only {} rows", page.len());
        let ids: Vec<&str> = page.iter().map(|r| r.id).collect();
        for expected in [
            "personalization.theme",
            "personalization.accent",
            "personalization.wallpaper",
            "personalization.start.style",
            "personalization.taskbar.position",
            "personalization.font.family",
            "personalization.cursor",
            "personalization.lock_screen.background",
            "personalization.color_filter.kind",
            "personalization.effects.transparency",
            "personalization.effects.reduce_motion",
            "personalization.app_overrides",
            "personalization.environment",
        ] {
            assert!(ids.contains(&expected), "missing row {expected}");
        }
        // No row claims a backend applied something it did not.
        for row in &page {
            assert!(
                !row.desc.to_ascii_lowercase().contains("applied now"),
                "row {} overclaims: {}",
                row.id,
                row.desc
            );
        }
        let theme_row = &page[0];
        assert!(theme_row.desc.contains("Settings panel theming pending"));
        // System theme row reports the detected preference + source.
        let mut sys = PersonalizationSettings::default();
        sys.theme = ThemeMode::System;
        let page = rows(&sys, &env_stub(Some(SystemPreference::Dark)));
        assert!(page[0].desc.contains("Following the system"));
        let page = rows(&sys, &env_stub(None));
        assert!(page[0].desc.contains("falling back to Glass"));
    }

    #[test]
    fn agent_get_set_reset_undo_with_permissions_and_audit() {
        let mut store = PersonalizationStore::default();
        let read = [AgentPermission::ReadPersonalization];
        let appearance = [AgentPermission::ModifyAppearance];

        // Get requires Read, and is audited.
        assert_eq!(
            store.agent_get("theme", &appearance, "agent", 1),
            Err(AgentError::PermissionDenied(
                AgentPermission::ReadPersonalization
            ))
        );
        assert_eq!(
            store.agent_get("theme", &read, "agent", 2).unwrap(),
            "glass"
        );
        assert!(matches!(
            store.agent_get("nope", &read, "agent", 3),
            Err(AgentError::UnknownKey(_))
        ));
        for key in AGENT_GET_KEYS {
            assert!(store.agent_get(key, &read, "agent", 4).is_ok(), "key {key}");
        }

        // Set without permission: denied, audited, nothing changes.
        let before = store.settings.clone();
        let action = PersonalizationAction::SetTheme {
            theme: ThemeMode::Light,
        };
        assert_eq!(
            store.apply_agent(&action, &read, "agent", 5),
            Err(AgentError::PermissionDenied(
                AgentPermission::ModifyAppearance
            ))
        );
        assert_eq!(store.settings, before);
        assert_eq!(store.audit.last().unwrap().outcome, AuditOutcome::Rejected);

        // Set with permission commits + arms undo.
        let entry = store.apply_agent(&action, &appearance, "agent", 6).unwrap();
        assert_eq!(entry.outcome, AuditOutcome::ModelOnly);
        assert_eq!(store.settings.theme, ThemeMode::Light);
        assert!(store.can_undo());

        // Undo needs the original permission.
        assert!(store.undo_last(&read, "agent", 7).is_err());
        assert_eq!(store.settings.theme, ThemeMode::Light);
        let entry = store.undo_last(&appearance, "agent", 8).unwrap();
        assert_eq!(entry.outcome, AuditOutcome::Undone);
        assert_eq!(store.settings.theme, ThemeMode::Glass);
        // Single-step: second undo has nothing to do.
        assert_eq!(
            store.undo_last(&appearance, "agent", 9),
            Err(AgentError::NothingToUndo)
        );

        // Reset needs its own permission; section reset is surgical.
        store
            .apply_agent(
                &PersonalizationAction::SetAccentPreset {
                    preset: AccentPreset::Pink,
                },
                &appearance,
                "agent",
                10,
            )
            .unwrap();
        store.settings.taskbar.pin("org.example.Files", "Files");
        let reset = PersonalizationAction::ResetSection {
            section: Section::ThemeAndAccent,
        };
        assert!(reset.requires_confirmation());
        assert!(store.apply_agent(&reset, &appearance, "agent", 11).is_err());
        store
            .apply_agent(
                &reset,
                &[AgentPermission::ResetPersonalization],
                "agent",
                12,
            )
            .unwrap();
        assert_eq!(store.settings.accent, Accent::default());
        assert_eq!(
            store.settings.taskbar.pins.len(),
            1,
            "pins survive a theme reset"
        );
        // Audit log lines are single-line and carry actor/outcome.
        assert!(store.audit.iter().all(|e| !e.to_log_line().contains('\n')));
    }

    #[test]
    fn agent_validation_and_import_paths() {
        let mut store = PersonalizationStore::default();
        let wallpaper = [AgentPermission::ModifyWallpaper];
        // URL wallpaper refused; model untouched.
        let before = store.settings.clone();
        let err = store
            .apply_agent(
                &PersonalizationAction::SetWallpaperPicture {
                    path: "https://example.com/w.png".into(),
                    fit: None,
                },
                &wallpaper,
                "agent",
                1,
            )
            .unwrap_err();
        assert!(matches!(err, AgentError::Validation(_)));
        assert_eq!(store.settings, before);
        // Bad hex refused.
        assert!(store
            .apply_agent(
                &PersonalizationAction::SetAccentCustom {
                    hex: "red-ish".into()
                },
                &[AgentPermission::ModifyAppearance],
                "agent",
                2,
            )
            .is_err());
        // Import needs ImportTheme, not ModifyAppearance.
        let json = export_theme_json(&PersonalizationSettings {
            theme: ThemeMode::Dark,
            ..Default::default()
        });
        let import = PersonalizationAction::ImportThemeJson { json };
        assert!(import.requires_confirmation());
        assert!(store
            .apply_agent(&import, &[AgentPermission::ModifyAppearance], "agent", 3)
            .is_err());
        store
            .apply_agent(&import, &[AgentPermission::ImportTheme], "agent", 4)
            .unwrap();
        assert_eq!(store.settings.theme, ThemeMode::Dark);
        // Export needs Read.
        assert!(store.agent_export(&wallpaper, "agent", 5).is_err());
        assert!(store
            .agent_export(&[AgentPermission::ReadPersonalization], "agent", 6)
            .unwrap()
            .contains("\"crabby-personalization-theme\""));
        // Unpin of a non-pin is a clean NotApplied, not a panic.
        assert!(matches!(
            store.apply_agent(
                &PersonalizationAction::UnpinApp {
                    app_id: "org.example.Nope".into()
                },
                &[AgentPermission::ModifyLayout],
                "agent",
                7,
            ),
            Err(AgentError::NotApplied(_))
        ));
    }

    #[test]
    fn section_reset_all_restores_defaults() {
        let mut s = PersonalizationSettings::default();
        s.theme = ThemeMode::Light;
        s.taskbar.pin("org.example.Files", "Files");
        s.set_app_override("org.example.Files", Some(ThemeMode::Dark), None);
        s.reset_section(Section::All);
        assert_eq!(s, PersonalizationSettings::default());
        assert_eq!(Section::parse("layout"), Some(Section::StartAndTaskbar));
    }
}

#[cfg(test)]
mod exec_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, MockRunner};

    #[test]
    fn file_uri_encodes_and_accent_maps() {
        assert_eq!(
            file_uri("/home/a/My Pic #1.png"),
            "file:///home/a/My%20Pic%20%231.png"
        );
        assert_eq!(gnome_accent_name(Rgb::new(0x2f, 0x7d, 0xf6)), "blue");
        assert_eq!(gnome_accent_name(Rgb::new(0xf0, 0x64, 0x23)), "orange");
        assert_eq!(macos_accent_code(Rgb::new(0x00, 0x7a, 0xff)), 4);
        assert_eq!(
            windows_accent_dword(Rgb::new(0x11, 0x22, 0x33)),
            0xFF33_2211
        );
    }

    #[test]
    fn theme_gnome_read_back_and_mismatch() {
        let runner = MockRunner::new()
            .on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.desktop.interface",
                    "color-scheme",
                    "prefer-dark",
                ],
                CommandOutput::ok(""),
            )
            .on(
                &[
                    "gsettings",
                    "get",
                    "org.gnome.desktop.interface",
                    "color-scheme",
                ],
                CommandOutput::ok("'prefer-dark'\n"),
            );
        let out = apply_theme_with(&runner, OsKind::Linux, ThemeMode::Dark);
        assert!(out.applied(), "{}", out.message);
        // Glass maps to host dark and says so.
        let out = apply_theme_with(&runner, OsKind::Linux, ThemeMode::Glass);
        assert!(out.applied() && out.message.contains("Glass is Crabby chrome"));
        // System never touches the host.
        let out = apply_theme_with(&MockRunner::new(), OsKind::Linux, ThemeMode::System);
        assert!(out.applied() && out.attempted.is_empty());
        // Read-back mismatch is Failed, not applied.
        let bad = MockRunner::new()
            .on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.desktop.interface",
                    "color-scheme",
                    "prefer-light",
                ],
                CommandOutput::ok(""),
            )
            .on(
                &[
                    "gsettings",
                    "get",
                    "org.gnome.desktop.interface",
                    "color-scheme",
                ],
                CommandOutput::ok("'prefer-dark'\n"),
            );
        assert_eq!(
            apply_theme_with(&bad, OsKind::Linux, ThemeMode::Light).status,
            ExecStatus::Failed
        );
        // No backend at all: Unavailable.
        assert_eq!(
            apply_theme_with(&MockRunner::new(), OsKind::Linux, ThemeMode::Dark).status,
            ExecStatus::Unavailable
        );
    }

    #[test]
    fn theme_windows_macos_argv() {
        let runner = MockRunner::new()
            .on(
                &[
                    "reg",
                    "add",
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
                    "/v",
                    "AppsUseLightTheme",
                    "/t",
                    "REG_DWORD",
                    "/d",
                    "0",
                    "/f",
                ],
                CommandOutput::ok(""),
            )
            .on(
                &[
                    "reg",
                    "add",
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
                    "/v",
                    "SystemUsesLightTheme",
                    "/t",
                    "REG_DWORD",
                    "/d",
                    "0",
                    "/f",
                ],
                CommandOutput::ok(""),
            );
        assert!(apply_theme_with(&runner, OsKind::Windows, ThemeMode::Dark).applied());
        let mac = MockRunner::new().on(
            &[
                "defaults",
                "write",
                "-g",
                "AppleInterfaceStyle",
                "-string",
                "Dark",
            ],
            CommandOutput::ok(""),
        );
        assert!(apply_theme_with(&mac, OsKind::MacOs, ThemeMode::Dark).applied());
        assert_eq!(
            apply_theme_with(&MockRunner::new(), OsKind::Other, ThemeMode::Dark).status,
            ExecStatus::Refused
        );
    }

    #[test]
    fn wallpaper_picture_gnome_and_refusals() {
        let dir = std::env::temp_dir().join(format!("crabby-pers-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let img = dir.join("wall pic.png");
        std::fs::write(&img, b"png").unwrap();
        let path = img.to_string_lossy().into_owned();
        let uri = file_uri(&path);
        let runner = MockRunner::new()
            .on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.desktop.background",
                    "picture-uri",
                    &uri,
                ],
                CommandOutput::ok(""),
            )
            .on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.desktop.background",
                    "picture-uri-dark",
                    &uri,
                ],
                CommandOutput::ok(""),
            )
            .on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.desktop.background",
                    "picture-options",
                    "zoom",
                ],
                CommandOutput::ok(""),
            )
            .on(
                &[
                    "gsettings",
                    "get",
                    "org.gnome.desktop.background",
                    "picture-uri",
                ],
                CommandOutput::ok(format!("'{uri}'\n")),
            );
        let mut wp = WallpaperSettings::default();
        wp.source = WallpaperSource::Picture(path.clone());
        let out = apply_wallpaper_with(&runner, OsKind::Linux, Some("GNOME"), &wp);
        assert!(out.applied(), "{}", out.message);
        // Missing file / unsafe path never reach a tool.
        wp.source = WallpaperSource::Picture("/nope/missing.png".into());
        assert_eq!(
            apply_wallpaper_with(&MockRunner::new(), OsKind::Linux, None, &wp).status,
            ExecStatus::Unavailable
        );
        wp.source = WallpaperSource::Picture("relative.png".into());
        assert_eq!(
            apply_wallpaper_with(&MockRunner::new(), OsKind::Linux, None, &wp).status,
            ExecStatus::Refused
        );
        // Built-in is Crabby-painted; solid goes to gsettings.
        wp.source = WallpaperSource::Builtin("deep-sea".into());
        let out = apply_wallpaper_with(&MockRunner::new(), OsKind::Linux, None, &wp);
        assert!(out.applied() && out.attempted.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn accent_cursor_font_and_whole_apply() {
        let runner = MockRunner::new()
            .on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.desktop.interface",
                    "accent-color",
                    "orange",
                ],
                CommandOutput::ok(""),
            )
            .on(
                &[
                    "gsettings",
                    "get",
                    "org.gnome.desktop.interface",
                    "accent-color",
                ],
                CommandOutput::ok("'orange'\n"),
            )
            .on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.desktop.interface",
                    "cursor-theme",
                    "Adwaita",
                ],
                CommandOutput::ok(""),
            )
            .on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.desktop.interface",
                    "cursor-size",
                    "32",
                ],
                CommandOutput::ok(""),
            )
            .on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.desktop.interface",
                    "font-name",
                    "Inter 11",
                ],
                CommandOutput::ok(""),
            )
            .on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.desktop.interface",
                    "monospace-font-name",
                    "JetBrains Mono 11",
                ],
                CommandOutput::ok(""),
            )
            .on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.desktop.interface",
                    "text-scaling-factor",
                    "1",
                ],
                CommandOutput::ok(""),
            );
        assert!(apply_accent_with(&runner, OsKind::Linux, Accent::default()).applied());
        let mut cursor = CursorSettings::default();
        cursor.theme = "Adwaita".into();
        cursor.size_px = 32;
        assert!(apply_cursor_with(&runner, OsKind::Linux, &cursor).applied());
        assert!(apply_font_with(&runner, OsKind::Linux, &FontSettings::default()).applied());
        // Crafted names refuse before any argv.
        cursor.theme = "--help".into();
        assert_eq!(
            apply_cursor_with(&MockRunner::new(), OsKind::Linux, &cursor).status,
            ExecStatus::Refused
        );
        assert_eq!(
            apply_cursor_with(
                &MockRunner::new(),
                OsKind::MacOs,
                &CursorSettings::default()
            )
            .status,
            ExecStatus::Refused
        );
        // Whole-model apply reports partial honestly.
        let out = apply_personalization_with(
            &MockRunner::new(),
            OsKind::Linux,
            Some("GNOME"),
            &PersonalizationSettings::default(),
        );
        assert_eq!(out.status, ExecStatus::Failed);
        assert!(out.message.contains("1/5 applied"), "{}", out.message);
    }
}
#[cfg(test)]
mod proof13_tests {
    use super::*;

    #[test]
    fn proof13_wallpaper_unc_network_path_is_not_a_local_file() {
        for path in [
            "//evil.example/share/wall.png",
            r"\\evil.example\share\wall.png",
        ] {
            let mut errors = Vec::new();
            validate_image_path(&mut errors, "wallpaper", path, false);
            assert!(!errors.is_empty(), "UNC/network path accepted: {path}");
        }
    }
}
