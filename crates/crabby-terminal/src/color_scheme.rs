//! Terminal color schemes with WCAG contrast validation.
//!
//! A terminal scheme is more than a background/foreground
//! pair: the 16 ANSI colors, cursor, and selection all render
//! text (or sit behind it), and a scheme imported from another
//! terminal — or hand-edited — routinely ships an ANSI blue
//! that is unreadable on its own background. This module is
//! the data layer: parse colors (`#rgb`, `#rrggbb`, `#rrggbbaa`
//! with alpha ignored-but-reported, `rgb(r,g,b)`), compute
//! WCAG 2.x relative luminance and contrast ratios, validate a
//! whole scheme against a minimum ratio with a per-color
//! report, and *repair* a failing color by blending it toward
//! black or white (whichever direction gains contrast) until
//! it passes or the blend is exhausted.
//!
//! Parsing a scheme file is bounded and forgiving in the
//! profile-import style: `key = value` lines, unknown keys and
//! bad colors collected as warnings with line numbers, known
//! keys applied. The window loads a scheme through
//! [`load_scheme`] at startup (config file beside the session
//! file, or `CRABBY_TERMINAL_SCHEME`) and paints the pane
//! with it: background, selection, cursor, and the 16 ANSI
//! colors (remapped from the shared grid's built-in palette
//! by [`ColorScheme::remap_core_color`]).

/// Scheme-text lines examined.
pub const MAX_SCHEME_LINES: usize = 512;
/// Characters in one scheme line; longer lines are refused
/// whole rather than echoed into a warning.
pub const MAX_SCHEME_LINE_CHARS: usize = 512;

/// Format characters that render as nothing or reorder their
/// surroundings; never echoed into a warning (scheme text is
/// untrusted input to the status bar / log).
fn is_hidden_format(c: char) -> bool {
    // Shared set (proof round 2); the private copy missed
    // shorthand/musical format controls and U+FFFC.
    crate::proof2::is_hidden_format(c)
}

/// Untrusted text quoted in a warning/error: controls and
/// format characters stripped, length capped.
fn echo(text: &str) -> String {
    let mut out: String = text
        .chars()
        .filter(|c| !c.is_control() && !is_hidden_format(*c))
        .take(48)
        .collect();
    if text.chars().count() > 48 {
        out.push('\u{2026}');
    }
    out
}

/// A contrast demand as actually applied: NaN falls back to
/// the AA default (a NaN comparison would otherwise fail
/// every color, or blend every repair to the extreme), and
/// finite demands clamp to the physically meaningful range.
fn effective_min_ratio(min_ratio: f32) -> f32 {
    if min_ratio.is_nan() {
        DEFAULT_MIN_CONTRAST
    } else {
        // Floor at 1.0 (proof15): a non-positive demand
        // clamped to 0.0 marked every check passing
        // while SchemeReport::demand_sane failed the
        // report itself — contradictory verdicts.
        min_ratio.clamp(1.0, 21.0)
    }
}
/// Default minimum contrast for text colors (WCAG AA, normal
/// text). Terminal text is small; AAA (7.0) rejects many
/// otherwise fine schemes, so AA is the default gate and
/// callers may raise it.
pub const DEFAULT_MIN_CONTRAST: f32 = 4.5;

/// An sRGB color.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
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

    pub const fn new(r: u8, g: u8, b: u8) -> Rgb {
        Rgb { r, g, b }
    }

    /// `#rrggbb`, lowercase — the spelling scheme files and
    /// the settings UI show.
    pub fn to_hex(self) -> String {
        format!("#{:02x}{:02x}{:02x}", self.r, self.g, self.b)
    }

    /// Parse `#rgb`, `#rrggbb`, `#rrggbbaa` (alpha dropped;
    /// see [`Rgb::parse_with_alpha`] to detect it),
    /// `rgb(r, g, b)` with 0–255 or percentage components, or
    /// a bare `rrggbb`. Anything else is an error naming the
    /// input (truncated, so a hostile value cannot flood a
    /// log).
    pub fn parse(text: &str) -> Result<Rgb, String> {
        Ok(Rgb::parse_with_alpha(text)?.0)
    }

    /// Like [`Rgb::parse`], also returning whether an alpha
    /// component was present (and ignored): a translucent
    /// foreground over an unknown backdrop has no well-defined
    /// contrast, so callers may want to warn.
    pub fn parse_with_alpha(text: &str) -> Result<(Rgb, bool), String> {
        // Length cap before any split/scan (proof24): the
        // longest valid form is well under 64 chars, and a
        // comma flood otherwise collected millions of parts
        // before the arity check rejected it.
        if text.len() > 64 {
            return Err(format!("unrecognised color '{}'", echo(text.trim())));
        }
        let t = text.trim();
        let err = || format!("unrecognised color '{}'", echo(t));
        // rgb()/rgba() are case-insensitive, arity must match
        // the name, and an alpha component is validated even
        // though it is then ignored.
        let function = if t.get(..5).is_some_and(|h| h.eq_ignore_ascii_case("rgba(")) {
            Some((&t[5..], true))
        } else if t.get(..4).is_some_and(|h| h.eq_ignore_ascii_case("rgb(")) {
            Some((&t[4..], false))
        } else {
            None
        };
        if let Some((rest, has_alpha)) = function {
            let Some(inner) = rest.strip_suffix(')') else {
                return Err(err());
            };
            let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
            if parts.len() != if has_alpha { 4 } else { 3 } {
                return Err(err());
            }
            let mut ch = [0u8; 3];
            for (i, p) in parts[..3].iter().enumerate() {
                ch[i] = parse_component(p).ok_or_else(err)?;
            }
            if has_alpha && !valid_alpha(parts[3]) {
                return Err(err());
            }
            return Ok((Rgb::new(ch[0], ch[1], ch[2]), has_alpha));
        }
        let hex = t.strip_prefix('#').unwrap_or(t);
        if !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(err());
        }
        let nib = |s: &str| u8::from_str_radix(s, 16).map_err(|_| err());
        match hex.len() {
            3 => Ok((
                Rgb::new(
                    nib(&hex[0..1])? * 17,
                    nib(&hex[1..2])? * 17,
                    nib(&hex[2..3])? * 17,
                ),
                false,
            )),
            6 => Ok((
                Rgb::new(nib(&hex[0..2])?, nib(&hex[2..4])?, nib(&hex[4..6])?),
                false,
            )),
            8 => Ok((
                Rgb::new(nib(&hex[0..2])?, nib(&hex[2..4])?, nib(&hex[4..6])?),
                true,
            )),
            _ => Err(err()),
        }
    }

    /// WCAG relative luminance in [0, 1].
    pub fn luminance(self) -> f32 {
        fn linear(v: u8) -> f32 {
            let s = v as f32 / 255.0;
            if s <= 0.03928 {
                s / 12.92
            } else {
                ((s + 0.055) / 1.055).powf(2.4)
            }
        }
        0.2126 * linear(self.r) + 0.7152 * linear(self.g) + 0.0722 * linear(self.b)
    }

    /// WCAG contrast ratio against `other`, in [1, 21].
    /// Symmetric.
    pub fn contrast(self, other: Rgb) -> f32 {
        let (a, b) = (self.luminance(), other.luminance());
        let (hi, lo) = if a >= b { (a, b) } else { (b, a) };
        (hi + 0.05) / (lo + 0.05)
    }

    /// Blend toward `target` by `t` in [0, 1] (clamped;
    /// non-finite `t` is treated as 0).
    pub fn blend(self, target: Rgb, t: f32) -> Rgb {
        let t = if t.is_finite() {
            t.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let mix = |a: u8, b: u8| (a as f32 + (b as f32 - a as f32) * t).round() as u8;
        Rgb::new(
            mix(self.r, target.r),
            mix(self.g, target.g),
            mix(self.b, target.b),
        )
    }

    /// The nearest color to `self` (blending toward black or
    /// white, whichever direction can reach it) whose contrast
    /// against `background` is at least `min_ratio`. Returns
    /// `self` unchanged when it already passes. When even pure
    /// black/white cannot reach the ratio (a mid-luminance
    /// background with an extreme demand), returns whichever
    /// of black/white contrasts more — the caller compares
    /// ratios and decides. Binary search on the blend factor,
    /// so the result is the least-changed passing color along
    /// that ray, not a snapped-to-extreme one.
    pub fn repaired(self, background: Rgb, min_ratio: f32) -> Rgb {
        let min_ratio = effective_min_ratio(min_ratio);
        if self.contrast(background) >= min_ratio {
            return self;
        }
        let toward = if Rgb::WHITE.contrast(background) >= Rgb::BLACK.contrast(background) {
            Rgb::WHITE
        } else {
            Rgb::BLACK
        };
        if toward.contrast(background) < min_ratio {
            return toward;
        }
        // Invariant: blend(lo) fails, blend(hi) passes.
        let (mut lo, mut hi) = (0.0f32, 1.0f32);
        for _ in 0..24 {
            let mid = (lo + hi) / 2.0;
            if self.blend(toward, mid).contrast(background) >= min_ratio {
                hi = mid;
            } else {
                lo = mid;
            }
        }
        self.blend(toward, hi)
    }
}

/// A plain decimal as written in a scheme file: digits
/// with an optional fractional part (`50`, `50.5`). Float
/// spellings Rust's parser also accepts — `1e2`, `.5`,
/// `5.`, `inf` — are not scheme-file grammar.
fn parse_plain_decimal(p: &str) -> Option<f32> {
    let (whole, frac) = match p.split_once('.') {
        Some((whole, frac)) => (whole, Some(frac)),
        None => (p, None),
    };
    if whole.is_empty()
        || whole.len() > 6
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || frac
            .is_some_and(|f| f.is_empty() || f.len() > 6 || !f.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    p.parse::<f32>().ok().filter(|v| v.is_finite())
}

fn parse_component(p: &str) -> Option<u8> {
    if let Some(pct) = p.strip_suffix('%') {
        let v = parse_plain_decimal(pct)?;
        // Out-of-range percentages are refused, not clamped:
        // a typo'd scheme must warn, not silently repaint.
        if !(0.0..=100.0).contains(&v) {
            return None;
        }
        Some((v / 100.0 * 255.0).round() as u8)
    } else {
        // Decimal digits only (`+1` is not a component).
        if p.is_empty() || p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let v: u16 = p.parse().ok()?;
        (v <= 255).then_some(v as u8)
    }
}

/// An alpha component as written in `rgba(…)`: a float in
/// [0, 1] or a percentage in [0, 100]. Validated even though
/// the value is then ignored.
fn valid_alpha(p: &str) -> bool {
    if let Some(pct) = p.strip_suffix('%') {
        parse_plain_decimal(pct).is_some_and(|v| (0.0..=100.0).contains(&v))
    } else {
        parse_plain_decimal(p).is_some_and(|v| (0.0..=1.0).contains(&v))
    }
}

/// The 16 ANSI colors in standard order (normal then bright).
pub const ANSI_NAMES: [&str; 16] = [
    "black",
    "red",
    "green",
    "yellow",
    "blue",
    "magenta",
    "cyan",
    "white",
    "bright-black",
    "bright-red",
    "bright-green",
    "bright-yellow",
    "bright-blue",
    "bright-magenta",
    "bright-cyan",
    "bright-white",
];

/// A whole terminal color scheme.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColorScheme {
    pub background: Rgb,
    pub foreground: Rgb,
    pub cursor: Rgb,
    pub selection_background: Rgb,
    pub selection_foreground: Rgb,
    pub ansi: [Rgb; 16],
}

impl Default for ColorScheme {
    /// A dark scheme in the pane's current family (the pane
    /// stays a dark surface in every chrome theme): every
    /// text color passes AA on the background, pinned by test
    /// so palette tweaks cannot quietly break that.
    fn default() -> ColorScheme {
        let hex = |s: &str| Rgb::parse(s).expect("built-in scheme color");
        ColorScheme {
            background: hex("#10141b"),
            foreground: hex("#e6e9ee"),
            cursor: hex("#e6e9ee"),
            selection_background: hex("#2c4a73"),
            selection_foreground: hex("#ffffff"),
            ansi: [
                hex("#3a4150"),
                hex("#e06c75"),
                hex("#98c379"),
                hex("#e5c07b"),
                hex("#61afef"),
                hex("#c678dd"),
                hex("#56b6c2"),
                hex("#d7dae0"),
                hex("#5c6370"),
                hex("#ff7a85"),
                hex("#b5e48c"),
                hex("#ffd479"),
                hex("#82c4ff"),
                hex("#e0aaff"),
                hex("#7fe0e8"),
                hex("#ffffff"),
            ],
        }
    }
}

/// One color's validation result.
#[derive(Clone, Debug, PartialEq)]
pub struct ColorCheck {
    /// `foreground`, `ansi-blue`, `selection`, …
    pub name: String,
    pub color: Rgb,
    /// Contrast against the surface it renders on (background,
    /// or selection background for selection foreground).
    pub ratio: f32,
    pub passes: bool,
}

/// A scheme validation report.
#[derive(Clone, Debug, PartialEq)]
pub struct SchemeReport {
    pub checks: Vec<ColorCheck>,
    pub min_ratio: f32,
}

impl SchemeReport {
    /// Whether the demanded ratio itself is sane. A forged
    /// report with NaN/infinite/sub-1.0 `min_ratio` demands
    /// nothing (every `ratio < NaN` is false), so it must
    /// not pass (proof round 11).
    fn demand_sane(&self) -> bool {
        // Contrast ratios live in 1.0..=21.0 (proof22):
        // an impossible demand/ratio is forged, not fact.
        self.min_ratio.is_finite() && (1.0..=21.0).contains(&self.min_ratio)
    }

    pub fn failures(&self) -> Vec<&ColorCheck> {
        if !self.demand_sane() {
            return self.checks.iter().collect();
        }
        self.checks
            .iter()
            .filter(|c| {
                !c.passes
                    || !c.ratio.is_finite()
                    || !(1.0..=21.0).contains(&c.ratio)
                    || c.ratio < self.min_ratio
            })
            .collect()
    }

    pub fn passes(&self) -> bool {
        // No checks is not a pass, and a forged check whose
        // ratio is NaN or below the demand does not pass
        // however its `passes` flag is set (proof round 10).
        !self.checks.is_empty() && self.failures().is_empty()
    }

    /// The worst ratio in the scheme (the number a settings
    /// UI would show as "minimum contrast").
    pub fn worst_ratio(&self) -> f32 {
        if self.checks.is_empty() || self.checks.iter().any(|c| !c.ratio.is_finite()) {
            0.0
        } else {
            self.checks
                .iter()
                .map(|c| c.ratio)
                .fold(f32::INFINITY, f32::min)
        }
    }

    /// One-line summary: `contrast ok (min 5.2:1)` or
    /// `low contrast: ansi-blue 2.1:1, ansi-black 1.8:1 (need 4.5:1)`.
    pub fn summary(&self) -> String {
        if self.checks.is_empty() {
            return "contrast: no checks".to_string();
        }
        let failures = self.failures();
        if failures.is_empty() {
            format!("contrast ok (min {:.1}:1)", self.worst_ratio())
        } else {
            if !self.demand_sane() {
                return "contrast: invalid minimum ratio".to_string();
            }
            let list: Vec<String> = failures
                .iter()
                .take(4)
                .map(|c| {
                    let ratio = if c.ratio.is_finite() {
                        format!("{:.1}:1", c.ratio)
                    } else {
                        "n/a".to_string()
                    };
                    format!("{} {ratio}", echo(&c.name))
                })
                .collect();
            let more = if failures.len() > 4 {
                format!(", +{} more", failures.len() - 4)
            } else {
                String::new()
            };
            format!(
                "low contrast: {}{more} (need {:.1}:1)",
                list.join(", "),
                self.min_ratio
            )
        }
    }
}

impl ColorScheme {
    /// Validate every text-bearing color against its surface.
    /// ANSI black/bright-black are checked too: programs do
    /// print dim text with them, and "invisible by design"
    /// should be a reported choice, not a surprise. Cursor is
    /// checked as a foreground (the character under it renders
    /// in background color, so the pair is the same).
    pub fn validate(&self, min_ratio: f32) -> SchemeReport {
        let min_ratio = effective_min_ratio(min_ratio);
        let mut checks = Vec::with_capacity(20);
        let mut add = |name: String, color: Rgb, surface: Rgb| {
            let ratio = color.contrast(surface);
            checks.push(ColorCheck {
                name,
                color,
                ratio,
                passes: ratio >= min_ratio,
            });
        };
        add("foreground".into(), self.foreground, self.background);
        add("cursor".into(), self.cursor, self.background);
        add(
            "selection".into(),
            self.selection_foreground,
            self.selection_background,
        );
        for (i, name) in ANSI_NAMES.iter().enumerate() {
            add(format!("ansi-{name}"), self.ansi[i], self.background);
        }
        SchemeReport { checks, min_ratio }
    }

    /// A copy with every failing text color repaired to
    /// `min_ratio` (see [`Rgb::repaired`]). Background and
    /// selection background are surfaces, not text, and are
    /// left alone — repairing the surface under every color
    /// would change the scheme's identity, not its legibility.
    pub fn repaired(&self, min_ratio: f32) -> ColorScheme {
        let min_ratio = effective_min_ratio(min_ratio);
        let mut out = self.clone();
        out.foreground = out.foreground.repaired(self.background, min_ratio);
        out.cursor = out.cursor.repaired(self.background, min_ratio);
        out.selection_foreground = out
            .selection_foreground
            .repaired(self.selection_background, min_ratio);
        for c in out.ansi.iter_mut() {
            *c = c.repaired(self.background, min_ratio);
        }
        out
    }

    /// Serialize as `key = #rrggbb` lines (the format
    /// [`parse_scheme`] reads).
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("background = {}\n", self.background.to_hex()));
        out.push_str(&format!("foreground = {}\n", self.foreground.to_hex()));
        out.push_str(&format!("cursor = {}\n", self.cursor.to_hex()));
        out.push_str(&format!(
            "selection-background = {}\n",
            self.selection_background.to_hex()
        ));
        out.push_str(&format!(
            "selection-foreground = {}\n",
            self.selection_foreground.to_hex()
        ));
        for (i, name) in ANSI_NAMES.iter().enumerate() {
            out.push_str(&format!("ansi-{name} = {}\n", self.ansi[i].to_hex()));
        }
        out
    }
}

/// Result of parsing scheme text: the scheme (starting from
/// the default, with parsed keys applied) plus warnings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedScheme {
    pub scheme: ColorScheme,
    pub warnings: Vec<String>,
    /// Keys actually applied, so a caller can tell a full
    /// scheme from a two-line override.
    pub applied: usize,
}

/// Parse `key = color` lines over the default scheme. Keys:
/// `background`, `foreground`, `cursor`,
/// `selection-background`, `selection-foreground`,
/// `ansi-<name>` (also bare `<name>` and `color0`..`color15`,
/// the spellings other terminals use). `#` starts a comment
/// only at line start or after whitespace — a `#` glued to a
/// value is the color's own. Unknown keys and bad colors are
/// warnings, never fatal; alpha components warn and are
/// ignored.
pub fn parse_scheme(text: &str) -> ParsedScheme {
    let mut scheme = ColorScheme::default();
    let mut warnings = Vec::new();
    let mut applied = 0usize;
    let mut seen_slots: Vec<u8> = Vec::new();
    let mut warned_slots: Vec<u8> = Vec::new();
    // The cap counts content lines, as in keybindings: a
    // long comment header must not push the scheme itself
    // past the cap and silently drop it.
    let mut seen_lines = 0usize;
    for (lineno, raw) in text.lines().enumerate() {
        // Total examined lines are capped too: blank/comment
        // lines counted toward no cap, so a hostile file was
        // scanned whole before its content (proof 20).
        if lineno >= MAX_SCHEME_LINES * 4 {
            warnings.push(format!(
                "more than {} lines examined; rest ignored",
                MAX_SCHEME_LINES * 4
            ));
            break;
        }
        if raw.chars().take(MAX_SCHEME_LINE_CHARS + 1).count() > MAX_SCHEME_LINE_CHARS {
            warnings.push(format!(
                "line {}: longer than {MAX_SCHEME_LINE_CHARS} characters; ignored",
                lineno + 1
            ));
            continue;
        }
        let line = strip_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        seen_lines += 1;
        if seen_lines > MAX_SCHEME_LINES {
            warnings.push(format!("more than {MAX_SCHEME_LINES} lines; rest ignored"));
            break;
        }
        let Some((key, value)) = line.split_once('=') else {
            warnings.push(format!("line {}: expected 'key = color'", lineno + 1));
            continue;
        };
        let key = key.trim().to_ascii_lowercase().replace('_', "-");
        let value = value.trim();
        // Resolve the slot first: an unknown key earns one
        // warning, not an alpha warning about a value that
        // was never going to be applied.
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Slot {
            Background,
            Foreground,
            Cursor,
            SelectionBackground,
            SelectionForeground,
            Ansi(usize),
        }
        let slot = match key.as_str() {
            "background" | "bg" => Some(Slot::Background),
            "foreground" | "fg" => Some(Slot::Foreground),
            "cursor" => Some(Slot::Cursor),
            "selection-background" | "selection-bg" => Some(Slot::SelectionBackground),
            "selection-foreground" | "selection-fg" => Some(Slot::SelectionForeground),
            _ => ansi_index(&key).map(Slot::Ansi),
        };
        let Some(slot) = slot else {
            warnings.push(format!("line {}: unknown key '{}'", lineno + 1, echo(&key)));
            continue;
        };
        let (color, alpha) = match Rgb::parse_with_alpha(value) {
            Ok(pair) => pair,
            Err(e) => {
                warnings.push(format!("line {}: {e}", lineno + 1));
                continue;
            }
        };
        if alpha {
            warnings.push(format!(
                "line {}: alpha in '{}' ignored (contrast needs an opaque color)",
                lineno + 1,
                echo(value)
            ));
        }
        // Duplicate slots (aliases included) still last-win,
        // as scheme layering expects, but never silently: the
        // earlier line is dead and the user should know.
        let slot_id = match slot {
            Slot::Background => 0,
            Slot::Foreground => 1,
            Slot::Cursor => 2,
            Slot::SelectionBackground => 3,
            Slot::SelectionForeground => 4,
            Slot::Ansi(i) => 5 + i as u8,
        };
        if seen_slots.contains(&slot_id) {
            if !warned_slots.contains(&slot_id) {
                warned_slots.push(slot_id);
                warnings.push(format!(
                    "line {}: duplicate key '{}'; last value wins",
                    lineno + 1,
                    echo(&key)
                ));
            }
        } else {
            seen_slots.push(slot_id);
            applied += 1;
        }
        match slot {
            Slot::Background => scheme.background = color,
            Slot::Foreground => scheme.foreground = color,
            Slot::Cursor => scheme.cursor = color,
            Slot::SelectionBackground => scheme.selection_background = color,
            Slot::SelectionForeground => scheme.selection_foreground = color,
            Slot::Ansi(i) => scheme.ansi[i] = color,
        }
    }
    // Warning flood cap: 50k over-long lines minted 50k
    // warnings (proof 13).
    if warnings.len() > 64 {
        warnings.truncate(63);
        warnings.push("further scheme warnings suppressed".into());
    }
    ParsedScheme {
        scheme,
        warnings,
        applied,
    }
}

/// The shared VT grid's built-in 16-color palette and
/// default foreground (crates/app terminal model). Cells
/// carry resolved colors, so the window remaps a cell whose
/// color is exactly one of these to the scheme's slot;
/// 256-color/RGB program colors pass through untouched, as
/// they should — the program asked for that exact color.
pub const CORE_ANSI16: [Rgb; 16] = [
    Rgb::new(40, 44, 52),
    Rgb::new(224, 108, 117),
    Rgb::new(152, 195, 121),
    Rgb::new(229, 192, 123),
    Rgb::new(97, 175, 239),
    Rgb::new(198, 120, 221),
    Rgb::new(86, 182, 194),
    Rgb::new(171, 178, 191),
    Rgb::new(92, 99, 112),
    Rgb::new(255, 120, 130),
    Rgb::new(170, 220, 140),
    Rgb::new(255, 215, 140),
    Rgb::new(120, 195, 255),
    Rgb::new(220, 150, 255),
    Rgb::new(110, 220, 230),
    Rgb::new(240, 244, 250),
];
/// The grid's default foreground.
pub const CORE_DEFAULT_FG: Rgb = Rgb::new(214, 222, 235);

impl ColorScheme {
    /// Map a grid-resolved color into this scheme: default
    /// foreground and the 16 palette slots are replaced,
    /// everything else (truecolor, 256-color cube, dim) is
    /// returned unchanged.
    pub fn remap_core_color(&self, color: Rgb) -> Rgb {
        if color == CORE_DEFAULT_FG {
            return self.foreground;
        }
        match CORE_ANSI16.iter().position(|c| *c == color) {
            Some(i) => self.ansi[i],
            None => color,
        }
    }
}

/// Load scheme text for the window: parse, then validate at
/// WCAG AA. A scheme that fails is repaired (least-change
/// blend) rather than refused or painted unreadable, and
/// the repair is reported. Returns (scheme, problems,
/// repaired). Problems are capped for the status bar.
pub fn load_scheme(text: &str) -> (ColorScheme, Vec<String>, bool) {
    let parsed = parse_scheme(text);
    let mut problems = parsed.warnings;
    let report = parsed.scheme.validate(DEFAULT_MIN_CONTRAST);
    let (scheme, repaired) = if report.passes() {
        (parsed.scheme, false)
    } else {
        // The repair notice must survive the problems cap
        // (proof22): reserve its slot.
        problems.truncate(7);
        problems.push(format!(
            "scheme failed contrast ({}); colours repaired to pass",
            report.summary()
        ));
        (parsed.scheme.repaired(DEFAULT_MIN_CONTRAST), true)
    };
    problems.truncate(8);
    (scheme, problems, repaired)
}

fn ansi_index(key: &str) -> Option<usize> {
    let name = key.strip_prefix("ansi-").unwrap_or(key);
    if let Some(i) = ANSI_NAMES.iter().position(|n| *n == name) {
        return Some(i);
    }
    if let Some(rest) = key.strip_prefix("color") {
        // Canonical decimal only: color01 / color+1 are not
        // alternate spellings of color1.
        if !rest.is_empty()
            && rest.len() <= 2
            && rest.bytes().all(|b| b.is_ascii_digit())
            && !(rest.len() > 1 && rest.starts_with('0'))
        {
            if let Ok(n) = rest.parse::<usize>() {
                if n < 16 {
                    return Some(n);
                }
            }
        }
    }
    None
}

fn strip_comment(line: &str) -> &str {
    // A '#' begins a comment at the start or after whitespace,
    // with one exception: the value's own '#' in
    // `background = #10141b`. Once a value token exists, a
    // later '#' is a comment even when the comment text is
    // hex-shaped (`#000000 #abc`).
    let bytes = line.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] != b'#' || !(i == 0 || bytes[i - 1].is_ascii_whitespace()) {
            continue;
        }
        if i == 0 {
            return &line[..0];
        }
        let before = &line[..i];
        if let Some((_, value_part)) = before.split_once('=') {
            if value_part.trim().is_empty() {
                // Possibly the color itself: `#rgb`/`#rrggbb`/
                // `#rrggbbaa` followed by end or whitespace.
                let rest = &line[i + 1..];
                let hexish = rest.chars().take_while(|c| c.is_ascii_hexdigit()).count();
                let after = rest.chars().nth(hexish);
                if matches!(hexish, 3 | 6 | 8) && after.is_none_or(|c| c.is_whitespace()) {
                    continue;
                }
            }
        }
        return before;
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_scheme_repairs_and_remaps() {
        // Unreadable foreground on background: repaired, said so.
        let (scheme, problems, repaired) =
            load_scheme("background = #101010\nforeground = #181818\n");
        assert!(repaired);
        assert!(scheme.validate(DEFAULT_MIN_CONTRAST).passes());
        assert!(!problems.is_empty());
        // Passing scheme untouched (the repaired default,
        // whose dim blacks now pass, round-trips as-is).
        let passing = ColorScheme::default().repaired(DEFAULT_MIN_CONTRAST);
        let (scheme, problems, repaired) = load_scheme(&passing.to_text());
        assert!(!repaired, "{problems:?}");
        assert_eq!(scheme, passing);
        // Remap: palette + default fg replaced, truecolor kept.
        let mut custom = ColorScheme::default();
        custom.foreground = Rgb::new(1, 2, 3);
        custom.ansi[1] = Rgb::new(9, 9, 9);
        assert_eq!(custom.remap_core_color(CORE_DEFAULT_FG), Rgb::new(1, 2, 3));
        assert_eq!(custom.remap_core_color(CORE_ANSI16[1]), Rgb::new(9, 9, 9));
        assert_eq!(
            custom.remap_core_color(Rgb::new(12, 34, 56)),
            Rgb::new(12, 34, 56)
        );
    }

    #[test]
    fn parse_spellings() {
        assert_eq!(Rgb::parse("#fff").unwrap(), Rgb::WHITE);
        assert_eq!(Rgb::parse("#0a141e").unwrap(), Rgb::new(10, 20, 30));
        assert_eq!(Rgb::parse("0a141e").unwrap(), Rgb::new(10, 20, 30));
        assert_eq!(Rgb::parse("rgb(10, 20, 30)").unwrap(), Rgb::new(10, 20, 30));
        assert_eq!(
            Rgb::parse("rgb(100%, 0%, 50%)").unwrap(),
            Rgb::new(255, 0, 128)
        );
        let (c, alpha) = Rgb::parse_with_alpha("#0a141e80").unwrap();
        assert_eq!(c, Rgb::new(10, 20, 30));
        assert!(alpha);
        for bad in [
            "",
            "#12",
            "#gggggg",
            "rgb(1,2)",
            "rgb(1,2,300)",
            "blue",
            "#12345",
        ] {
            assert!(Rgb::parse(bad).is_err(), "{bad}");
        }
        assert_eq!(Rgb::new(10, 20, 30).to_hex(), "#0a141e");
    }

    #[test]
    fn contrast_known_values() {
        assert!((Rgb::BLACK.contrast(Rgb::WHITE) - 21.0).abs() < 0.01);
        assert!((Rgb::WHITE.contrast(Rgb::WHITE) - 1.0).abs() < 0.001);
        // Symmetry and the classic AA boundary grey on white.
        let grey = Rgb::parse("#767676").unwrap();
        assert!((grey.contrast(Rgb::WHITE) - 4.54).abs() < 0.05);
        assert!((Rgb::WHITE.contrast(grey) - grey.contrast(Rgb::WHITE)).abs() < 0.001);
    }

    #[test]
    fn default_scheme_report_is_honest() {
        // The default's dim ANSI black is *expected* to fail AA
        // (it is the dim color); everything else must pass, so
        // a palette edit that breaks a real text color fails
        // this test while the known-dim one stays visible.
        let report = ColorScheme::default().validate(DEFAULT_MIN_CONTRAST);
        let failures: Vec<&str> = report.failures().iter().map(|c| c.name.as_str()).collect();
        assert!(
            failures
                .iter()
                .all(|n| *n == "ansi-black" || *n == "ansi-bright-black"),
            "unexpected failures: {failures:?}"
        );
        // Repaired, it fully passes.
        let fixed = ColorScheme::default().repaired(DEFAULT_MIN_CONTRAST);
        assert!(fixed.validate(DEFAULT_MIN_CONTRAST).passes());
    }

    #[test]
    fn repair_is_minimal_and_directional() {
        // Dark blue on black: repair lightens toward white.
        let blue = Rgb::parse("#00008b").unwrap();
        let fixed = blue.repaired(Rgb::BLACK, 4.5);
        assert!(fixed.contrast(Rgb::BLACK) >= 4.5);
        assert!(fixed.b > blue.b && fixed.r < 128, "least-change: {fixed:?}");
        // Light yellow on white: repair darkens.
        let yellow = Rgb::parse("#ffff99").unwrap();
        let fixed = yellow.repaired(Rgb::WHITE, 4.5);
        assert!(fixed.contrast(Rgb::WHITE) >= 4.5);
        assert!(fixed.r < yellow.r);
        // Already passing: unchanged.
        assert_eq!(Rgb::WHITE.repaired(Rgb::BLACK, 4.5), Rgb::WHITE);
        // Impossible demand on mid-grey: best extreme returned.
        let mid = Rgb::parse("#808080").unwrap();
        let best = Rgb::parse("#7f7f7f").unwrap().repaired(mid, 21.0);
        assert!(best == Rgb::BLACK || best == Rgb::WHITE);
    }

    #[test]
    fn scheme_text_round_trip() {
        let scheme = ColorScheme::default();
        let parsed = parse_scheme(&scheme.to_text());
        assert_eq!(parsed.scheme, scheme);
        assert!(parsed.warnings.is_empty(), "{:?}", parsed.warnings);
        assert_eq!(parsed.applied, 21);
    }

    #[test]
    fn scheme_parse_warnings_and_aliases() {
        let text = "\
# a comment
background = #000000 # trailing comment
fg = #eeeeee
color4 = #0000ff
bright-red = #ff5555
bogus-key = #ffffff
foreground = not-a-color
cursor = #ffffff80
no equals here
";
        let parsed = parse_scheme(text);
        assert_eq!(parsed.scheme.background, Rgb::BLACK);
        assert_eq!(parsed.scheme.foreground, Rgb::parse("#eeeeee").unwrap());
        assert_eq!(parsed.scheme.ansi[4], Rgb::parse("#0000ff").unwrap());
        assert_eq!(parsed.scheme.ansi[9], Rgb::parse("#ff5555").unwrap());
        assert_eq!(parsed.applied, 5);
        // unknown key + bad color + alpha + no-equals
        assert_eq!(parsed.warnings.len(), 4, "{:?}", parsed.warnings);
    }

    #[test]
    fn summary_names_failures() {
        let mut scheme = ColorScheme::default();
        scheme.ansi[4] = Rgb::parse("#00008b").unwrap();
        let s = scheme.validate(4.5).summary();
        assert!(s.contains("ansi-blue"), "{s}");
        assert!(s.contains("need 4.5:1"), "{s}");
        let ok = scheme.repaired(4.5).validate(4.5).summary();
        assert!(ok.starts_with("contrast ok"), "{ok}");
    }

    #[test]
    fn hostile_scheme_text_is_bounded() {
        let text = "background = #000000\n".repeat(MAX_SCHEME_LINES + 10);
        let parsed = parse_scheme(&text);
        // One distinct slot applied; one duplicate warning
        // (not one per line) plus the line-cap warning.
        assert_eq!(parsed.applied, 1);
        assert_eq!(parsed.warnings.len(), 2, "{:?}", parsed.warnings);
        let _ = parse_scheme("\u{0} = \u{1f980}\n= =\n");
        // Blend with non-finite t does not panic or wrap.
        assert_eq!(Rgb::BLACK.blend(Rgb::WHITE, f32::NAN), Rgb::BLACK);
        assert_eq!(Rgb::BLACK.blend(Rgb::WHITE, 2.0), Rgb::WHITE);
    }

    // ---- proof round: seeded/hostile depth ----

    fn assert_warnings_clean(warnings: &[String]) {
        for w in warnings {
            assert!(w.chars().count() <= 192, "warning too long: {w:?}");
            assert!(
                !w.chars().any(|c| c.is_control()
                    || matches!(c,
                        '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
                        | '\u{2060}'..='\u{206f}' | '\u{feff}'
                        | '\u{e0001}' | '\u{e0020}'..='\u{e007f}')),
                "warning carries spoofing chars: {w:?}"
            );
        }
    }

    #[test]
    fn rgb_rgba_spellings_are_strict() {
        assert_eq!(Rgb::parse("RGB(1, 2, 3)").unwrap(), Rgb::new(1, 2, 3));
        let (c, alpha) = Rgb::parse_with_alpha("RGBA(1, 2, 3, 0.5)").unwrap();
        assert_eq!(c, Rgb::new(1, 2, 3));
        assert!(alpha);
        let (_, alpha) = Rgb::parse_with_alpha("rgba(1,2,3,50%)").unwrap();
        assert!(alpha);
        for bad in [
            // Alpha is validated, not merely counted.
            "rgba(1,2,3,banana)",
            "rgba(1,2,3,2)",
            "rgba(1,2,3,-0.1)",
            "rgba(1,2,3,150%)",
            "rgba(1,2,3,)",
            // Arity matches the function name.
            "rgb(1,2,3,0.5)",
            "rgba(1,2,3)",
            // Components are in range, not clamped into range:
            // a typo'd scheme must warn, not silently repaint.
            "rgb(-1%,0%,0%)",
            "rgb(101%,0%,0%)",
            "rgb(+1,2,3)",
            "rgb(1.5,2,3)",
            "rgb(1e2,2,3)",
            "rgb(1,2,3)extra",
        ] {
            assert!(Rgb::parse(bad).is_err(), "{bad}");
        }
        // Error echoes are sanitised and truncated.
        let err = Rgb::parse("\u{1b}[31m\u{202e}not-a-color").unwrap_err();
        assert_warnings_clean(&[err]);
    }

    #[test]
    fn trailing_hex_like_comments_are_comments() {
        // A trailing comment that happens to be hex-shaped is
        // still a comment; only the value's own '#' is a color.
        let parsed = parse_scheme(
            "background = #000000 #abc\nforeground = #ffffff #def123\ncursor = #ff0000 # note\n",
        );
        assert_eq!(
            parsed.warnings,
            Vec::<String>::new(),
            "{:?}",
            parsed.warnings
        );
        assert_eq!(parsed.scheme.background, Rgb::BLACK);
        assert_eq!(parsed.scheme.foreground, Rgb::WHITE);
        assert_eq!(parsed.scheme.cursor, Rgb::new(255, 0, 0));
        assert_eq!(parsed.applied, 3);
        // Glued-on junk is not a comment and not a color.
        let parsed = parse_scheme("background = #000000#abc\n");
        assert_eq!(parsed.applied, 0);
        assert_eq!(parsed.warnings.len(), 1);
        // A comment line that looks like an assignment stays a
        // comment.
        let parsed = parse_scheme("#abc = #ffffff\n");
        assert_eq!(parsed.applied, 0);
        assert!(parsed.warnings.is_empty(), "{:?}", parsed.warnings);
    }

    #[test]
    fn warnings_are_sanitised_bounded_and_not_doubled() {
        let text = format!(
            "{} = #ffffff\nbogus = rgba(1,2,3,0.5)\nforeground = {}\nbackground = #000000{}\n",
            "\u{1b}[31m".repeat(2_000),
            "z".repeat(5_000),
            " ".repeat(5_000)
        );
        let parsed = parse_scheme(&text);
        assert_warnings_clean(&parsed.warnings);
        // Unknown key with an alpha color: one warning (the
        // key), not an alpha warning about a value that was
        // never going to be applied.
        let parsed = parse_scheme("bogus = rgba(1,2,3,0.5)\n");
        assert_eq!(parsed.applied, 0);
        assert_eq!(parsed.warnings.len(), 1, "{:?}", parsed.warnings);
        // Over-long lines are refused whole, with a bounded
        // warning, instead of echoing the line back.
        let (scheme, problems, _) = load_scheme(&text);
        assert!(problems.len() <= 8);
        assert_warnings_clean(&problems);
        let _ = scheme;
        // Non-canonical color indices are unknown keys.
        for key in ["color+1", "color01", "color 1", "ansi-color1"] {
            let parsed = parse_scheme(&format!("{key} = #ff0000\n"));
            assert_eq!(parsed.applied, 0, "{key}");
            assert_eq!(parsed.warnings.len(), 1, "{key}");
        }
        let parsed = parse_scheme("color1 = #ff0000\n");
        assert_eq!(parsed.applied, 1);
        assert_eq!(parsed.scheme.ansi[1], Rgb::new(255, 0, 0));
    }

    #[test]
    fn min_ratio_is_sanitised_and_empty_report_is_honest() {
        // NaN must not turn validation into "everything fails"
        // (or repair into "blend to the extreme"): it falls
        // back to the AA default, and says so in the report.
        let scheme = ColorScheme::default();
        let report = scheme.validate(f32::NAN);
        assert_eq!(report.min_ratio, DEFAULT_MIN_CONTRAST);
        assert_eq!(
            report.failures().len(),
            scheme.validate(DEFAULT_MIN_CONTRAST).failures().len()
        );
        let repaired = scheme.repaired(f32::NAN);
        assert!(repaired.validate(DEFAULT_MIN_CONTRAST).passes());
        assert_eq!(
            Rgb::new(0x18, 0x18, 0x18)
                .repaired(Rgb::BLACK, f32::NAN)
                .contrast(Rgb::BLACK)
                >= DEFAULT_MIN_CONTRAST,
            true
        );
        // Infinite demand clamps to the physical maximum.
        let report = scheme.validate(f32::INFINITY);
        assert_eq!(report.min_ratio, 21.0);
        // An empty report (constructible by hand) does not
        // summarise as "min inf:1".
        let empty = SchemeReport {
            checks: Vec::new(),
            min_ratio: DEFAULT_MIN_CONTRAST,
        };
        assert_eq!(empty.worst_ratio(), 0.0);
        assert!(!empty.summary().contains("inf"), "{}", empty.summary());
    }

    #[test]
    fn seeded_scheme_round_trip_and_contrast_invariants() {
        let mut seed = 0x0ddc_0ffe_e15e_ed5u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut byte = move || (next() % 256) as u8;
        for _round in 0..120 {
            let mut scheme = ColorScheme::default();
            scheme.background = Rgb::new(byte(), byte(), byte());
            scheme.foreground = Rgb::new(byte(), byte(), byte());
            scheme.cursor = Rgb::new(byte(), byte(), byte());
            scheme.selection_background = Rgb::new(byte(), byte(), byte());
            scheme.selection_foreground = Rgb::new(byte(), byte(), byte());
            for c in scheme.ansi.iter_mut() {
                *c = Rgb::new(byte(), byte(), byte());
            }
            let parsed = parse_scheme(&scheme.to_text());
            assert_eq!(parsed.scheme, scheme);
            assert!(parsed.warnings.is_empty(), "{:?}", parsed.warnings);
            // Contrast: symmetric, in [1, 21], self is 1.
            let (a, b) = (scheme.foreground, scheme.background);
            assert!((a.contrast(b) - b.contrast(a)).abs() < 1e-6);
            assert!((1.0..=21.0).contains(&a.contrast(b)));
            assert!((a.contrast(a) - 1.0).abs() < 1e-6);
            // Blend endpoints and repair reaching AA on any
            // background (black/white always can: sqrt(21)>4.5).
            assert_eq!(a.blend(b, 0.0), a);
            assert_eq!(a.blend(b, 1.0), b);
            assert!(a.repaired(b, DEFAULT_MIN_CONTRAST).contrast(b) >= DEFAULT_MIN_CONTRAST);
            // The loaded scheme always ends up passing AA.
            let (loaded, problems, _) = load_scheme(&scheme.to_text());
            assert!(loaded.validate(DEFAULT_MIN_CONTRAST).passes());
            assert!(problems.len() <= 8);
            assert_warnings_clean(&problems);
        }
    }

    #[test]
    fn seeded_hostile_scheme_text_stays_bounded() {
        let tokens = [
            "background",
            "foreground",
            "color4",
            "bogus",
            "=",
            "#fff",
            "#000000",
            "rgb(1,2,3)",
            "rgba(1,2,3,banana)",
            "#",
            "#abc",
            "\u{1b}[31m",
            "\u{202e}",
            "ansi-blue",
            "not-a-color",
        ];
        let mut seed = 0xfeed_face_cafe_f00du64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _round in 0..60 {
            let mut text = String::new();
            for _ in 0..80 {
                for _ in 0..(next() % 4 + 1) {
                    text.push_str(tokens[(next() as usize) % tokens.len()]);
                    text.push(' ');
                }
                text.push('\n');
            }
            let parsed = parse_scheme(&text);
            assert!(parsed.applied <= MAX_SCHEME_LINES);
            assert_warnings_clean(&parsed.warnings);
            let (loaded, problems, _) = load_scheme(&text);
            assert!(loaded.validate(DEFAULT_MIN_CONTRAST).passes());
            assert!(problems.len() <= 8);
            assert_warnings_clean(&problems);
        }
    }
    #[test]
    fn hostile_scheme_spellings() {
        // Float spellings are not scheme grammar.
        for bad in [
            "rgb(1e2%, 0%, 0%)",
            "rgb(.5%, 0%, 0%)",
            "rgb(50.%, 0%, 0%)",
            "rgba(0, 0, 0, 1e-1)",
            "rgba(0, 0, 0, .5)",
            "rgba(0, 0, 0, inf)",
        ] {
            assert!(Rgb::parse(bad).is_err(), "{bad}");
        }
        assert!(Rgb::parse("rgb(50.5%, 0%, 0%)").is_ok());
        assert!(Rgb::parse("rgba(0, 0, 0, 0.5)").is_ok());
        // Comment header does not consume the line cap.
        let mut text = "# header\n".repeat(MAX_SCHEME_LINES + 100);
        text.push_str("background = #112233\n");
        let parsed = parse_scheme(&text);
        assert_eq!(parsed.applied, 1);
        assert_eq!(parsed.scheme.background, Rgb::new(0x11, 0x22, 0x33));
        // Duplicate key: last wins.
        let parsed = parse_scheme("background = #000000\nbg = #ffffff\n");
        assert_eq!(parsed.scheme.background, Rgb::WHITE);
    }
}
