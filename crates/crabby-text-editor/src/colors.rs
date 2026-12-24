//! Colour literal model (Leap-11): parse, convert, compare
//! and rewrite the colour literals that appear in stylesheets
//! and themes — `#rgb`/`#rgba`/`#rrggbb`/`#rrggbbaa`,
//! `rgb()`/`rgba()` (comma and space/slash syntaxes),
//! `hsl()`/`hsla()`, and the CSS named colours. The editor
//! could highlight these but not reason about them: no
//! contrast check for a theme author, no "convert this file
//! to hex", no palette census.
//!
//! Provided: parsing with honest rejection (out-of-range
//! components are refused, not clamped into a different
//! colour — except hue, which wraps by definition), notation
//! rendering, HSL conversion, WCAG relative luminance and
//! contrast ratios with AA/AAA verdicts, alpha compositing,
//! mixing, lighten/darken, nearest named colour, a document
//! scan for literals with positions, a palette census, and a
//! bounded rewrite that converts every literal in a document
//! to a chosen notation.
//!
//! Honesty notes: named-colour scanning of a document is
//! opt-in (the word "red" in prose is not a literal), the
//! named table is the CSS level-4 keyword set's common
//! subset plus `transparent`, and contrast uses the WCAG 2.x
//! sRGB formula — no colour-vision-deficiency simulation is
//! claimed.
//!
//! Hostile-input rules: scan bytes and literal counts are
//! capped, all arithmetic is saturating/checked, float
//! parsing rejects NaN/infinity spellings, and scanning is
//! byte-indexed over ASCII delimiters.

use std::collections::BTreeMap;

/// Most text one scan examines.
pub const MAX_COLOR_SCAN_BYTES: usize = 1024 * 1024;
/// Most literals stored from one scan.
pub const MAX_COLOR_LITERALS: usize = 5_000;

/// An sRGB colour with alpha. `a = 255` is opaque.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Rgba {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

/// Alpha as a decimal that reparses to the same byte:
/// two places turned 1/255 into 0.00 (proof13). Four places
/// round-trip every byte; trailing zeros are trimmed.
fn alpha_text(a: u8) -> String {
    let text = format!("{:.4}", a as f64 / 255.0);
    let text = text.trim_end_matches('0').trim_end_matches('.');
    if text.is_empty() {
        "0".to_string()
    } else {
        text.to_string()
    }
}

impl Rgba {
    pub const fn rgb(r: u8, g: u8, b: u8) -> Rgba {
        Rgba { r, g, b, a: 255 }
    }
    pub const fn rgba(r: u8, g: u8, b: u8, a: u8) -> Rgba {
        Rgba { r, g, b, a }
    }
    pub fn is_opaque(self) -> bool {
        self.a == 255
    }
}

/// How a colour was (or should be) written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Notation {
    Hex,
    Rgb,
    Hsl,
    Named,
}

impl Notation {
    pub fn label(self) -> &'static str {
        match self {
            Notation::Hex => "hex",
            Notation::Rgb => "rgb",
            Notation::Hsl => "hsl",
            Notation::Named => "named",
        }
    }
}

/// CSS named colours (common subset of the level-4 keywords).
/// Sorted by name for binary search.
pub const NAMED_COLORS: &[(&str, u32)] = &[
    ("aliceblue", 0xf0f8ff),
    ("aqua", 0x00ffff),
    ("azure", 0xf0ffff),
    ("beige", 0xf5f5dc),
    ("black", 0x000000),
    ("blue", 0x0000ff),
    ("brown", 0xa52a2a),
    ("coral", 0xff7f50),
    ("crimson", 0xdc143c),
    ("cyan", 0x00ffff),
    ("darkblue", 0x00008b),
    ("darkgray", 0xa9a9a9),
    ("darkgreen", 0x006400),
    ("darkred", 0x8b0000),
    ("fuchsia", 0xff00ff),
    ("gold", 0xffd700),
    ("gray", 0x808080),
    ("green", 0x008000),
    ("grey", 0x808080),
    ("indigo", 0x4b0082),
    ("ivory", 0xfffff0),
    ("khaki", 0xf0e68c),
    ("lavender", 0xe6e6fa),
    ("lightblue", 0xadd8e6),
    ("lightgray", 0xd3d3d3),
    ("lightgreen", 0x90ee90),
    ("lime", 0x00ff00),
    ("magenta", 0xff00ff),
    ("maroon", 0x800000),
    ("navy", 0x000080),
    ("olive", 0x808000),
    ("orange", 0xffa500),
    ("pink", 0xffc0cb),
    ("purple", 0x800080),
    ("rebeccapurple", 0x663399),
    ("red", 0xff0000),
    ("salmon", 0xfa8072),
    ("silver", 0xc0c0c0),
    ("skyblue", 0x87ceeb),
    ("slateblue", 0x6a5acd),
    ("slategray", 0x708090),
    ("tan", 0xd2b48c),
    ("teal", 0x008080),
    ("tomato", 0xff6347),
    ("turquoise", 0x40e0d0),
    ("violet", 0xee82ee),
    ("white", 0xffffff),
    ("yellow", 0xffff00),
];

pub fn named_color(name: &str) -> Option<Rgba> {
    let lower = name.trim().to_ascii_lowercase();
    if lower == "transparent" {
        return Some(Rgba::rgba(0, 0, 0, 0));
    }
    NAMED_COLORS
        .binary_search_by(|(n, _)| (*n).cmp(lower.as_str()))
        .ok()
        .map(|i| {
            let v = NAMED_COLORS[i].1;
            Rgba::rgb((v >> 16) as u8, (v >> 8) as u8, v as u8)
        })
}

/// The exact keyword for a colour, when one exists (first
/// alphabetically among aliases, e.g. `aqua` before `cyan`).
pub fn exact_name(color: Rgba) -> Option<&'static str> {
    if color.a == 0 && color.r == 0 && color.g == 0 && color.b == 0 {
        return Some("transparent");
    }
    if !color.is_opaque() {
        return None;
    }
    let v = ((color.r as u32) << 16) | ((color.g as u32) << 8) | color.b as u32;
    NAMED_COLORS
        .iter()
        .find(|(_, hex)| *hex == v)
        .map(|(n, _)| *n)
}

/// Closest named colour by squared RGB distance (alpha
/// ignored; ties go to the alphabetically first name).
pub fn nearest_named(color: Rgba) -> (&'static str, Rgba) {
    let mut best: Option<(&str, u32, u32)> = None;
    for (name, hex) in NAMED_COLORS {
        let (r, g, b) = (
            (hex >> 16) as i32,
            (hex >> 8 & 0xff) as i32,
            (hex & 0xff) as i32,
        );
        let d =
            (color.r as i32 - r).pow(2) + (color.g as i32 - g).pow(2) + (color.b as i32 - b).pow(2);
        let d = d as u32;
        if best.is_none_or(|(_, bd, _)| d < bd) {
            best = Some((name, d, *hex));
        }
    }
    let (name, _, hex) = best.expect("named table is non-empty");
    (
        name,
        Rgba::rgb((hex >> 16) as u8, (hex >> 8) as u8, hex as u8),
    )
}

fn parse_hex(s: &str) -> Option<Rgba> {
    let digits = s.strip_prefix('#')?;
    if !digits.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let nib = |c: u8| -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => 0,
        }
    };
    let b = digits.as_bytes();
    match b.len() {
        3 => Some(Rgba::rgb(nib(b[0]) * 17, nib(b[1]) * 17, nib(b[2]) * 17)),
        4 => Some(Rgba::rgba(
            nib(b[0]) * 17,
            nib(b[1]) * 17,
            nib(b[2]) * 17,
            nib(b[3]) * 17,
        )),
        6 => {
            let v = u32::from_str_radix(digits, 16).ok()?;
            Some(Rgba::rgb((v >> 16) as u8, (v >> 8) as u8, v as u8))
        }
        8 => {
            let v = u32::from_str_radix(digits, 16).ok()?;
            Some(Rgba::rgba(
                (v >> 24) as u8,
                (v >> 16) as u8,
                (v >> 8) as u8,
                v as u8,
            ))
        }
        _ => None,
    }
}

/// Parse a finite float, rejecting `NaN`/`inf` spellings and
/// absurd magnitudes.
fn parse_number(s: &str) -> Option<f64> {
    let s = s.trim();
    if s.is_empty() || s.len() > 24 {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    if lower.contains("nan") || lower.contains("inf") {
        return None;
    }
    let v: f64 = s.parse().ok()?;
    if v.is_finite() && v.abs() <= 1_000_000.0 {
        Some(v)
    } else {
        None
    }
}

/// A channel: `0..=255` integer or `0%..=100%`.
fn parse_channel(s: &str) -> Option<u8> {
    let s = s.trim();
    if let Some(pct) = s.strip_suffix('%') {
        let v = parse_number(pct)?;
        if !(0.0..=100.0).contains(&v) {
            return None;
        }
        Some((v * 255.0 / 100.0).round() as u8)
    } else {
        let v = parse_number(s)?;
        if v.fract() != 0.0 || !(0.0..=255.0).contains(&v) {
            return None;
        }
        Some(v as u8)
    }
}

/// Alpha: `0..=1` float or percentage.
fn parse_alpha(s: &str) -> Option<u8> {
    let s = s.trim();
    let v = if let Some(pct) = s.strip_suffix('%') {
        parse_number(pct)? / 100.0
    } else {
        parse_number(s)?
    };
    if !(0.0..=1.0).contains(&v) {
        return None;
    }
    Some((v * 255.0).round() as u8)
}

/// Split a function argument list in either comma syntax
/// (`255, 0, 0, 0.5`) or space/slash syntax (`255 0 0 / 50%`).
fn split_args(inner: &str) -> Option<(Vec<&str>, Option<&str>)> {
    if inner.contains(',') {
        let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
        match parts.len() {
            3 => Some((parts, None)),
            4 => Some((parts[..3].to_vec(), Some(parts[3]))),
            _ => None,
        }
    } else {
        let (main, alpha) = match inner.split_once('/') {
            Some((m, a)) => (m, Some(a.trim())),
            None => (inner, None),
        };
        let parts: Vec<&str> = main.split_whitespace().collect();
        if parts.len() == 3 {
            Some((parts, alpha))
        } else {
            None
        }
    }
}

/// HSL → RGB. Hue wraps; saturation/lightness are fractions
/// in `0..=1` (validated by callers).
pub fn hsl_to_rgb(h_deg: f64, s: f64, l: f64) -> Rgba {
    // Forged non-finite / out-of-range inputs sanitise to
    // the documented domain instead of distorting channels
    // (proof18).
    let s = if s.is_nan() { 0.0 } else { s.clamp(0.0, 1.0) };
    let l = if l.is_nan() { 0.0 } else { l.clamp(0.0, 1.0) };
    let h_deg = if h_deg.is_finite() { h_deg } else { 0.0 };
    let h = h_deg.rem_euclid(360.0) / 60.0;
    let c = (1.0 - (2.0 * l - 1.0).abs()) * s;
    let x = c * (1.0 - (h % 2.0 - 1.0).abs());
    let m = l - c / 2.0;
    let (r, g, b) = match h as i32 {
        0 => (c, x, 0.0),
        1 => (x, c, 0.0),
        2 => (0.0, c, x),
        3 => (0.0, x, c),
        4 => (x, 0.0, c),
        _ => (c, 0.0, x),
    };
    let chan = |v: f64| ((v + m).clamp(0.0, 1.0) * 255.0).round() as u8;
    Rgba::rgb(chan(r), chan(g), chan(b))
}

/// RGB → (hue degrees `0..360`, saturation, lightness).
pub fn rgb_to_hsl(color: Rgba) -> (f64, f64, f64) {
    let (r, g, b) = (
        color.r as f64 / 255.0,
        color.g as f64 / 255.0,
        color.b as f64 / 255.0,
    );
    let max = r.max(g).max(b);
    let min = r.min(g).min(b);
    let l = (max + min) / 2.0;
    let d = max - min;
    if d == 0.0 {
        return (0.0, 0.0, l);
    }
    let s = if l > 0.5 {
        d / (2.0 - max - min)
    } else {
        d / (max + min)
    };
    let h = if max == r {
        60.0 * (((g - b) / d) % 6.0)
    } else if max == g {
        60.0 * ((b - r) / d + 2.0)
    } else {
        60.0 * ((r - g) / d + 4.0)
    };
    (h.rem_euclid(360.0), s, l)
}

fn parse_function(s: &str) -> Option<Rgba> {
    let open = s.find('(')?;
    if !s.ends_with(')') {
        return None;
    }
    let name = s[..open].trim().to_ascii_lowercase();
    let inner = &s[open + 1..s.len() - 1];
    let (parts, alpha) = split_args(inner)?;
    let a = match alpha {
        Some(text) => parse_alpha(text)?,
        None => 255,
    };
    match name.as_str() {
        "rgb" | "rgba" => Some(Rgba::rgba(
            parse_channel(parts[0])?,
            parse_channel(parts[1])?,
            parse_channel(parts[2])?,
            a,
        )),
        "hsl" | "hsla" => {
            let hue_text = parts[0].trim();
            let hue = if let Some(deg) = hue_text.strip_suffix("deg") {
                parse_number(deg)?
            } else if let Some(turn) = hue_text.strip_suffix("turn") {
                parse_number(turn)? * 360.0
            } else if let Some(rad) = hue_text.strip_suffix("rad") {
                parse_number(rad)? * 180.0 / std::f64::consts::PI
            } else {
                parse_number(hue_text)?
            };
            let pct = |text: &str| -> Option<f64> {
                let v = parse_number(text.trim().strip_suffix('%')?)?;
                if (0.0..=100.0).contains(&v) {
                    Some(v / 100.0)
                } else {
                    None
                }
            };
            let mut color = hsl_to_rgb(hue, pct(parts[1])?, pct(parts[2])?);
            color.a = a;
            Some(color)
        }
        _ => None,
    }
}

/// Parse any supported colour literal. Returns the colour and
/// the notation it was written in.
pub fn parse_color(s: &str) -> Option<(Rgba, Notation)> {
    let s = s.trim();
    if s.is_empty() || s.len() > 128 {
        return None;
    }
    if s.starts_with('#') {
        return parse_hex(s).map(|c| (c, Notation::Hex));
    }
    if s.contains('(') {
        let notation = if s.to_ascii_lowercase().starts_with("hsl") {
            Notation::Hsl
        } else {
            Notation::Rgb
        };
        return parse_function(s).map(|c| (c, notation));
    }
    named_color(s).map(|c| (c, Notation::Named))
}

impl Rgba {
    pub fn to_hex(self) -> String {
        if self.is_opaque() {
            format!("#{:02x}{:02x}{:02x}", self.r, self.g, self.b)
        } else {
            format!("#{:02x}{:02x}{:02x}{:02x}", self.r, self.g, self.b, self.a)
        }
    }

    pub fn to_rgb_string(self) -> String {
        if self.is_opaque() {
            format!("rgb({}, {}, {})", self.r, self.g, self.b)
        } else {
            format!(
                "rgba({}, {}, {}, {})",
                self.r,
                self.g,
                self.b,
                alpha_text(self.a)
            )
        }
    }

    pub fn to_hsl_string(self) -> String {
        let (h, s, l) = rgb_to_hsl(self);
        if self.is_opaque() {
            format!("hsl({:.0}, {:.0}%, {:.0}%)", h, s * 100.0, l * 100.0)
        } else {
            format!(
                "hsla({:.0}, {:.0}%, {:.0}%, {})",
                h,
                s * 100.0,
                l * 100.0,
                alpha_text(self.a)
            )
        }
    }

    /// Render in a notation. `Named` falls back to hex when
    /// the colour has no exact keyword — silently substituting
    /// the *nearest* name would change the colour.
    pub fn format(self, notation: Notation) -> String {
        match notation {
            Notation::Hex => self.to_hex(),
            Notation::Rgb => self.to_rgb_string(),
            Notation::Hsl => self.to_hsl_string(),
            Notation::Named => exact_name(self)
                .map(str::to_string)
                .unwrap_or_else(|| self.to_hex()),
        }
    }

    /// WCAG 2.x relative luminance (`0.0..=1.0`).
    pub fn luminance(self) -> f64 {
        let lin = |c: u8| {
            let v = c as f64 / 255.0;
            if v <= 0.03928 {
                v / 12.92
            } else {
                ((v + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * lin(self.r) + 0.7152 * lin(self.g) + 0.0722 * lin(self.b)
    }

    /// WCAG contrast ratio against another colour (`1.0..=21.0`).
    /// Alpha is ignored — composite first if it matters.
    pub fn contrast_ratio(self, other: Rgba) -> f64 {
        let (l1, l2) = (self.luminance(), other.luminance());
        let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
        (hi + 0.05) / (lo + 0.05)
    }

    /// Composite this colour over an opaque background.
    pub fn composite_over(self, background: Rgba) -> Rgba {
        let a = self.a as f64 / 255.0;
        let mix = |fg: u8, bg: u8| (fg as f64 * a + bg as f64 * (1.0 - a)).round() as u8;
        Rgba::rgb(
            mix(self.r, background.r),
            mix(self.g, background.g),
            mix(self.b, background.b),
        )
    }

    /// Blend toward `other` by `t` in `0..=1` (clamped).
    pub fn mix(self, other: Rgba, t: f64) -> Rgba {
        let t = if t.is_finite() {
            t.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let chan = |x: u8, y: u8| (x as f64 + (y as f64 - x as f64) * t).round() as u8;
        Rgba::rgba(
            chan(self.r, other.r),
            chan(self.g, other.g),
            chan(self.b, other.b),
            chan(self.a, other.a),
        )
    }

    /// Shift HSL lightness by `amount` in `-1..=1` (clamped).
    pub fn adjust_lightness(self, amount: f64) -> Rgba {
        let amount = if amount.is_finite() {
            amount.clamp(-1.0, 1.0)
        } else {
            0.0
        };
        let (h, s, l) = rgb_to_hsl(self);
        let mut out = hsl_to_rgb(h, s, (l + amount).clamp(0.0, 1.0));
        out.a = self.a;
        out
    }

    pub fn invert(self) -> Rgba {
        Rgba::rgba(255 - self.r, 255 - self.g, 255 - self.b, self.a)
    }

    /// Rec. 601 luma grayscale.
    pub fn grayscale(self) -> Rgba {
        let y =
            (0.299 * self.r as f64 + 0.587 * self.g as f64 + 0.114 * self.b as f64).round() as u8;
        Rgba::rgba(y, y, y, self.a)
    }
}

/// WCAG conformance verdicts for a foreground/background pair.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ContrastVerdict {
    pub ratio: f64,
    pub aa_normal: bool,
    pub aa_large: bool,
    pub aaa_normal: bool,
    pub aaa_large: bool,
}

pub fn contrast_verdict(foreground: Rgba, background: Rgba) -> ContrastVerdict {
    // A translucent background has no single colour: it is
    // whatever shows through. Judging it as opaque reported
    // transparent-white as a 21:1 ground for black text
    // (proof11). Composite over both extreme backdrops and
    // let the worst case govern the verdict.
    let ratio = if background.is_opaque() {
        let fg = if foreground.is_opaque() {
            foreground
        } else {
            foreground.composite_over(background)
        };
        fg.contrast_ratio(background)
    } else {
        // Black/white backdrops are not the worst case: a
        // backdrop matching the text gives ratio 1. Sweep
        // gray backdrops (plus the foreground colour itself)
        // and let the worst govern (proof13).
        let mut worst = f64::INFINITY;
        let mut consider = |backdrop: Rgba| {
            let ground = background.composite_over(backdrop);
            let fg = if foreground.is_opaque() {
                foreground
            } else {
                foreground.composite_over(ground)
            };
            worst = worst.min(fg.contrast_ratio(ground));
        };
        for v in 0..=255u8 {
            consider(Rgba::rgb(v, v, v));
        }
        consider(Rgba::rgb(foreground.r, foreground.g, foreground.b));
        consider(Rgba::rgb(background.r, background.g, background.b));
        worst
    };
    ContrastVerdict {
        ratio,
        aa_normal: ratio >= 4.5,
        aa_large: ratio >= 3.0,
        aaa_normal: ratio >= 7.0,
        aaa_large: ratio >= 4.5,
    }
}

/// One literal found in a document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColorLiteral {
    pub start: usize,
    pub end: usize,
    pub line: usize,
    pub col: usize,
    pub raw: String,
    pub color: Rgba,
    pub notation: Notation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ColorScanOptions {
    /// Also match named colours as whole words. Off by
    /// default: prose mentions are not literals.
    pub include_named: bool,
}

impl Default for ColorScanOptions {
    fn default() -> Self {
        ColorScanOptions {
            include_named: false,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ColorScan {
    pub literals: Vec<ColorLiteral>,
    pub truncated: bool,
}

/// Scan a document for colour literals.
pub fn scan_colors(text: &str, options: &ColorScanOptions) -> ColorScan {
    let mut scan = ColorScan::default();
    let scan_len = text.len().min(MAX_COLOR_SCAN_BYTES);
    let mut scan_end = scan_len;
    while scan_end > 0 && !text.is_char_boundary(scan_end) {
        scan_end -= 1;
    }
    if scan_end < text.len() {
        scan.truncated = true;
    }
    let text = &text[..scan_end];
    let bytes = text.as_bytes();
    let mut line = 1usize;
    // Chars since the last newline, tracked incrementally:
    // recounting from line start per literal was quadratic
    // on a long single line.
    let mut col = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let c = bytes[i];
        if c == b'\n' {
            line += 1;
            col = 0;
            i += 1;
            continue;
        }
        // A preceding `#` also glues (proof15: `##fff` — a
        // heading/anchor-ish token — yielded the `#fff`
        // colour starting at the second `#`).
        // Unicode-aware boundary (proof25): the continuation
        // byte of `é` is not an ident byte, so `éred` looked
        // like a boundary before `red`.
        let boundary_before = text.is_char_boundary(i)
            && (i == 0
                || (bytes[i - 1] != b'#'
                    && !text[..i]
                        .chars()
                        .next_back()
                        .is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '-')));
        let mut matched: Option<(usize, Rgba, Notation)> = None;
        if c == b'#' && boundary_before {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_hexdigit() {
                j += 1;
            }
            let digits = j - i - 1;
            // Reject when glued to more identifier characters
            // (`#fffz`, `#12345g`) — that is an id, not a colour.
            let glued = j < bytes.len()
                && text[j..]
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '-');
            if matches!(digits, 3 | 4 | 6 | 8) && !glued {
                if let Some(color) = parse_hex(&text[i..j]) {
                    matched = Some((j, color, Notation::Hex));
                }
            }
        } else if c.is_ascii_alphabetic() && boundary_before {
            let mut j = i;
            while j < bytes.len() && bytes[j].is_ascii_alphabetic() {
                j += 1;
            }
            let word = &text[i..j];
            let lower = word.to_ascii_lowercase();
            if matches!(lower.as_str(), "rgb" | "rgba" | "hsl" | "hsla")
                && j < bytes.len()
                && bytes[j] == b'('
            {
                // Bound the ')' search to the literal-length
                // window: scanning to EOF per rgb( was
                // quadratic on an unclosed-function flood.
                let mut window_end = (j + 129).min(text.len());
                while window_end > j && !text.is_char_boundary(window_end) {
                    window_end -= 1;
                }
                if let Some(close) = text[j..window_end].find(')') {
                    let end = j + close + 1;
                    if end - i <= 128 {
                        if let Some((color, notation)) = parse_color(&text[i..end]) {
                            matched = Some((end, color, notation));
                        }
                    }
                }
            } else if options.include_named
                && !(j < bytes.len() && bytes[j] == b'(')
                && !text[j..]
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '-')
            {
                // `red(1)` is a call, not the named colour
                // (proof15), like the rgb()/hsl() forms above
                // which require their argument list to parse.
                if let Some(color) = named_color(word) {
                    matched = Some((j, color, Notation::Named));
                }
            }
            if matched.is_none() {
                col += j - i;
                i = j;
                continue;
            }
        }
        match matched {
            Some((end, color, notation)) => {
                if scan.literals.len() < MAX_COLOR_LITERALS {
                    scan.literals.push(ColorLiteral {
                        start: i,
                        end,
                        line,
                        col: col + 1,
                        raw: text[i..end].to_string(),
                        color,
                        notation,
                    });
                } else {
                    scan.truncated = true;
                }
                col += end - i;
                i = end;
            }
            None => {
                if c & 0xC0 != 0x80 {
                    col += 1;
                }
                i += 1;
            }
        }
    }
    scan
}

/// Distinct colours by frequency (ties: hex order).
pub fn palette(scan: &ColorScan, limit: usize) -> Vec<(Rgba, usize)> {
    let mut counts: BTreeMap<Rgba, usize> = BTreeMap::new();
    for lit in &scan.literals {
        *counts.entry(lit.color).or_insert(0) += 1;
    }
    let mut out: Vec<(Rgba, usize)> = counts.into_iter().collect();
    out.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    out.truncate(limit);
    out
}

/// Rewrite every literal in `text` into `notation`. Returns
/// the new text, how many literals changed spelling, and
/// whether the scan was truncated (literal/byte cap): past
/// the cap the tail is copied verbatim, and the caller must
/// be told instead of believing the whole document converted.
/// Literals already in the target notation are normalised too
/// (e.g. `#FFF` → `#ffffff`), and count as changed only when
/// the spelling actually differs.
pub fn convert_literals(
    text: &str,
    notation: Notation,
    options: &ColorScanOptions,
) -> (String, usize, bool) {
    let scan = scan_colors(text, options);
    if scan.literals.is_empty() {
        return (text.to_string(), 0, scan.truncated);
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    let mut changed = 0usize;
    for lit in &scan.literals {
        out.push_str(&text[cursor..lit.start]);
        let rendered = lit.color.format(notation);
        if rendered != lit.raw {
            changed += 1;
        }
        out.push_str(&rendered);
        cursor = lit.end;
    }
    out.push_str(&text[cursor..]);
    (out, changed, scan.truncated)
}

/// Counts-only summary (safe for audit logs).
pub fn color_summary(scan: &ColorScan) -> String {
    let distinct = palette(scan, usize::MAX).len();
    format!(
        "{} colour literals, {} distinct",
        scan.literals.len(),
        distinct
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &str) -> Rgba {
        parse_color(s).unwrap_or_else(|| panic!("parse {s}")).0
    }

    #[test]
    fn hex_forms() {
        assert_eq!(parse("#f00"), Rgba::rgb(255, 0, 0));
        assert_eq!(parse("#ff000080"), Rgba::rgba(255, 0, 0, 128));
        assert_eq!(parse("#0f08"), Rgba::rgba(0, 255, 0, 136));
        assert_eq!(parse("#663399"), Rgba::rgb(0x66, 0x33, 0x99));
        assert!(parse_color("#ff").is_none());
        assert!(parse_color("#fffff").is_none());
        assert!(parse_color("#gggggg").is_none());
        assert_eq!(parse("#F00").to_hex(), "#ff0000");
    }

    #[test]
    fn rgb_forms_and_rejection() {
        assert_eq!(parse("rgb(255, 0, 0)"), Rgba::rgb(255, 0, 0));
        assert_eq!(parse("rgba(255,0,0,0.5)"), Rgba::rgba(255, 0, 0, 128));
        assert_eq!(parse("rgb(100% 0% 0% / 50%)"), Rgba::rgba(255, 0, 0, 128));
        assert!(parse_color("rgb(256, 0, 0)").is_none(), "no silent clamp");
        assert!(parse_color("rgb(-1, 0, 0)").is_none());
        assert!(parse_color("rgba(0,0,0,2)").is_none());
        assert!(parse_color("rgb(NaN, 0, 0)").is_none());
        assert!(parse_color("rgb(1,2)").is_none());
    }

    #[test]
    fn hsl_forms_and_round_trip() {
        assert_eq!(parse("hsl(0, 100%, 50%)"), Rgba::rgb(255, 0, 0));
        assert_eq!(parse("hsl(120, 100%, 25%)"), Rgba::rgb(0, 128, 0));
        assert_eq!(
            parse("hsl(-120, 100%, 50%)"),
            Rgba::rgb(0, 0, 255),
            "hue wraps"
        );
        assert_eq!(parse("hsl(0.5turn, 100%, 50%)"), Rgba::rgb(0, 255, 255));
        assert!(parse_color("hsl(0, 101%, 50%)").is_none());
        let (h, s, l) = rgb_to_hsl(Rgba::rgb(255, 0, 0));
        assert!((h - 0.0).abs() < 0.01 && (s - 1.0).abs() < 0.01 && (l - 0.5).abs() < 0.01);
        assert_eq!(
            parse("hsl(210, 50%, 40%)").to_hsl_string(),
            "hsl(210, 50%, 40%)"
        );
    }

    #[test]
    fn named_and_nearest() {
        assert_eq!(parse("RebeccaPurple"), Rgba::rgb(0x66, 0x33, 0x99));
        assert_eq!(parse("transparent"), Rgba::rgba(0, 0, 0, 0));
        assert_eq!(exact_name(Rgba::rgb(255, 0, 0)), Some("red"));
        assert_eq!(exact_name(Rgba::rgb(1, 2, 3)), None);
        let (name, _) = nearest_named(Rgba::rgb(250, 10, 10));
        assert_eq!(name, "red");
        // Named rendering never substitutes a near miss.
        assert_eq!(Rgba::rgb(1, 2, 3).format(Notation::Named), "#010203");
        assert_eq!(Rgba::rgb(255, 0, 0).format(Notation::Named), "red");
    }

    #[test]
    fn contrast_wcag() {
        let black = Rgba::rgb(0, 0, 0);
        let white = Rgba::rgb(255, 255, 255);
        assert!((black.contrast_ratio(white) - 21.0).abs() < 0.01);
        assert!((white.contrast_ratio(white) - 1.0).abs() < 0.001);
        let v = contrast_verdict(Rgba::rgb(0x77, 0x77, 0x77), white);
        assert!(!v.aa_normal && v.aa_large, "#777 on white: {:?}", v);
        // Translucent black text judged as composited grey.
        let v2 = contrast_verdict(Rgba::rgba(0, 0, 0, 128), white);
        assert!(v2.ratio < 5.0 && v2.ratio > 3.0);
    }

    #[test]
    fn composite_mix_adjust() {
        assert_eq!(
            Rgba::rgba(255, 0, 0, 128).composite_over(Rgba::rgb(255, 255, 255)),
            Rgba::rgb(255, 127, 127)
        );
        assert_eq!(
            Rgba::rgb(0, 0, 0).mix(Rgba::rgb(255, 255, 255), 0.5),
            Rgba::rgb(128, 128, 128)
        );
        assert_eq!(
            Rgba::rgb(255, 0, 0).adjust_lightness(0.5),
            Rgba::rgb(255, 255, 255)
        );
        assert_eq!(
            Rgba::rgb(255, 0, 0).adjust_lightness(f64::NAN),
            Rgba::rgb(255, 0, 0)
        );
        assert_eq!(Rgba::rgb(10, 20, 30).invert(), Rgba::rgb(245, 235, 225));
        assert_eq!(Rgba::rgb(255, 0, 0).grayscale(), Rgba::rgb(76, 76, 76));
    }

    #[test]
    fn scan_finds_literals_not_ids() {
        let text = "a { color: #fff; background: rgb(0, 0, 0); }\n#header { border: hsl(120, 50%, 50%); }\nred prose\n";
        let scan = scan_colors(text, &ColorScanOptions::default());
        assert_eq!(scan.literals.len(), 3);
        assert_eq!(scan.literals[0].raw, "#fff");
        assert_eq!(scan.literals[0].line, 1);
        assert_eq!(scan.literals[2].notation, Notation::Hsl);
        let named = scan_colors(
            text,
            &ColorScanOptions {
                include_named: true,
            },
        );
        assert_eq!(named.literals.len(), 4, "red counted only when opted in");
        // Glued identifiers are not colours.
        assert_eq!(
            scan_colors("#fffz #12345g x#fff", &ColorScanOptions::default())
                .literals
                .len(),
            0
        );
    }

    #[test]
    fn palette_and_convert() {
        let text = "#ff0000 red-ish rgb(255, 0, 0) #00ff00";
        let scan = scan_colors(text, &ColorScanOptions::default());
        let pal = palette(&scan, 10);
        assert_eq!(pal[0], (Rgba::rgb(255, 0, 0), 2));
        let (out, changed, _) =
            convert_literals(text, Notation::Named, &ColorScanOptions::default());
        assert_eq!(out, "red red-ish red lime");
        assert_eq!(changed, 3);
        let (out2, _, _) =
            convert_literals("color:#FFF", Notation::Hex, &ColorScanOptions::default());
        assert_eq!(out2, "color:#ffffff");
        assert!(color_summary(&scan).contains("3 colour literals"));
    }

    #[test]
    fn hostile_input_never_panics() {
        let mut text = String::new();
        for _ in 0..10_000 {
            text.push_str("#fff ");
        }
        text.push_str("rgb(999999999999999999,0,0) hsl(\u{1f600}) #\u{0}");
        let scan = scan_colors(&text, &ColorScanOptions::default());
        assert_eq!(scan.literals.len(), MAX_COLOR_LITERALS);
        assert!(scan.truncated);
        assert!(parse_color(&"x".repeat(10_000)).is_none());
        assert!(parse_color("rgb(inf, 0, 0)").is_none());
    }

    #[test]
    fn proof6_scan_colors_rgb_flood_and_convert_truncation() {
        // Each rgb( rescanned for ')' to end of the 1 MiB cap.
        let text = "rgb(".repeat(262_144);
        let scan = scan_colors(&text, &ColorScanOptions::default());
        assert!(scan.literals.is_empty());
        // Column was recounted from line start per literal.
        let text = format!("{} {}", "x".repeat(900_000), "#fff ".repeat(5_000));
        let scan = scan_colors(&text, &ColorScanOptions::default());
        assert_eq!(scan.literals.len(), MAX_COLOR_LITERALS);
        assert_eq!(scan.literals[0].col, 900_002);
        // Conversion past the literal cap must say so, not
        // silently leave the tail unconverted.
        let text = "#fff ".repeat(6_000);
        let (out, changed, truncated) =
            convert_literals(&text, Notation::Hex, &ColorScanOptions::default());
        assert!(truncated);
        assert_eq!(changed, MAX_COLOR_LITERALS);
        assert!(out.contains("#fff "));
        let (_, _, truncated) =
            convert_literals("#fff", Notation::Hex, &ColorScanOptions::default());
        assert!(!truncated);
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_translucent_background_not_judged_opaque() {
        // Transparent white over a black page is black: black text ratio ~1.
        let v = contrast_verdict(Rgba::rgb(0, 0, 0), Rgba::rgba(255, 255, 255, 0));
        assert!(
            v.ratio < 1.1,
            "ratio {} judged transparent bg as opaque white",
            v.ratio
        );
        assert!(!v.aa_normal && !v.aaa_normal);
        // Opaque verdicts unchanged.
        let v = contrast_verdict(Rgba::rgb(0, 0, 0), Rgba::rgb(255, 255, 255));
        assert!(v.ratio > 20.0 && v.aaa_normal);
        // Half-transparent white: worst-case backdrop governs.
        let v = contrast_verdict(Rgba::rgb(0, 0, 0), Rgba::rgba(255, 255, 255, 128));
        assert!(v.ratio < 6.0, "ratio {}", v.ratio);
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    #[test]
    fn proof13_translucent_background_mid_backdrop_worst_case() {
        // Transparent ground over a backdrop matching the text is 1:1;
        // trying only black/white backdrops claimed AA pass.
        let v = contrast_verdict(Rgba::rgb(118, 118, 118), Rgba::rgba(255, 255, 255, 0));
        assert!(v.ratio < 1.1, "{v:?}");
        assert!(!v.aa_normal, "{v:?}");
    }
    #[test]
    fn proof13_alpha_notation_round_trips() {
        let (out, changed, _) =
            convert_literals("#ff000001", Notation::Rgb, &ColorScanOptions::default());
        assert_eq!(changed, 1);
        let (color, _) = parse_color(out.trim()).expect("converted literal reparses");
        assert_eq!(color.a, 1, "{out} lost alpha 1/255");
    }
}
