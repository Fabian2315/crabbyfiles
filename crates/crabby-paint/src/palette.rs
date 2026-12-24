//! Colour palettes: interchange, extraction and quantizing.
//!
//! Paint had a fixed built-in palette and harmonies, but no
//! way to bring a palette in, take one out, pull the colours
//! out of an image, or reduce an image to a palette. This
//! module adds:
//!
//! - **GIMP palette (`.gpl`) import/export**, the plain-text
//!   palette format GIMP/Krita/Inkscape share, parsed
//!   defensively (size/line/colour caps, strict channel
//!   ranges, line-numbered errors) because palette files are
//!   exactly the kind of thing users download.
//! - **Hex colour** parse/format (`#RGB`, `#RRGGBB`,
//!   `#AARRGGBB`, with or without `#`) and **HSL** conversion
//!   alongside the existing HSV in `canvas`.
//! - **Palette extraction** from a canvas by median-cut
//!   quantization (deterministic, sample-capped).
//! - **Quantize to palette**, optionally with Floyd–Steinberg
//!   dithering, preserving alpha (transparent pixels stay
//!   transparent; their stored RGB is never sampled).
//!
//! Honest limits: `.gpl` colours are opaque RGB (the format
//! has no alpha), extraction ignores pixels under half
//! alpha, nearest-colour uses the redmean approximation
//! rather than CIE Lab, and dithering is the classic
//! left-to-right Floyd–Steinberg (no serpentine scan).

use crate::canonical::{is_canonical_unsigned, is_invisible_name_char};
use crate::canvas::{clamp_or, Canvas, MAX_CANVAS_DIM};

/// Most colours a palette may hold (`.gpl` files in the wild
/// stay well under this; the cap stops a hostile file from
/// allocating without bound).
pub const MAX_PALETTE_COLORS: usize = 1024;
/// Largest `.gpl` input accepted, in bytes.
pub const MAX_GPL_BYTES: usize = 1024 * 1024;
/// Longest palette name kept, in chars.
pub const MAX_PALETTE_NAME_CHARS: usize = 128;
/// Most pixels sampled for palette extraction; larger
/// canvases are stride-sampled deterministically.
const MAX_EXTRACT_SAMPLES: usize = 262_144;
/// Work budget for one quantize pass: pixels x palette
/// colours actually compared. Each factor was capped
/// separately (canvas dims, palette colours in `new`), but
/// a forged palette bypasses `new` and even a legal
/// 1024-colour palette on a 16M-pixel canvas is 16B
/// distance evaluations.
pub const MAX_QUANTIZE_WORK: u64 = 536_870_912;

/// A palette swatch is opaque RGB. A fully transparent
/// input has no colour to keep (its stored RGB is not a
/// colour), so it canonicalises to opaque black instead
/// of leaking hidden RGB as a swatch; semi-transparent
/// inputs keep their RGB and become opaque.
fn opaque_swatch(color: u32) -> u32 {
    if color >> 24 == 0 {
        0xff00_0000
    } else {
        color | 0xff00_0000
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Palette {
    pub name: String,
    /// Opaque ARGB colours, at most [`MAX_PALETTE_COLORS`].
    pub colors: Vec<u32>,
}

impl Palette {
    pub fn new(name: impl Into<String>, colors: Vec<u32>) -> Self {
        // Take before mapping: collecting a hostile
        // multi-million-colour vec only to truncate it
        // allocated the whole thing again.
        let colors: Vec<u32> = colors
            .into_iter()
            .take(MAX_PALETTE_COLORS)
            .map(opaque_swatch)
            .collect();
        Self {
            name: sanitize_palette_name(&name.into()),
            colors,
        }
    }

    /// Nearest palette colour to `color` by redmean distance
    /// (alpha ignored), or `None` for an empty palette.
    pub fn nearest(&self, color: u32) -> Option<u32> {
        let probe = opaque_swatch(color);
        self.colors
            .iter()
            .take(MAX_PALETTE_COLORS)
            .map(|&c| opaque_swatch(c))
            .min_by_key(|&c| color_distance(probe, c))
    }

    /// Serialize as a GIMP palette. The name is sanitised
    /// (no newlines/control characters, capped) so a palette
    /// named by a hostile file cannot inject extra lines
    /// into the export.
    pub fn to_gpl(&self) -> String {
        let name = sanitize_palette_name(&self.name);
        let mut out = String::new();
        out.push_str("GIMP Palette\n");
        out.push_str(&format!(
            "Name: {}\n",
            if name.is_empty() { "Untitled" } else { &name }
        ));
        out.push_str("Columns: 8\n#\n");
        for &raw in self.colors.iter().take(MAX_PALETTE_COLORS) {
            // Hand-built palettes may bypass `new`; never
            // export a transparent pixel's hidden RGB.
            let c = opaque_swatch(raw);
            out.push_str(&format!(
                "{:3} {:3} {:3}\t#{:02X}{:02X}{:02X}\n",
                (c >> 16) & 0xff,
                (c >> 8) & 0xff,
                c & 0xff,
                (c >> 16) & 0xff,
                (c >> 8) & 0xff,
                c & 0xff
            ));
        }
        out
    }

    /// Parse a GIMP palette. Strict where it matters: the
    /// `GIMP Palette` header is required, channel values
    /// must be integers in 0..=255, and malformed colour
    /// lines are an error naming the line, not silently
    /// skipped (a half-imported palette is worse than a
    /// refused one). `Name:`/`Columns:` headers and `#`
    /// comments are understood; unknown `Key: value` headers
    /// before the first colour are tolerated, as other
    /// editors emit them.
    pub fn from_gpl(text: &str) -> Result<Palette, String> {
        if text.len() > MAX_GPL_BYTES {
            return Err(format!(
                "palette file too large ({} bytes, max {MAX_GPL_BYTES})",
                text.len()
            ));
        }
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut lines = text.lines().enumerate();
        let (_, first) = lines.next().ok_or("empty palette file")?;
        if first.trim() != "GIMP Palette" {
            return Err("not a GIMP palette (missing 'GIMP Palette' header)".to_string());
        }
        let mut name = String::new();
        let mut seen_name = false;
        let mut seen_columns = false;
        let mut colors: Vec<u32> = Vec::new();
        let mut seen_color = false;
        for (idx, raw) in lines {
            let line_no = idx + 1;
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if !seen_color {
                if let Some(rest) = line.strip_prefix("Name:") {
                    if seen_name {
                        return Err(format!("line {line_no}: duplicate Name header"));
                    }
                    seen_name = true;
                    name = sanitize_palette_name(rest.trim());
                    continue;
                }
                if let Some(rest) = line.strip_prefix("Columns:") {
                    if seen_columns {
                        return Err(format!("line {line_no}: duplicate Columns header"));
                    }
                    seen_columns = true;
                    // Columns is a count other tools lay out
                    // by; a non-numeric/zero value is corrupt,
                    // not a header to wave through.
                    // Canonical spelling only: `+8`/`08` are
                    // not counts any editor writes (proof 14).
                    match rest
                        .trim()
                        .parse::<u32>()
                        .ok()
                        .filter(|_| is_canonical_unsigned(rest.trim()))
                    {
                        Some(n) if (1..=1024).contains(&n) => {}
                        _ => {
                            return Err(format!(
                                "line {line_no}: Columns is not a count in 1..=1024"
                            ))
                        }
                    }
                    continue;
                }
                // Unknown header (e.g. from another editor):
                // a `Key: value` line whose key is not numeric.
                if let Some((key, _)) = line.split_once(':') {
                    // A case/space variant of a known header
                    // is not an unknown header: swallowing
                    // `name:`/`Columns :` imported the palette
                    // with the default name / unvalidated
                    // columns and bypassed duplicate checks
                    // (proof round 11).
                    if key.trim().eq_ignore_ascii_case("name")
                        || key.trim().eq_ignore_ascii_case("columns")
                    {
                        return Err(format!(
                            "line {line_no}: header {key:?} is not the canonical spelling"
                        ));
                    }
                    if !key.trim().is_empty()
                        && key
                            .trim()
                            .chars()
                            .all(|c| c.is_ascii_alphabetic() || c == ' ')
                    {
                        continue;
                    }
                }
            }
            // Colour line: three integer channels, then an
            // optional free-text name (ignored).
            let mut parts = line.split_whitespace();
            let mut chan = [0u32; 3];
            for slot in &mut chan {
                let tok = parts
                    .next()
                    .ok_or_else(|| format!("line {line_no}: expected 'R G B'"))?;
                // Canonical unsigned spelling: `+255` and
                // `0255` are silently-repaired variants no
                // editor emits (proof round 14).
                if !is_canonical_unsigned(tok) {
                    return Err(format!("line {line_no}: '{tok}' is not a channel value"));
                }
                let v: i64 = tok
                    .parse()
                    .map_err(|_| format!("line {line_no}: '{tok}' is not a channel value"))?;
                if !(0..=255).contains(&v) {
                    return Err(format!("line {line_no}: channel {v} out of range 0..=255"));
                }
                *slot = v as u32;
            }
            // Trailing free-text name, but not a second,
            // contradictory specification: a `#RRGGBB`
            // token must agree with the triple and a
            // purely numeric token is a would-be fourth
            // channel, not a name (proof round 11).
            for tok in parts {
                // Any hex-looking token is a second colour
                // specification, not a name: only the exact
                // agreeing #RRGGBB spelling is tolerated
                // (proof round 13: #F00 / #FF0000FF posed as
                // names while contradicting the triple).
                if tok.len() > 1
                    && tok.starts_with('#')
                    && tok[1..].chars().all(|c| c.is_ascii_hexdigit())
                {
                    let agrees = tok.len() == 7
                        && u32::from_str_radix(&tok[1..], 16).unwrap_or(0)
                            == (chan[0] << 16) | (chan[1] << 8) | chan[2];
                    if !agrees {
                        return Err(format!(
                            "line {line_no}: hex {tok:?} contradicts the RGB triple"
                        ));
                    }
                } else if is_numeric_token(tok) {
                    // Floats, exponents, signed and overflowing
                    // integers are would-be fourth channels too,
                    // not names (proof round 13).
                    return Err(format!(
                        "line {line_no}: unexpected numeric token {tok:?} after RGB triple"
                    ));
                }
            }
            seen_color = true;
            if colors.len() >= MAX_PALETTE_COLORS {
                return Err(format!("too many colours (max {MAX_PALETTE_COLORS})"));
            }
            colors.push(0xff00_0000 | (chan[0] << 16) | (chan[1] << 8) | chan[2]);
        }
        if colors.is_empty() {
            return Err("palette contains no colours".to_string());
        }
        Ok(Palette { name, colors })
    }
}

/// A token that reads as a number (integer, float,
/// exponent, signed, or overflowing) rather than a name.
fn is_numeric_token(tok: &str) -> bool {
    let mut chars = tok.chars();
    match chars.next() {
        Some(c) if c.is_ascii_digit() || matches!(c, '+' | '-' | '.') => {}
        _ => return false,
    }
    tok.chars().any(|c| c.is_ascii_digit())
        && tok
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '+' | '-' | '.' | 'e' | 'E'))
}

/// Strip control characters/newlines and cap length, so a
/// name can sit on one header line.
pub fn sanitize_palette_name(name: &str) -> String {
    name.chars()
        .filter(|c| !c.is_control() && !is_invisible_name_char(*c))
        .take(MAX_PALETTE_NAME_CHARS)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Redmean colour distance (a cheap perceptual approximation
/// of Lab distance), alpha ignored. 0 = identical RGB.
pub fn color_distance(a: u32, b: u32) -> u32 {
    // Alpha-0 stored RGB is invisible: it must not make
    // two transparent pixels "far apart" or a transparent
    // pixel match its hidden colour. Canonicalise like
    // `opaque_swatch` (transparent = black swatch).
    let (a, b) = (opaque_swatch(a), opaque_swatch(b));
    let (ar, ag, ab) = (
        ((a >> 16) & 0xff) as i32,
        ((a >> 8) & 0xff) as i32,
        (a & 0xff) as i32,
    );
    let (br, bg, bb) = (
        ((b >> 16) & 0xff) as i32,
        ((b >> 8) & 0xff) as i32,
        (b & 0xff) as i32,
    );
    let rmean = (ar + br) / 2;
    let (dr, dg, db) = (ar - br, ag - bg, ab - bb);
    (((512 + rmean) * dr * dr) / 256 + 4 * dg * dg + ((767 - rmean) * db * db) / 256) as u32
}

/// Parse a hex colour: `#RGB`, `#RRGGBB` or `#AARRGGBB`,
/// `#` optional, surrounding whitespace ignored. Anything
/// else (wrong length, non-hex, embedded junk) is `None`.
pub fn parse_hex_color(text: &str) -> Option<u32> {
    let t = text.trim().strip_prefix('#').unwrap_or(text.trim());
    if !t.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    match t.len() {
        3 => {
            let v = u32::from_str_radix(t, 16).ok()?;
            let (r, g, b) = ((v >> 8) & 0xf, (v >> 4) & 0xf, v & 0xf);
            Some(0xff00_0000 | (r * 17 << 16) | (g * 17 << 8) | (b * 17))
        }
        6 => Some(0xff00_0000 | u32::from_str_radix(t, 16).ok()?),
        // An alpha-0 colour canonicalises: its RGB is
        // invisible and must not round-trip as a colour.
        8 => u32::from_str_radix(t, 16)
            .ok()
            .map(|c| if c >> 24 == 0 { 0 } else { c }),
        _ => None,
    }
}

/// Format as `#RRGGBB` (alpha dropped; use
/// [`format_hex_color_argb`] to keep it).
pub fn format_hex_color(color: u32) -> String {
    // Alpha-0: the stored RGB is not a colour to name.
    let rgb = if color >> 24 == 0 {
        0
    } else {
        color & 0x00ff_ffff
    };
    format!("#{rgb:06X}")
}

/// Format as `#AARRGGBB`.
pub fn format_hex_color_argb(color: u32) -> String {
    let color = if color >> 24 == 0 { 0 } else { color };
    format!("#{color:08X}")
}

/// RGB (0..255) to HSL: hue 0..360, saturation/lightness
/// 0..1. The complement of the existing HSV conversion:
/// HSL lightness is the mid-point of the channel range,
/// which is what colour-picker sliders usually expose.
pub fn rgb_to_hsl(r: u32, g: u32, b: u32) -> (f32, f32, f32) {
    let (r, g, b) = (
        r.min(255) as f32 / 255.0,
        g.min(255) as f32 / 255.0,
        b.min(255) as f32 / 255.0,
    );
    let max = r.max(g).max(b);
    let min = r.min(g).min(b);
    let d = max - min;
    let lightness = (max + min) / 2.0;
    let hue = if d < f32::EPSILON {
        0.0
    } else if max == r {
        60.0 * (((g - b) / d) % 6.0)
    } else if max == g {
        60.0 * ((b - r) / d + 2.0)
    } else {
        60.0 * ((r - g) / d + 4.0)
    };
    let hue = if hue < 0.0 { hue + 360.0 } else { hue };
    let sat = if d < f32::EPSILON {
        0.0
    } else {
        d / (1.0 - (2.0 * lightness - 1.0).abs()).max(f32::EPSILON)
    };
    (hue, sat.clamp(0.0, 1.0), lightness)
}

/// HSL (hue degrees, saturation/lightness 0..1) to opaque
/// ARGB. Non-finite inputs sanitise like `hsv_to_argb`.
pub fn hsl_to_argb(hue: f32, sat: f32, lightness: f32) -> u32 {
    let hue = if hue.is_finite() { hue } else { 0.0 };
    let h = hue.rem_euclid(360.0) / 60.0;
    let sat = clamp_or(sat, 0.0, 1.0, 0.0);
    let lightness = clamp_or(lightness, 0.0, 1.0, 0.0);
    let c = (1.0 - (2.0 * lightness - 1.0).abs()) * sat;
    let x = c * (1.0 - (h % 2.0 - 1.0).abs());
    let m = lightness - c / 2.0;
    let (r, g, b) = match h as i32 {
        0 => (c, x, 0.0),
        1 => (x, c, 0.0),
        2 => (0.0, c, x),
        3 => (0.0, x, c),
        4 => (x, 0.0, c),
        _ => (c, 0.0, x),
    };
    let chan = |v: f32| ((v + m) * 255.0).round().clamp(0.0, 255.0) as u32;
    0xff00_0000 | (chan(r) << 16) | (chan(g) << 8) | chan(b)
}

/// Extract up to `max_colors` (clamped 1..=256) representative
/// colours from a canvas by median-cut quantization over
/// pixels at least half opaque. Deterministic: ties break by
/// channel order, and oversized canvases are stride-sampled.
/// A canvas with no such pixels yields an empty palette.
pub fn extract_palette(canvas: &Canvas, max_colors: usize) -> Palette {
    // Out-of-range counts yield an empty palette, never a
    // clamped extraction (proof20).
    if !(1..=256).contains(&max_colors) {
        return Palette::new("Extracted", Vec::new());
    }
    if !canvas.is_consistent() {
        // Declared geometry disagrees with the buffer (or a
        // side is past the canvas cap): sampling the orphan
        // pixels would invent a palette for a canvas that
        // does not exist (proof round 14).
        return Palette::new("Extracted", Vec::new());
    }
    let total = canvas.pixels.len();
    let stride = (total / MAX_EXTRACT_SAMPLES).max(1);
    let mut samples: Vec<[u8; 3]> = Vec::new();
    let mut i = 0;
    while i < total {
        let px = canvas.pixels[i];
        if (px >> 24) & 0xff >= 128 {
            samples.push([
                ((px >> 16) & 0xff) as u8,
                ((px >> 8) & 0xff) as u8,
                (px & 0xff) as u8,
            ]);
        }
        i += stride;
    }
    if samples.is_empty() {
        return Palette::new("Extracted", Vec::new());
    }
    // Median-cut: repeatedly split the box with the widest
    // channel range at its median along that channel.
    let mut boxes: Vec<Vec<[u8; 3]>> = vec![samples];
    while boxes.len() < max_colors {
        let mut best: Option<(usize, usize, u8)> = None; // (box, channel, range)
        for (bi, b) in boxes.iter().enumerate() {
            if b.len() < 2 {
                continue;
            }
            for ch in 0..3 {
                let lo = b.iter().map(|p| p[ch]).min().unwrap_or(0);
                let hi = b.iter().map(|p| p[ch]).max().unwrap_or(0);
                let range = hi - lo;
                if range > 0 && best.is_none_or(|(_, _, r)| range > r) {
                    best = Some((bi, ch, range));
                }
            }
        }
        let Some((bi, ch, _)) = best else { break };
        let mut b = boxes.remove(bi);
        b.sort_by_key(|p| p[ch]);
        let mid = b.len() / 2;
        let upper = b.split_off(mid);
        boxes.push(b);
        boxes.push(upper);
    }
    let mut colors: Vec<u32> = boxes
        .iter()
        .filter(|b| !b.is_empty())
        .map(|b| {
            let n = b.len() as u64;
            let chan =
                |ch: usize| ((b.iter().map(|p| p[ch] as u64).sum::<u64>() + n / 2) / n) as u32;
            0xff00_0000 | (chan(0) << 16) | (chan(1) << 8) | chan(2)
        })
        .collect();
    // Stable, de-duplicated output (two boxes can average to
    // the same colour on near-flat images).
    colors.sort_unstable();
    colors.dedup();
    Palette::new("Extracted", colors)
}

impl Canvas {
    /// Reduce every pixel to its nearest palette colour,
    /// preserving each pixel's alpha; fully transparent
    /// pixels are canonicalised to `0` (their stored RGB
    /// is not a colour and must not survive quantizing).
    /// With `dither`,
    /// Floyd–Steinberg error diffusion spreads the
    /// quantization error to neighbours (in RGB; error is
    /// not diffused into or out of transparent pixels), so
    /// gradients keep their tone instead of banding into
    /// flat stripes. Returns pixels whose RGB changed. An
    /// empty palette changes nothing.
    pub fn quantize_to_palette(&mut self, palette: &Palette, dither: bool) -> usize {
        if palette.colors.is_empty() || self.width == 0 || self.height == 0 {
            return 0;
        }
        if self.width > MAX_CANVAS_DIM || self.height > MAX_CANVAS_DIM {
            return 0;
        }
        let (w, h) = (self.width as i32, self.height as i32);
        if self.pixels.len() as u64 != w as u64 * h as u64 {
            return 0;
        }
        // Work budget (proof round 8): pixels x colours
        // compared (nearest caps at MAX_PALETTE_COLORS).
        // Refuse whole and unmutated past the budget.
        let compared = palette.colors.len().min(MAX_PALETTE_COLORS) as u64;
        if (self.pixels.len() as u64).saturating_mul(compared) > MAX_QUANTIZE_WORK {
            return 0;
        }
        // Per-pixel RGB error carried from neighbours;
        // only allocated when dithering actually uses it
        // (it was 12 bytes/pixel even for a plain pass).
        let mut err: Vec<[f32; 3]> = if dither {
            vec![[0f32; 3]; self.pixels.len()]
        } else {
            Vec::new()
        };
        let mut changed = 0;
        for y in 0..h {
            for x in 0..w {
                let i = (y * w + x) as usize;
                let px = self.pixels[i];
                let a = (px >> 24) & 0xff;
                if a == 0 {
                    if px != 0 {
                        self.pixels[i] = 0;
                        changed += 1;
                    }
                    continue;
                }
                let mut rgb = [0f32; 3];
                for (ch, shift) in [16u32, 8, 0].iter().enumerate() {
                    rgb[ch] = ((px >> shift) & 0xff) as f32 + if dither { err[i][ch] } else { 0.0 };
                }
                let probe = 0xff00_0000
                    | ((rgb[0].clamp(0.0, 255.0).round() as u32) << 16)
                    | ((rgb[1].clamp(0.0, 255.0).round() as u32) << 8)
                    | (rgb[2].clamp(0.0, 255.0).round() as u32);
                let Some(nearest) = palette.nearest(probe) else {
                    return changed;
                };
                let out = (a << 24) | (nearest & 0x00ff_ffff);
                if out != px {
                    changed += 1;
                }
                self.pixels[i] = out;
                if dither {
                    let mut residual = [0f32; 3];
                    for (ch, shift) in [16u32, 8, 0].iter().enumerate() {
                        residual[ch] = rgb[ch] - ((nearest >> shift) & 0xff) as f32;
                    }
                    // Floyd-Steinberg weights.
                    for (dx, dy, weight) in [
                        (1, 0, 7.0 / 16.0),
                        (-1, 1, 3.0 / 16.0),
                        (0, 1, 5.0 / 16.0),
                        (1, 1, 1.0 / 16.0),
                    ] {
                        let (nx, ny) = (x + dx, y + dy);
                        if nx < 0 || ny < 0 || nx >= w || ny >= h {
                            continue;
                        }
                        let ni = (ny * w + nx) as usize;
                        // Alpha is preserved for visited
                        // pixels and untouched for unvisited
                        // ones, so this skips exactly the
                        // genuinely transparent neighbours.
                        if (self.pixels[ni] >> 24) & 0xff == 0 {
                            continue;
                        }
                        for ch in 0..3 {
                            err[ni][ch] += residual[ch] * weight;
                        }
                    }
                }
            }
        }
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BLACK: u32 = 0xff00_0000;
    const WHITE: u32 = 0xffff_ffff;
    const RED: u32 = 0xffff_0000;

    #[test]
    fn gpl_round_trip_and_headers() {
        let p = Palette::new("My Palette", vec![BLACK, WHITE, RED, 0xff12_3456]);
        let text = p.to_gpl();
        assert!(text.starts_with("GIMP Palette\nName: My Palette\n"));
        let back = Palette::from_gpl(&text).unwrap();
        assert_eq!(back, p);
        // Foreign file: comments, named colours, extra header.
        let foreign = "GIMP Palette\nName: Foreign\nColumns: 4\nCreator: someone\n#\n255 0 0\tRed\n  0 255   0 Green\n0 0 255\n";
        let f = Palette::from_gpl(foreign).unwrap();
        assert_eq!(f.name, "Foreign");
        assert_eq!(f.colors, vec![RED, 0xff00_ff00, 0xff00_00ff]);
        // CRLF line endings.
        assert!(Palette::from_gpl("GIMP Palette\r\nName: X\r\n1 2 3\r\n").is_ok());
    }

    #[test]
    fn gpl_hostile_inputs_refused() {
        assert!(Palette::from_gpl("").is_err());
        assert!(Palette::from_gpl("255 0 0\n").is_err(), "no header");
        assert!(
            Palette::from_gpl("GIMP Palette\nName: X\n").is_err(),
            "no colours"
        );
        assert!(Palette::from_gpl("GIMP Palette\n256 0 0\n").is_err());
        assert!(Palette::from_gpl("GIMP Palette\n-1 0 0\n").is_err());
        assert!(Palette::from_gpl("GIMP Palette\nred green blue\n").is_err());
        assert!(Palette::from_gpl("GIMP Palette\n1 2\n").is_err());
        let err = Palette::from_gpl("GIMP Palette\n1 2 3\n999 0 0\n").unwrap_err();
        assert!(err.contains("line 3"), "{err}");
        // Oversized input and colour flood are capped.
        let big = format!("GIMP Palette\n{}", "1 2 3\n".repeat(200_000));
        assert!(Palette::from_gpl(&big).is_err());
        let flood = format!("GIMP Palette\n{}", "1 2 3\n".repeat(MAX_PALETTE_COLORS + 1));
        assert!(Palette::from_gpl(&flood).is_err());
        // A name cannot inject lines into an export.
        let evil = Palette::new("x\n255 0 0", vec![BLACK]);
        let exported = evil.to_gpl();
        assert_eq!(Palette::from_gpl(&exported).unwrap().colors.len(), 1);
    }

    #[test]
    fn hex_and_hsl() {
        assert_eq!(parse_hex_color("#f00"), Some(RED));
        assert_eq!(parse_hex_color("ff0000"), Some(RED));
        assert_eq!(parse_hex_color(" #12Ab34 "), Some(0xff12_ab34));
        assert_eq!(parse_hex_color("#80ff0000"), Some(0x80ff_0000));
        for bad in [
            "",
            "#",
            "#ff",
            "#ffff",
            "#gggggg",
            "#ff0000 junk",
            "0xff0000",
            "#ff-000",
        ] {
            assert_eq!(parse_hex_color(bad), None, "{bad}");
        }
        assert_eq!(format_hex_color(RED), "#FF0000");
        assert_eq!(format_hex_color_argb(0x80ff_0000), "#80FF0000");
        assert_eq!(
            parse_hex_color(&format_hex_color(0xff12_3456)),
            Some(0xff12_3456)
        );

        let (h, s, l) = rgb_to_hsl(255, 0, 0);
        assert!((h - 0.0).abs() < 0.01 && (s - 1.0).abs() < 0.01 && (l - 0.5).abs() < 0.01);
        let (_, s, l) = rgb_to_hsl(128, 128, 128);
        assert!(s.abs() < 0.01 && (l - 0.502).abs() < 0.01);
        for color in [RED, 0xff12_3456, 0xff00_8080, WHITE, BLACK] {
            let (h, s, l) = rgb_to_hsl((color >> 16) & 0xff, (color >> 8) & 0xff, color & 0xff);
            assert_eq!(hsl_to_argb(h, s, l), color, "round trip {color:08x}");
        }
        // Non-finite / out-of-range sanitise, never panic.
        let _ = hsl_to_argb(f32::NAN, f32::INFINITY, -3.0);
        assert_eq!(hsl_to_argb(720.0, 1.0, 0.5), RED);
    }

    #[test]
    fn extract_and_quantize() {
        // Half red, half blue: extraction finds both.
        let mut c = Canvas::new(20, 10, RED);
        c.rect_shape(10, 0, 19, 9, 1.0, 0xff00_00ff, true);
        let p = extract_palette(&c, 4);
        assert!(p.colors.contains(&RED), "{:?}", p.colors);
        assert!(p.colors.contains(&0xff00_00ff));
        // Transparent canvas extracts nothing; stored RGB in
        // transparent pixels is not sampled.
        let t = Canvas::new(4, 4, 0x00ff_0000);
        assert!(extract_palette(&t, 8).colors.is_empty());
        // Gradient extracts a spread, capped and deduped.
        let mut g = Canvas::new(64, 4, BLACK);
        for x in 0..64 {
            let v = (x * 255 / 63) as u32;
            for y in 0..4 {
                g.pixels[(y * 64 + x) as usize] = 0xff00_0000 | (v << 16) | (v << 8) | v;
            }
        }
        let gp = extract_palette(&g, 8);
        assert!(gp.colors.len() >= 6 && gp.colors.len() <= 8);

        // Quantize without dither: nearest wins, alpha kept.
        let bw = Palette::new("BW", vec![BLACK, WHITE]);
        let mut q = Canvas::new(3, 1, 0xff40_4040);
        q.pixels[1] = 0x80c0_c0c0;
        q.pixels[2] = 0x00ff_0000;
        let changed = q.quantize_to_palette(&bw, false);
        assert_eq!(q.pixels[0], BLACK);
        assert_eq!(q.pixels[1], 0x80ff_ffff, "alpha preserved");
        assert_eq!(q.pixels[2], 0, "transparent canonicalised");
        assert_eq!(changed, 3);
        // Empty palette is a no-op.
        let mut q2 = Canvas::new(2, 2, RED);
        assert_eq!(q2.quantize_to_palette(&Palette::new("e", vec![]), true), 0);
        assert!(q2.pixels.iter().all(|&px| px == RED));

        // Dithering a mid-grey to black/white mixes both
        // (tone preserved) instead of one flat colour.
        let mut grey = Canvas::new(32, 32, 0xff80_8080);
        grey.quantize_to_palette(&bw, true);
        let whites = grey.pixels.iter().filter(|&&px| px == WHITE).count();
        assert!(whites > 300 && whites < 724, "whites {whites} of 1024");
        assert!(grey.pixels.iter().all(|&px| px == BLACK || px == WHITE));
        // Nearest / distance sanity.
        assert_eq!(bw.nearest(0xff10_1010), Some(BLACK));
        assert_eq!(color_distance(RED, RED), 0);
        assert!(color_distance(RED, 0xfffe_0101) < color_distance(RED, 0xff00_00ff));
    }
}
