//! SVG interchange subset (Paint Leap-7).
//!
//! Paint had Bézier/arrow shapes and path geometry
//! (`studio`/`pro_tools`) but no way to exchange vector
//! artwork with other tools. This module is a deliberately
//! small, dependency-free SVG subset:
//!
//! - **Import** ([`parse_svg`]): `<svg>` with `width`/
//!   `height`/`viewBox`, and `path` (M/L/H/V/C/S/Q/T/Z,
//!   absolute + relative, implicit repeats), `rect`
//!   (incl. rounded), `circle`, `ellipse`, `line`,
//!   `polyline`, `polygon` elements with `fill`, `stroke`,
//!   `stroke-width`, `opacity`, `fill-opacity`,
//!   `stroke-opacity` presentation attributes. Curves are
//!   flattened to polylines at parse time. Everything else
//!   (script, foreignObject, use, image, text, transforms,
//!   gradients...) is *skipped and counted*, never executed
//!   or fetched: no external references are resolved, ever.
//! - **Rasterise** ([`rasterize_svg`]): even-odd scanline
//!   fill + stroke stamping onto a [`Canvas`], scaled from
//!   viewBox to the target size.
//! - **Export** ([`export_svg`]): shapes back out as SVG
//!   text with XML-escaped title, hex colours, and
//!   `fill-rule="evenodd"`; [`canvas_to_svg`] embeds a
//!   raster canvas as run-length `<rect>` rows (exact,
//!   if verbose) for small artwork / icons.
//!
//! Hostile-input rules: input capped at
//! [`MAX_SVG_BYTES`], element/point counts capped, numbers
//! must be finite and bounded (no `1e999`, no NaN), path
//! data length capped, entity references are not expanded
//! (only the five XML builtins + numeric refs in the
//! title), and attribute parsing never allocates beyond
//! the caps. Malformed input is `Err`, skipped elements
//! are counted in [`SvgDocument::skipped_elements`].

use crate::canonical::is_invisible_name_char;
use crate::canvas::{blend_over, Canvas};
use crate::imaging::is_consistent_canvas;
use crate::palette::parse_hex_color;

/// Largest SVG input accepted.
pub const MAX_SVG_BYTES: usize = 4 * 1024 * 1024;
/// Most shapes retained from one document.
pub const MAX_SVG_SHAPES: usize = 4096;
/// Most points in one flattened shape.
pub const MAX_SVG_POINTS: usize = 65_536;
/// Most points across the whole document.
pub const MAX_SVG_TOTAL_POINTS: usize = 1_048_576;
/// Coordinate magnitude cap (viewBox units).
pub const MAX_SVG_COORD: f32 = 1_000_000.0;
/// Flattening segments per curve (adaptive subdivision is
/// bounded by this and by the point caps).
const CURVE_SEGMENTS: usize = 24;

/// One flattened vector shape: a polyline (closed when
/// `closed`) plus paint attributes. `fill`/`stroke` are
/// ARGB; `None` means `fill="none"` / no stroke.
#[derive(Clone, Debug, PartialEq)]
pub struct SvgShape {
    /// One or more subpath contours. Multi-contour shapes
    /// (a path with several `M` subpaths) fill even-odd
    /// across contours, so donut holes stay unfilled.
    pub contours: Vec<Vec<(f32, f32)>>,
    pub closed: bool,
    pub fill: Option<u32>,
    pub stroke: Option<u32>,
    pub stroke_width: f32,
}

impl SvgShape {
    /// Total points across all contours.
    pub fn point_count(&self) -> usize {
        self.contours.iter().map(Vec::len).sum()
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct SvgDocument {
    /// viewBox (min_x, min_y, width, height); falls back to
    /// width/height attributes, then 100x100.
    pub view_box: (f32, f32, f32, f32),
    pub shapes: Vec<SvgShape>,
    /// Elements outside the supported subset (script,
    /// text, use, g transforms are flattened through, ...).
    pub skipped_elements: usize,
    /// `<title>` text when present (sanitised, capped).
    pub title: Option<String>,
}

fn finite_coord(v: f32) -> Option<f32> {
    if v.is_finite() && v.abs() <= MAX_SVG_COORD {
        Some(v)
    } else {
        None
    }
}

/// Parse an SVG number: optional sign, digits, fraction,
/// exponent. Rejects inf/NaN spellings and huge magnitudes.
fn parse_number(text: &str) -> Option<f32> {
    let t = text.trim();
    if t.is_empty() || t.len() > 32 {
        return None;
    }
    // Reject non-numeric spellings Rust would accept.
    if !t
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, '.' | '-' | '+' | 'e' | 'E'))
    {
        return None;
    }
    let v: f32 = t.parse().ok()?;
    finite_coord(v)
}

/// Length with optional unit suffix (px/pt/pc/mm/cm/in/%).
/// Percentages and unknown units are refused (no layout
/// context to resolve them against); physical units convert
/// at 96dpi, the CSS reference pixel.
fn parse_length(text: &str) -> Option<f32> {
    let t = text.trim();
    let (num, scale) = if let Some(s) = t.strip_suffix("px") {
        (s, 1.0)
    } else if let Some(s) = t.strip_suffix("pt") {
        (s, 96.0 / 72.0)
    } else if let Some(s) = t.strip_suffix("pc") {
        (s, 16.0)
    } else if let Some(s) = t.strip_suffix("mm") {
        (s, 96.0 / 25.4)
    } else if let Some(s) = t.strip_suffix("cm") {
        (s, 96.0 / 2.54)
    } else if let Some(s) = t.strip_suffix("in") {
        (s, 96.0)
    } else {
        (t, 1.0)
    };
    finite_coord(parse_number(num)? * scale)
}

/// CSS colour: `#rgb`, `#rrggbb`, `#rrggbbaa`, `rgb(r,g,b)`,
/// `rgba(...)`, a small named-colour table, `none`,
/// `transparent`. Returns `Some(None)` for none/transparent
/// paint, `None` for unparseable (caller treats as absent).
fn parse_paint(text: &str) -> Option<Option<u32>> {
    let t = text.trim().to_ascii_lowercase();
    if t == "none" || t == "transparent" {
        return Some(None);
    }
    if let Some(hex) = t.strip_prefix('#') {
        return match hex.len() {
            3 => {
                let v = u32::from_str_radix(hex, 16).ok()?;
                let (r, g, b) = ((v >> 8) & 0xf, (v >> 4) & 0xf, v & 0xf);
                Some(Some(
                    0xff00_0000 | ((r * 17) << 16) | ((g * 17) << 8) | (b * 17),
                ))
            }
            6 => parse_hex_color(&t).map(Some),
            8 => {
                let v = u32::from_str_radix(hex, 16).ok()?;
                // #rrggbbaa -> ARGB.
                Some(Some((v << 24) | (v >> 8)))
            }
            _ => None,
        };
    }
    if let Some(inner) = t
        .strip_prefix("rgb(")
        .and_then(|s| s.strip_suffix(')'))
        .or_else(|| t.strip_prefix("rgba(").and_then(|s| s.strip_suffix(')')))
    {
        let parts: Vec<&str> = inner.split(',').collect();
        if parts.len() != 3 && parts.len() != 4 {
            return None;
        }
        let mut rgb = [0u32; 3];
        for (i, part) in parts[..3].iter().enumerate() {
            let p = part.trim();
            rgb[i] = if let Some(pct) = p.strip_suffix('%') {
                let v = parse_number(pct)?;
                (v.clamp(0.0, 100.0) * 255.0 / 100.0).round() as u32
            } else {
                parse_number(p)?.clamp(0.0, 255.0).round() as u32
            };
        }
        let alpha = if parts.len() == 4 {
            (parse_opacity(parts[3])?.clamp(0.0, 1.0) * 255.0).round() as u32
        } else {
            255
        };
        return Some(Some(
            (alpha << 24) | (rgb[0] << 16) | (rgb[1] << 8) | rgb[2],
        ));
    }
    let named = match t.as_str() {
        "black" => 0xff00_0000,
        "white" => 0xffff_ffff,
        "red" => 0xffff_0000,
        "green" => 0xff00_8000,
        "lime" => 0xff00_ff00,
        "blue" => 0xff00_00ff,
        "yellow" => 0xffff_ff00,
        "cyan" | "aqua" => 0xff00_ffff,
        "magenta" | "fuchsia" => 0xffff_00ff,
        "gray" | "grey" => 0xff80_8080,
        "silver" => 0xffc0_c0c0,
        "maroon" => 0xff80_0000,
        "olive" => 0xff80_8000,
        "purple" => 0xff80_0080,
        "teal" => 0xff00_8080,
        "navy" => 0xff00_0080,
        "orange" => 0xffff_a500,
        "pink" => 0xffff_c0cb,
        "brown" => 0xffa5_2a2a,
        _ => return None,
    };
    Some(Some(named))
}

fn apply_opacity(color: u32, opacity: f32) -> u32 {
    let a = ((color >> 24) as f32 * opacity.clamp(0.0, 1.0)).round() as u32;
    if a == 0 {
        0 // canonical transparent: no hidden RGB
    } else {
        (a << 24) | (color & 0x00ff_ffff)
    }
}

/// Opacity value: plain number or CSS percentage (`50%`).
fn parse_opacity(text: &str) -> Option<f32> {
    let t = text.trim();
    if let Some(pct) = t.strip_suffix('%') {
        parse_number(pct).map(|v| v / 100.0)
    } else {
        parse_number(t)
    }
}

/// Decode one XML entity body. Outer `None`: not an entity
/// we decode (stays literal). `Some(None)`: a numeric
/// reference to a control/format character — consumed and
/// dropped, so `&#x13430;` cannot smuggle an invisible
/// character in, nor leak back as literal entity text.
/// `Some(Some(c))`: the decoded character.
fn decode_entity(entity: &str) -> Option<Option<char>> {
    let ch = match entity {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        _ => entity
            .strip_prefix('#')
            .and_then(|n| {
                if let Some(hex) = n.strip_prefix('x') {
                    // XML allows only lowercase `&#x...;`:
                    // `&#X72;` is not a character reference
                    // (proof round 13).
                    if hex.is_empty() || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
                        return None;
                    }
                    u32::from_str_radix(hex, 16).ok()
                } else {
                    if n.is_empty() || !n.chars().all(|c| c.is_ascii_digit()) {
                        return None;
                    }
                    n.parse::<u32>().ok()
                }
            })
            .and_then(char::from_u32)?,
    };
    if ch.is_control() || is_invisible_name_char(ch) {
        Some(None)
    } else {
        Some(Some(ch))
    }
}

/// Decode XML entities in an attribute value (`&#114;ed`
/// is `red`). Proof round 13: a bare `&`, an unknown
/// entity, an uppercase `&#X..;`, or a reference to a
/// control/format character is a well-formedness error,
/// not text to drop or leave literal while drawing the
/// rest (`fill="r&#0;ed"` used to become red).
fn unescape_attr(value: &str) -> Result<String, String> {
    if !value.contains('&') {
        return Ok(value.to_string());
    }
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        let tail = &rest[at + 1..];
        let Some(semi) = tail.find(';').filter(|&semi| semi <= 12) else {
            return Err("SVG attribute contains a bare '&'".into());
        };
        match decode_entity(&tail[..semi]) {
            Some(Some(ch)) => out.push(ch),
            _ => {
                return Err(format!(
                    "SVG attribute contains an invalid entity '&{};'",
                    &tail[..semi]
                ))
            }
        }
        rest = &tail[semi + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Extract attributes from a tag body (`name="value"` /
/// `name='value'` / bare). Caps refuse rather than
/// truncate (proof round 7): silently dropping the 65th
/// attribute let `transform`/`display` smuggle past the
/// shape checks, and truncating an over-cap value cut
/// path data into different art that still parsed `Ok`.
/// Duplicate names are an XML error, not first-wins.
fn parse_attributes(body: &str) -> Result<Vec<(String, String)>, String> {
    // Strict XML attribute grammar (proof round 13):
    // quoted values only, whitespace between attributes,
    // no bare/junk attributes. The lenient reader drew
    // `fill=red`, `width="10"height="10"`, and
    // `fill"red"` as if they were well-formed art.
    let bytes = body.as_bytes();
    let mut out: Vec<(String, String)> = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let ws_start = i;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if !out.is_empty() && i == ws_start {
            return Err("SVG attributes must be whitespace-separated".into());
        }
        if out.len() >= 64 {
            return Err("SVG element exceeds the 64-attribute cap".into());
        }
        let name_start = i;
        while i < bytes.len()
            && (bytes[i].is_ascii_alphanumeric()
                || matches!(bytes[i], b'_' | b'-' | b'.' | b':')
                || bytes[i] >= 0x80)
        {
            i += 1;
        }
        if name_start == i
            || !(bytes[name_start].is_ascii_alphabetic()
                || matches!(bytes[name_start], b'_' | b':')
                || bytes[name_start] >= 0x80)
        {
            return Err("SVG attribute name is malformed".into());
        }
        // XML names are case-sensitive (proof round 10):
        // `FILL` is not `fill`, `viewbox` is not `viewBox`.
        let name = body[name_start..i].to_string();
        if name.len() > 64 {
            return Err("SVG attribute name exceeds the size cap".into());
        }
        if out.iter().any(|(n, _)| *n == name) {
            return Err(format!("SVG element repeats attribute {name:?}"));
        }
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            return Err(format!("SVG attribute {name:?} has no quoted value"));
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || (bytes[i] != b'"' && bytes[i] != b'\'') {
            return Err(format!("SVG attribute {name:?} value is not quoted"));
        }
        let quote = bytes[i];
        i += 1;
        let start = i;
        while i < bytes.len() && bytes[i] != quote {
            if bytes[i] == b'<' {
                return Err("SVG attribute value contains '<'".into());
            }
            i += 1;
        }
        if i >= bytes.len() {
            return Err("unterminated SVG attribute value".into());
        }
        if i - start > 262_144 {
            return Err("SVG attribute value exceeds the size cap".into());
        }
        let value = unescape_attr(&body[start..i])?;
        i += 1;
        out.push((name, value));
    }
    Ok(out)
}

fn attr<'a>(attrs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

/// Presentation attributes shared by every shape element.
/// `style="fill:...;stroke:..."` overrides attributes, per
/// CSS cascade (only fill/stroke/opacity keys are read).
/// `None` when a present paint/opacity/width value is
/// unparseable (proof round 7): `fill="url(#grad)"` used
/// to become opaque black and `opacity="banana"` full
/// opacity — wrong art reported as success. The caller
/// skips and counts the shape instead.
fn shape_paint(attrs: &[(String, String)]) -> Option<(Option<u32>, Option<u32>, f32)> {
    // Present-but-unparseable numeric attribute -> None.
    fn num_attr(
        attrs: &[(String, String)],
        name: &str,
        parse: fn(&str) -> Option<f32>,
    ) -> Option<Option<f32>> {
        match attr(attrs, name) {
            None => Some(None),
            Some(v) => parse(v).map(Some),
        }
    }
    let mut fill_s = attr(attrs, "fill").map(str::to_string);
    let mut stroke_s = attr(attrs, "stroke").map(str::to_string);
    let mut opacity = num_attr(attrs, "opacity", parse_opacity)?.unwrap_or(1.0);
    let mut fill_opacity = num_attr(attrs, "fill-opacity", parse_opacity)?.unwrap_or(1.0);
    let mut stroke_opacity = num_attr(attrs, "stroke-opacity", parse_opacity)?.unwrap_or(1.0);
    let mut stroke_width = num_attr(attrs, "stroke-width", parse_length)?.unwrap_or(1.0);
    if let Some(style) = attr(attrs, "style") {
        let style = css_strip_comments(&css_unescape(style));
        let decls: Vec<&str> = style.split(';').collect();
        if decls.len() > 32 {
            // Truncating the declaration list could drop a
            // later fill/display and draw wrong art.
            return None;
        }
        for decl in decls {
            if let Some((k, v)) = decl.split_once(':') {
                let v = css_decl_value(v);
                let v = v.as_str();
                match k.trim().to_ascii_lowercase().as_str() {
                    "fill" => fill_s = Some(v.to_string()),
                    "stroke" => stroke_s = Some(v.to_string()),
                    "opacity" => opacity = parse_opacity(v)?,
                    "fill-opacity" => fill_opacity = parse_opacity(v)?,
                    "stroke-opacity" => stroke_opacity = parse_opacity(v)?,
                    "stroke-width" => stroke_width = parse_length(v)?,
                    _ => {}
                }
            }
        }
    }
    let fill = match fill_s.as_deref() {
        // SVG default fill is black.
        None => Some(0xff00_0000),
        Some(s) => parse_paint(s)?,
    }
    .map(|c| apply_opacity(c, opacity * fill_opacity));
    let stroke = match stroke_s.as_deref() {
        None => None,
        Some(s) => parse_paint(s)?,
    }
    .map(|c| apply_opacity(c, opacity * stroke_opacity));
    if !stroke_width.is_finite() || stroke_width < 0.0 {
        return None;
    }
    Some((fill, stroke, stroke_width.clamp(0.0, 10_000.0)))
}

fn push_point(points: &mut Vec<(f32, f32)>, p: (f32, f32)) -> Result<(), String> {
    if points.len() >= MAX_SVG_POINTS {
        return Err(format!("SVG shape exceeds {MAX_SVG_POINTS} points"));
    }
    if finite_coord(p.0).is_none() || finite_coord(p.1).is_none() {
        return Err("SVG coordinate is not finite/bounded".into());
    }
    // Skip exact duplicates (curve endpoints repeat).
    if points.last() != Some(&p) {
        points.push(p);
    }
    Ok(())
}

fn flatten_cubic(
    points: &mut Vec<(f32, f32)>,
    p0: (f32, f32),
    p1: (f32, f32),
    p2: (f32, f32),
    p3: (f32, f32),
) -> Result<(), String> {
    for i in 1..=CURVE_SEGMENTS {
        let t = i as f32 / CURVE_SEGMENTS as f32;
        let u = 1.0 - t;
        let x =
            u * u * u * p0.0 + 3.0 * u * u * t * p1.0 + 3.0 * u * t * t * p2.0 + t * t * t * p3.0;
        let y =
            u * u * u * p0.1 + 3.0 * u * u * t * p1.1 + 3.0 * u * t * t * p2.1 + t * t * t * p3.1;
        push_point(points, (x, y))?;
    }
    Ok(())
}

fn flatten_quad(
    points: &mut Vec<(f32, f32)>,
    p0: (f32, f32),
    p1: (f32, f32),
    p2: (f32, f32),
) -> Result<(), String> {
    for i in 1..=CURVE_SEGMENTS {
        let t = i as f32 / CURVE_SEGMENTS as f32;
        let u = 1.0 - t;
        push_point(
            points,
            (
                u * u * p0.0 + 2.0 * u * t * p1.0 + t * t * p2.0,
                u * u * p0.1 + 2.0 * u * t * p1.1 + t * t * p2.1,
            ),
        )?;
    }
    Ok(())
}

/// Tokenise path data into commands and numbers. SVG number
/// grammar allows `M10-20`, `.5.5`, `1e2-3` adjacency.
fn tokenize_path(data: &str) -> Result<Vec<PathToken>, String> {
    #[derive(Debug)]
    enum Tok {
        Cmd(u8),
        Num(f32),
    }
    use Tok as PathTokenInner;
    let bytes = data.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let c = bytes[i];
        if c.is_ascii_whitespace() || c == b',' {
            i += 1;
            continue;
        }
        if c.is_ascii_alphabetic() {
            out.push(PathTokenInner::Cmd(c));
            i += 1;
            continue;
        }
        let start = i;
        if c == b'-' || c == b'+' {
            i += 1;
        }
        let mut seen_dot = false;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
            if bytes[i] == b'.' {
                if seen_dot {
                    break;
                }
                seen_dot = true;
            }
            i += 1;
        }
        if i < bytes.len() && (bytes[i] == b'e' || bytes[i] == b'E') {
            let mut j = i + 1;
            if j < bytes.len() && (bytes[j] == b'-' || bytes[j] == b'+') {
                j += 1;
            }
            if j < bytes.len() && bytes[j].is_ascii_digit() {
                i = j;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
            }
        }
        if start == i {
            return Err(format!("unexpected character {:?} in path data", c as char));
        }
        let v = parse_number(&data[start..i])
            .ok_or_else(|| format!("bad number in path data: {}", &data[start..i]))?;
        out.push(PathTokenInner::Num(v));
        if out.len() > MAX_SVG_POINTS * 4 {
            return Err("SVG path data is too large".into());
        }
    }
    // Convert to the public-ish token type.
    Ok(out
        .into_iter()
        .map(|t| match t {
            PathTokenInner::Cmd(c) => PathToken::Cmd(c),
            PathTokenInner::Num(v) => PathToken::Num(v),
        })
        .collect())
}

enum PathToken {
    Cmd(u8),
    Num(f32),
}

/// Parse one `d` attribute into one shape per subpath.
/// Arc (`A`) segments are refused with a clear error
/// (flattening arcs honestly needs endpoint-to-centre
/// conversion; silently approximating would be worse).
fn parse_path_data(
    data: &str,
    paint: (Option<u32>, Option<u32>, f32),
) -> Result<Vec<SvgShape>, String> {
    if data.len() > 256 * 1024 {
        return Err("SVG path data exceeds the size cap".into());
    }
    let tokens = tokenize_path(data)?;
    let mut contours: Vec<Vec<(f32, f32)>> = Vec::new();
    let mut points: Vec<(f32, f32)> = Vec::new();
    let mut closed = false;
    let mut any_closed = false;
    let mut cur = (0f32, 0f32);
    let mut start = (0f32, 0f32);
    let mut prev_cubic_ctrl: Option<(f32, f32)> = None;
    let mut prev_quad_ctrl: Option<(f32, f32)> = None;
    let mut cmd: Option<u8> = None;
    let mut i = 0usize;

    let finish = |points: &mut Vec<(f32, f32)>,
                  closed: &mut bool,
                  contours: &mut Vec<Vec<(f32, f32)>>,
                  any_closed: &mut bool| {
        if points.len() >= 2 {
            contours.push(std::mem::take(points));
            *any_closed = *any_closed || *closed;
        } else {
            points.clear();
        }
        *closed = false;
    };

    // Pull the next `n` numbers or fail.
    macro_rules! nums {
        ($n:expr) => {{
            let mut vals = [0f32; 6];
            for slot in vals.iter_mut().take($n) {
                match tokens.get(i) {
                    Some(PathToken::Num(v)) => {
                        *slot = *v;
                        i += 1;
                    }
                    _ => return Err("SVG path command is missing arguments".into()),
                }
            }
            vals
        }};
    }

    while i < tokens.len() {
        if let PathToken::Cmd(c) = tokens[i] {
            cmd = Some(c);
            i += 1;
            if c == b'Z' || c == b'z' {
                closed = true;
                cur = start;
                finish(&mut points, &mut closed, &mut contours, &mut any_closed);
                cmd = None;
                prev_cubic_ctrl = None;
                prev_quad_ctrl = None;
                continue;
            }
        }
        let Some(c) = cmd else {
            return Err("SVG path data must start with a command".into());
        };
        let rel = c.is_ascii_lowercase();
        let base = if rel { cur } else { (0.0, 0.0) };
        match c.to_ascii_uppercase() {
            b'M' => {
                let v = nums!(2);
                finish(&mut points, &mut closed, &mut contours, &mut any_closed);
                cur = (base.0 + v[0], base.1 + v[1]);
                start = cur;
                push_point(&mut points, cur)?;
                // Subsequent pairs are implicit lineto.
                cmd = Some(if rel { b'l' } else { b'L' });
                prev_cubic_ctrl = None;
                prev_quad_ctrl = None;
            }
            b'L' => {
                let v = nums!(2);
                cur = (base.0 + v[0], base.1 + v[1]);
                push_point(&mut points, cur)?;
                prev_cubic_ctrl = None;
                prev_quad_ctrl = None;
            }
            b'H' => {
                let v = nums!(1);
                cur = (base.0 + v[0], cur.1);
                push_point(&mut points, cur)?;
                prev_cubic_ctrl = None;
                prev_quad_ctrl = None;
            }
            b'V' => {
                let v = nums!(1);
                cur = (cur.0, base.1 + v[0]);
                push_point(&mut points, cur)?;
                prev_cubic_ctrl = None;
                prev_quad_ctrl = None;
            }
            b'C' => {
                let v = nums!(6);
                let p1 = (base.0 + v[0], base.1 + v[1]);
                let p2 = (base.0 + v[2], base.1 + v[3]);
                let p3 = (base.0 + v[4], base.1 + v[5]);
                flatten_cubic(&mut points, cur, p1, p2, p3)?;
                prev_cubic_ctrl = Some(p2);
                prev_quad_ctrl = None;
                cur = p3;
            }
            b'S' => {
                let v = nums!(4);
                let p1 = match prev_cubic_ctrl {
                    Some(pc) => (2.0 * cur.0 - pc.0, 2.0 * cur.1 - pc.1),
                    None => cur,
                };
                let p2 = (base.0 + v[0], base.1 + v[1]);
                let p3 = (base.0 + v[2], base.1 + v[3]);
                flatten_cubic(&mut points, cur, p1, p2, p3)?;
                prev_cubic_ctrl = Some(p2);
                prev_quad_ctrl = None;
                cur = p3;
            }
            b'Q' => {
                let v = nums!(4);
                let p1 = (base.0 + v[0], base.1 + v[1]);
                let p2 = (base.0 + v[2], base.1 + v[3]);
                flatten_quad(&mut points, cur, p1, p2)?;
                prev_quad_ctrl = Some(p1);
                prev_cubic_ctrl = None;
                cur = p2;
            }
            b'T' => {
                let v = nums!(2);
                let p1 = match prev_quad_ctrl {
                    Some(pc) => (2.0 * cur.0 - pc.0, 2.0 * cur.1 - pc.1),
                    None => cur,
                };
                let p2 = (base.0 + v[0], base.1 + v[1]);
                flatten_quad(&mut points, cur, p1, p2)?;
                prev_quad_ctrl = Some(p1);
                prev_cubic_ctrl = None;
                cur = p2;
            }
            b'A' => return Err("SVG arc (A) path segments are not supported".into()),
            other => return Err(format!("unsupported SVG path command {:?}", other as char)),
        }
    }
    finish(&mut points, &mut closed, &mut contours, &mut any_closed);
    if contours.is_empty() {
        return Ok(Vec::new());
    }
    Ok(vec![SvgShape {
        contours,
        closed: any_closed,
        fill: paint.0,
        stroke: paint.1,
        stroke_width: paint.2,
    }])
}

fn ellipse_points(cx: f32, cy: f32, rx: f32, ry: f32) -> Result<Vec<(f32, f32)>, String> {
    if rx < 0.0 || ry < 0.0 {
        return Err("SVG ellipse radius is negative".into());
    }
    let mut points = Vec::with_capacity(64);
    for i in 0..64 {
        let a = i as f32 / 64.0 * std::f32::consts::TAU;
        push_point(&mut points, (cx + rx * a.cos(), cy + ry * a.sin()))?;
    }
    Ok(points)
}

fn shape_from_element(
    name: &str,
    attrs: &[(String, String)],
) -> Result<Option<Vec<SvgShape>>, String> {
    let Some(paint) = shape_paint(attrs) else {
        return Ok(None);
    };
    // A present geometry attribute that does not parse
    // (`width="50%"`, `width="banana"`) must not silently
    // become the default: the shape is skipped instead.
    for key in [
        "x", "y", "width", "height", "rx", "ry", "cx", "cy", "r", "x1", "y1", "x2", "y2",
    ] {
        if let Some(v) = attr(attrs, key) {
            if parse_length(v).is_none() {
                return Ok(None);
            }
        }
    }
    let num = |key: &str, default: f32| -> f32 {
        attr(attrs, key).and_then(parse_length).unwrap_or(default)
    };
    let one = |points: Vec<(f32, f32)>, closed: bool| {
        Ok(Some(vec![SvgShape {
            contours: vec![points],
            closed,
            fill: paint.0,
            stroke: paint.1,
            stroke_width: paint.2,
        }]))
    };
    match name {
        "rect" => {
            let (x, y) = (num("x", 0.0), num("y", 0.0));
            let (w, h) = (num("width", 0.0), num("height", 0.0));
            if w < 0.0 || h < 0.0 {
                return Err("SVG rect has a negative size".into());
            }
            if w == 0.0 || h == 0.0 {
                return Ok(None);
            }
            let rx = num("rx", num("ry", 0.0)).clamp(0.0, w / 2.0);
            let ry = num("ry", num("rx", 0.0)).clamp(0.0, h / 2.0);
            if rx <= 0.0 || ry <= 0.0 {
                let mut pts = Vec::new();
                for p in [(x, y), (x + w, y), (x + w, y + h), (x, y + h)] {
                    push_point(&mut pts, p)?;
                }
                one(pts, true)
            } else {
                // Rounded corners: quarter-ellipse arcs.
                let mut pts = Vec::new();
                let corners = [
                    (x + w - rx, y + ry, -90.0f32),
                    (x + w - rx, y + h - ry, 0.0),
                    (x + rx, y + h - ry, 90.0),
                    (x + rx, y + ry, 180.0),
                ];
                for (cx, cy, start_deg) in corners {
                    for i in 0..=8 {
                        let a = (start_deg + i as f32 * 11.25).to_radians();
                        push_point(&mut pts, (cx + rx * a.cos(), cy + ry * a.sin()))?;
                    }
                }
                one(pts, true)
            }
        }
        "circle" => {
            let r = num("r", 0.0);
            if r == 0.0 {
                return Ok(None);
            }
            one(ellipse_points(num("cx", 0.0), num("cy", 0.0), r, r)?, true)
        }
        "ellipse" if num("rx", 0.0) == 0.0 || num("ry", 0.0) == 0.0 => Ok(None),
        "ellipse" => one(
            ellipse_points(
                num("cx", 0.0),
                num("cy", 0.0),
                num("rx", 0.0),
                num("ry", 0.0),
            )?,
            true,
        ),
        "line" => {
            let mut pts = Vec::new();
            push_point(&mut pts, (num("x1", 0.0), num("y1", 0.0)))?;
            push_point(&mut pts, (num("x2", 0.0), num("y2", 0.0)))?;
            one(pts, false)
        }
        "polyline" | "polygon" => {
            let Some(raw) = attr(attrs, "points") else {
                return Ok(None);
            };
            if raw.len() > 256 * 1024 {
                return Err("SVG points attribute exceeds the size cap".into());
            }
            let tokens = tokenize_path(raw)?;
            let mut vals = Vec::new();
            for t in tokens {
                match t {
                    PathToken::Num(v) => vals.push(v),
                    PathToken::Cmd(_) => return Err("SVG points contains a command letter".into()),
                }
            }
            if vals.len() % 2 != 0 {
                return Err("SVG points has an odd coordinate count".into());
            }
            let mut pts = Vec::new();
            for pair in vals.chunks_exact(2) {
                push_point(&mut pts, (pair[0], pair[1]))?;
            }
            one(pts, name == "polygon")
        }
        "path" => {
            let Some(d) = attr(attrs, "d") else {
                return Ok(None);
            };
            Ok(Some(parse_path_data(d, paint)?))
        }
        _ => Ok(None),
    }
}

fn unescape_xml(text: &str) -> String {
    let mut out = String::with_capacity(text.len().min(512));
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if out.chars().count() >= 256 {
            break;
        }
        if c != '&' {
            if !c.is_control() && !is_invisible_name_char(c) {
                out.push(c);
            }
            continue;
        }
        let rest: String = chars.clone().take(12).collect();
        let Some(semi) = rest.find(';') else {
            out.push('&');
            continue;
        };
        let entity = &rest[..semi];
        match decode_entity(entity) {
            Some(ch) => {
                if let Some(ch) = ch {
                    out.push(ch);
                }
                for _ in 0..=semi {
                    chars.next();
                }
            }
            None => out.push('&'),
        }
    }
    out.trim().to_string()
}

/// Elements whose subtrees a real renderer never draws
/// directly (definitions, clipping, masks, paint servers,
/// metadata). Shapes inside them are not art.
const NON_RENDERED: &[&str] = &[
    "clipPath",
    "mask",
    "pattern",
    "symbol",
    "marker",
    "defs",
    "metadata",
    "desc",
    "filter",
    "linearGradient",
    "radialGradient",
    "color-profile",
    "cursor",
    "view",
    "use",
    "text",
    "image",
];

/// Does this element carry presentation that makes drawing
/// its subtree as-is wrong (transform, hidden, or a
/// rendering attribute this subset does not implement:
/// clip-path/mask/filter, an explicit fill-rule other
/// than the rasteriser's even-odd, or a
/// dash pattern — drawing those shapes unclipped/
/// unmasked/undashed is wrong art, proof round 12)?
/// Decode CSS escapes (`\6e one` is `none`, `\:` is
/// `:`) so escaped presentation cannot smuggle past the
/// suppression checks (proof round 13).
fn css_unescape(style: &str) -> String {
    let mut out = String::with_capacity(style.len());
    let mut chars = style.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        let mut hex = String::new();
        while hex.len() < 6 {
            match chars.peek() {
                Some(h) if h.is_ascii_hexdigit() => {
                    hex.push(*h);
                    chars.next();
                }
                _ => break,
            }
        }
        if !hex.is_empty() {
            // One whitespace after a hex escape is eaten.
            if chars.peek().is_some_and(|c| c.is_ascii_whitespace()) {
                chars.next();
            }
            if let Some(ch) = u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
                out.push(ch);
            }
        } else if let Some(escaped) = chars.next() {
            out.push(escaped);
        }
    }
    out
}

/// A style declaration value with CSS comments removed and
/// a trailing `!important` (any case, whitespace/comments
/// between `!` and `important`) stripped, so exact-match
/// comparisons see the value the cascade applies:
/// `display:none !important` hides exactly like
/// `display:none` (Glint cross-review of #922).
fn css_strip_comments(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    let mut rest = v;
    while let Some(start) = rest.find("/*") {
        out.push_str(&rest[..start]);
        match rest[start + 2..].find("*/") {
            Some(end) => rest = &rest[start + 2 + end + 2..],
            // Unterminated comment consumes the rest.
            None => {
                rest = "";
                break;
            }
        }
    }
    out.push_str(rest);
    out
}

fn css_decl_value(v: &str) -> String {
    let out = css_strip_comments(v);
    let trimmed = out.trim();
    if let Some(tail) = trimmed
        .len()
        .checked_sub("important".len())
        .and_then(|at| trimmed.get(at..))
        .filter(|tail| tail.eq_ignore_ascii_case("important"))
    {
        let head = trimmed[..trimmed.len() - tail.len()].trim_end();
        if let Some(head) = head.strip_suffix('!') {
            return head.trim().to_string();
        }
    }
    trimmed.to_string()
}

fn presentation_suppresses(attrs: &[(String, String)], container: bool) -> bool {
    // A class can be styled by a <style> sheet or an
    // external sheet this subset does not evaluate:
    // drawing the element unstyled is wrong art.
    if attr(attrs, "class").is_some() {
        return true;
    }
    let active = |name: &str, noop: &str| {
        attr(attrs, name).is_some_and(|v| !v.trim().eq_ignore_ascii_case(noop))
    };
    if active("clip-path", "none")
        || active("mask", "none")
        || active("filter", "none")
        || active("fill-rule", "evenodd")
        || active("stroke-dasharray", "none")
    {
        return true;
    }
    // Group/root opacity composites the whole subtree:
    // opacity 0 is invisible, and partial group opacity
    // is not per-shape opacity. Either way drawing the
    // children at full strength is wrong art. A shape's
    // own opacity is handled by shape_paint.
    if container {
        if let Some(v) = attr(attrs, "opacity") {
            match parse_opacity(v) {
                Some(o) if o == 1.0 => {}
                _ => return true,
            }
        }
    }
    if let Some(style) = attr(attrs, "style") {
        let style = css_strip_comments(&css_unescape(style));
        for decl in style.split(';') {
            if let Some((k, v)) = decl.split_once(':') {
                let v = css_decl_value(v);
                let v = v.as_str();
                let suppresses = match k.trim().to_ascii_lowercase().as_str() {
                    "clip-path" | "mask" | "filter" | "stroke-dasharray" => {
                        !v.eq_ignore_ascii_case("none")
                    }
                    "fill-rule" => !v.eq_ignore_ascii_case("evenodd"),
                    // CSS transforms and geometry properties
                    // move/resize the element; this subset
                    // implements neither.
                    "transform" | "translate" | "rotate" | "scale" | "x" | "y" | "width"
                    | "height" | "rx" | "ry" | "cx" | "cy" | "r" => true,
                    "display" => v.eq_ignore_ascii_case("none"),
                    "visibility" => {
                        v.eq_ignore_ascii_case("hidden") || v.eq_ignore_ascii_case("collapse")
                    }
                    "opacity" if container => match parse_opacity(v) {
                        Some(o) => o != 1.0,
                        None => true,
                    },
                    _ => false,
                };
                if suppresses {
                    return true;
                }
            }
        }
    }
    attr(attrs, "transform").is_some()
        || attr(attrs, "display").is_some_and(|v| v.trim().eq_ignore_ascii_case("none"))
        || attr(attrs, "visibility").is_some_and(|v| {
            let v = v.trim();
            v.eq_ignore_ascii_case("hidden") || v.eq_ignore_ascii_case("collapse")
        })
}

/// Parse the supported SVG subset. Containers (`<g>`,
/// `<a>`, ...) are descended into (their own paint
/// attributes are *not* inherited — a documented limit);
/// a shape or container carrying `transform`/hidden
/// presentation is skipped with its subtree, because
/// drawing it untransformed/visible would be wrong art.
/// An element stack tracks rendered vs non-rendered
/// context (proof round 7): clipPath/mask/pattern/symbol/
/// marker content, hidden groups however spelled, nested
/// `<svg>`, and shapes outside the single root are never
/// drawn, and a second root is refused instead of
/// reinterpreting the first root's shapes.
pub fn parse_svg(text: &str) -> Result<SvgDocument, String> {
    if text.len() > MAX_SVG_BYTES {
        return Err(format!("SVG input exceeds {MAX_SVG_BYTES} bytes"));
    }
    // Strip BOM / XML prolog / comments / doctype without
    // ever expanding entities or fetching externals.
    let mut doc = SvgDocument {
        view_box: (0.0, 0.0, 100.0, 100.0),
        shapes: Vec::new(),
        skipped_elements: 0,
        title: None,
    };
    let mut total_points = 0usize;
    let mut rest = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut seen_svg = false;
    let mut root_closed = false;
    let mut width_attr: Option<f32> = None;
    let mut height_attr: Option<f32> = None;
    let mut seen_view_box = false;
    // (name, suppressed, switch-child-seen) per open
    // element. `suppress_depth` counts frames that
    // suppress their subtree (only the outermost counts).
    let mut stack: Vec<(String, bool, bool)> = Vec::new();
    let mut suppress_depth = 0usize;
    let in_root =
        |stack: &Vec<(String, bool, bool)>| stack.first().is_some_and(|(n, _, _)| n == "svg");
    loop {
        let Some(open) = rest.find('<') else { break };
        // Non-whitespace text outside the root is not
        // well-formed XML (`</svg>junk` parsed Ok before,
        // proof round 13).
        if stack.is_empty() && !rest[..open].trim().is_empty() {
            return Err("SVG has text outside the root element".into());
        }
        rest = &rest[open..];
        if rest.starts_with("<!--") {
            let Some(end) = rest.find("-->") else {
                return Err("unterminated SVG comment".into());
            };
            rest = &rest[end + 3..];
            continue;
        }
        if rest.starts_with("<?") || rest.starts_with("<!") {
            let Some(end) = rest.find('>') else {
                return Err("unterminated SVG prolog/doctype".into());
            };
            rest = &rest[end + 1..];
            continue;
        }
        let Some(close) = rest.find('>') else {
            return Err("unterminated SVG tag".into());
        };
        let tag = &rest[1..close];
        let after = &rest[close + 1..];
        if let Some(name) = tag.strip_prefix('/') {
            // Well-formed XML only (proof round 10): a
            // closer must match the innermost open element
            // exactly. Pop-to-matching and ignoring
            // unmatched closers reinterpreted malformed
            // markup as different art.
            let name = name.trim_ascii();
            match stack.pop() {
                Some((open, suppressed, _)) if open == name => {
                    if suppressed {
                        suppress_depth -= 1;
                    }
                    if stack.is_empty() && seen_svg {
                        root_closed = true;
                    }
                }
                _ => return Err(format!("SVG closing tag </{name}> does not match")),
            }
            rest = after;
            continue;
        }
        let self_closing = tag.ends_with('/');
        // Exactly one trailing slash: `<rect//>` is not
        // a self-closing rect.
        let body = if self_closing {
            &tag[..tag.len() - 1]
        } else {
            tag
        };
        let name_end = body
            .find(|c: char| c.is_ascii_whitespace())
            .unwrap_or(body.len());
        // Exact element name: `<RECT>` is an unknown
        // element in XML SVG, not a rect.
        let name = body[..name_end].to_string();
        if name.is_empty()
            || !name
                .chars()
                .next()
                .is_some_and(|c| c.is_alphabetic() || matches!(c, '_' | ':'))
            || !name
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
        {
            return Err(format!("SVG element name {name:?} is malformed"));
        }
        let attrs = parse_attributes(&body[name_end..])?;
        // <switch> renders only its first element child;
        // later alternatives are skipped and counted
        // (proof round 13: both alternatives were drawn).
        let mut switch_suppress = false;
        if let Some(parent) = stack.last_mut() {
            if parent.0 == "switch" {
                if parent.2 {
                    switch_suppress = true;
                } else {
                    parent.2 = true;
                }
            }
        }
        let rendered = in_root(&stack) && suppress_depth == 0 && !switch_suppress;
        // Push a frame for a non-self-closing element.
        // `suppress` marks this element as a suppressor;
        // nested suppressors inside a suppressed subtree do
        // not double-count.
        macro_rules! push_frame {
            ($suppress:expr) => {
                if !self_closing {
                    let suppress = $suppress && suppress_depth == 0;
                    if suppress {
                        suppress_depth += 1;
                    }
                    if stack.len() >= 512 {
                        return Err("SVG element nesting exceeds the cap".into());
                    }
                    stack.push((name.clone(), suppress, false));
                }
            };
        }
        match name.as_str() {
            "svg" if stack.is_empty() => {
                if root_closed || seen_svg {
                    return Err("SVG has more than one root element".into());
                }
                seen_svg = true;
                // A present-but-invalid root size is an
                // error, not a silent 100x100 canvas
                // (proof round 13). A percentage size is
                // legitimate but unresolved here, so it
                // falls back to the viewBox/default.
                let root_size = |key: &str| -> Result<Option<f32>, String> {
                    match attr(&attrs, key) {
                        None => Ok(None),
                        Some(v) => {
                            let v = v.trim();
                            if let Some(pct) = v.strip_suffix('%') {
                                return match parse_number(pct) {
                                    Some(n) if n > 0.0 => Ok(None),
                                    _ => Err(format!("SVG root {key} is invalid")),
                                };
                            }
                            match parse_length(v) {
                                Some(n) if n > 0.0 => Ok(Some(n)),
                                _ => Err(format!("SVG root {key} is invalid")),
                            }
                        }
                    }
                };
                width_attr = root_size("width")?;
                height_attr = root_size("height")?;
                if let Some(vb) = attr(&attrs, "viewBox") {
                    // Four numbers, not numbers fished out
                    // of command letters (`M0 0 10 10`,
                    // `0 0 10 10garbage`).
                    let tokens = tokenize_path(vb)?;
                    let mut vals: Vec<f32> = Vec::new();
                    for t in &tokens {
                        match t {
                            PathToken::Num(v) => vals.push(*v),
                            PathToken::Cmd(_) => {
                                return Err(
                                    "SVG viewBox must be four numbers with positive size".into()
                                )
                            }
                        }
                    }
                    if vals.len() == 4 && vals[2] > 0.0 && vals[3] > 0.0 {
                        seen_view_box = true;
                        doc.view_box = (vals[0], vals[1], vals[2], vals[3]);
                    } else {
                        return Err("SVG viewBox must be four numbers with positive size".into());
                    }
                }
                if self_closing {
                    root_closed = true;
                } else {
                    // A hidden/transformed root suppresses
                    // its whole subtree, like any container.
                    let suppress = presentation_suppresses(&attrs, true);
                    if suppress {
                        suppress_depth += 1;
                    }
                    stack.push((name.clone(), suppress, false));
                }
                rest = after;
            }
            "svg" => {
                // Nested <svg> establishes its own viewport;
                // drawing its shapes under the outer viewBox
                // is wrong art. Skip the subtree.
                doc.skipped_elements += 1;
                push_frame!(true);
                rest = after;
            }
            "title" if rendered => {
                if self_closing {
                    rest = after;
                } else {
                    let end = after.find('<').unwrap_or(after.len());
                    let title = unescape_xml(&after[..end]);
                    // First title wins; a second must not
                    // silently replace the document title.
                    if !title.is_empty() && doc.title.is_none() {
                        doc.title = Some(title);
                    }
                    push_frame!(true);
                    rest = &after[end..];
                }
            }
            "script" | "style" | "foreignObject" => {
                // Content is not shapes: markup-looking text
                // inside script/style must not be drawn.
                doc.skipped_elements += 1;
                if self_closing {
                    rest = after;
                } else {
                    let close = format!("</{name}>");
                    match after.find(&close) {
                        Some(end) => rest = &after[end + close.len()..],
                        None => return Err(format!("unterminated SVG {name}")),
                    }
                }
            }
            "rect" | "circle" | "ellipse" | "line" | "polyline" | "polygon" | "path" => {
                if !rendered || presentation_suppresses(&attrs, false) {
                    doc.skipped_elements += 1;
                    push_frame!(true);
                    rest = after;
                    continue;
                }
                match shape_from_element(&name, &attrs)? {
                    Some(shapes) => {
                        let before = doc.shapes.len();
                        for shape in shapes {
                            total_points += shape.point_count();
                            if total_points > MAX_SVG_TOTAL_POINTS {
                                return Err("SVG document exceeds the total point cap".into());
                            }
                            if doc.shapes.len() >= MAX_SVG_SHAPES {
                                return Err(format!("SVG exceeds {MAX_SVG_SHAPES} shapes"));
                            }
                            if shape.point_count() >= 2 {
                                doc.shapes.push(shape);
                            }
                        }
                        if doc.shapes.len() == before {
                            // Degenerate geometry draws
                            // nothing: count it, never
                            // report it as rendered art.
                            doc.skipped_elements += 1;
                        }
                    }
                    // Unparseable paint/geometry: skipped and
                    // counted, never drawn as default art.
                    None => doc.skipped_elements += 1,
                }
                push_frame!(true);
                rest = after;
            }
            _ => {
                // Containers and unknown elements: descend
                // unless non-rendered or carrying
                // transform/hidden presentation. Unknown
                // elements are counted as skipped either way
                // (their own rendering is unsupported), but
                // a plain <g>/<a>/<switch> is a supported
                // container and not counted.
                let container = matches!(name.as_str(), "g" | "a" | "switch");
                if !container {
                    doc.skipped_elements += 1;
                }
                let suppress = NON_RENDERED.contains(&name.as_str())
                    || presentation_suppresses(&attrs, true)
                    || switch_suppress
                    || !in_root(&stack);
                if suppress && container {
                    doc.skipped_elements += 1;
                }
                push_frame!(suppress);
                rest = after;
            }
        }
    }
    if !stack.is_empty() {
        return Err("SVG markup is not well-formed (unclosed elements)".into());
    }
    if !rest.trim().is_empty() {
        return Err("SVG has text outside the root element".into());
    }
    if !seen_svg {
        return Err("no <svg> element found".into());
    }
    if !seen_view_box {
        if let (Some(w), Some(h)) = (width_attr, height_attr) {
            if w > 0.0 && h > 0.0 {
                doc.view_box = (0.0, 0.0, w, h);
            }
        }
    }
    Ok(doc)
}

/// Rasterise onto a fresh `width`x`height` canvas over
/// `background`: even-odd scanline fill for closed shapes,
/// distance-based stroke stamping along segments. Stroke
/// width scales with the viewBox transform (mean axis).
pub fn rasterize_svg(
    doc: &SvgDocument,
    width: u32,
    height: u32,
    background: u32,
) -> Result<Canvas, String> {
    if width == 0
        || height == 0
        || width > crate::canvas::MAX_CANVAS_DIM
        || height > crate::canvas::MAX_CANVAS_DIM
    {
        return Err("raster size is outside the canvas cap".into());
    }
    if (width as u64) * (height as u64) > crate::codecs::MAX_CODEC_PIXELS {
        return Err("raster size exceeds the pixel cap".into());
    }
    let (vx, vy, vw, vh) = doc.view_box;
    if !(vw > 0.0 && vh > 0.0 && vw.is_finite() && vh.is_finite()) {
        return Err("SVG viewBox is degenerate".into());
    }
    // Hand-built documents get the same caps as parsed
    // ones: fill is O(height x points) and stroke stamps
    // per segment, so uncapped shapes are a quadratic DoS.
    if doc.shapes.len() > MAX_SVG_SHAPES
        || doc.shapes.iter().map(|sh| sh.point_count()).sum::<usize>() > MAX_SVG_TOTAL_POINTS
        || doc
            .shapes
            .iter()
            .any(|sh| sh.point_count() > MAX_SVG_POINTS)
    {
        return Err("SVG document exceeds the shape/point caps".into());
    }
    if !vx.is_finite() || !vy.is_finite() {
        return Err("SVG viewBox origin is not finite".into());
    }
    // Hand-built documents get the parser's coordinate cap
    // too: past it the scale factors overflow and shapes
    // paint through saturated casts (proof round 14).
    if vx.abs() > MAX_SVG_COORD
        || vy.abs() > MAX_SVG_COORD
        || vw > MAX_SVG_COORD
        || vh > MAX_SVG_COORD
        || doc
            .shapes
            .iter()
            .flat_map(|sh| sh.contours.iter().flatten())
            .any(|&(x, y)| x.abs() > MAX_SVG_COORD || y.abs() > MAX_SVG_COORD)
    {
        return Err("SVG coordinates exceed the parser cap".into());
    }
    // Hand-built shapes: non-finite points would paint
    // through saturated casts; refuse them.
    if doc
        .shapes
        .iter()
        .flat_map(|sh| sh.contours.iter().flatten())
        .any(|&(x, y)| !x.is_finite() || !y.is_finite())
    {
        return Err("SVG shape point is not finite".into());
    }
    // Work budget (proof round 7): the count caps alone
    // allowed height x total_points fill (~8.6e9 crossing
    // tests at the caps) and per-segment stroke stamps
    // whose area was uncharged. Charge fill scanlines x
    // points and stroke steps x stamp area. Proof round
    // 8: the filled span area itself was still uncharged
    // (4,096 full-canvas rects blend ~68B pixels while
    // scanlines x points charges only 67M), so charge
    // each filled shape's canvas-clipped bbox area too.
    const MAX_RASTER_WORK: u64 = 512_000_000;
    let sx0 = width as f32 / vw;
    let sy0 = height as f32 / vh;
    let mut work: u64 = 0;
    for shape in &doc.shapes {
        if shape.fill.is_some() && shape.closed {
            work = work.saturating_add(height as u64 * shape.point_count() as u64);
            let (mut min_x, mut min_y) = (f32::INFINITY, f32::INFINITY);
            let (mut max_x, mut max_y) = (f32::NEG_INFINITY, f32::NEG_INFINITY);
            for &(px, py) in shape.contours.iter().flatten() {
                let (mx, my) = ((px - vx) * sx0, (py - vy) * sy0);
                min_x = min_x.min(mx);
                max_x = max_x.max(mx);
                min_y = min_y.min(my);
                max_y = max_y.max(my);
            }
            if min_x.is_finite() {
                let x0 = (min_x.floor() as i64).max(0);
                let x1 = (max_x.ceil() as i64).min(width as i64);
                let y0 = (min_y.floor() as i64).max(0);
                let y1 = (max_y.ceil() as i64).min(height as i64);
                if x1 > x0 && y1 > y0 {
                    work = work.saturating_add(((x1 - x0) as u64).saturating_mul((y1 - y0) as u64));
                }
            }
        }
        if shape.stroke.is_some() && shape.stroke_width > 0.0 {
            let sw = if shape.stroke_width.is_finite() {
                shape.stroke_width.clamp(0.0, 10_000.0)
            } else {
                0.0
            };
            let radius = (sw * (sx0 + sy0) / 4.0).clamp(0.5, 4096.0);
            let stamp_area = ((2.0 * radius + 1.0) as u64)
                .saturating_mul((2.0 * radius + 1.0) as u64)
                .min(width as u64 * height as u64);
            for contour in &shape.contours {
                let n = contour.len();
                if n < 2 {
                    continue;
                }
                let segments = if shape.closed { n } else { n - 1 };
                for i in 0..segments {
                    let a = contour[i];
                    let b = contour[(i + 1) % n];
                    let dx = (b.0 - a.0) * sx0;
                    let dy = (b.1 - a.1) * sy0;
                    let len = (dx * dx + dy * dy).sqrt();
                    let steps = (len.ceil() as u64).clamp(1, 65_536);
                    work = work.saturating_add(steps.saturating_mul(stamp_area));
                }
            }
        }
        if work > MAX_RASTER_WORK {
            return Err("SVG rasterise work exceeds the budget".into());
        }
    }
    let sx = width as f32 / vw;
    let sy = height as f32 / vh;
    let map = |p: (f32, f32)| ((p.0 - vx) * sx, (p.1 - vy) * sy);
    let background = if background >> 24 == 0 { 0 } else { background };
    let mut canvas = Canvas::new(width, height, background);
    for shape in &doc.shapes {
        let contours: Vec<Vec<(f32, f32)>> = shape
            .contours
            .iter()
            .map(|c| c.iter().map(|&p| map(p)).collect())
            .collect();
        if let (Some(fill), true) = (shape.fill, shape.closed) {
            fill_contours_even_odd(&mut canvas, &contours, fill);
        }
        if let Some(stroke) = shape.stroke {
            let sw = if shape.stroke_width.is_finite() {
                shape.stroke_width.clamp(0.0, 10_000.0)
            } else {
                0.0
            };
            // A zero stroke width paints nothing; the 0.5
            // floor is only a hairline minimum for
            // positive widths.
            if sw <= 0.0 {
                continue;
            }
            let radius = (sw * (sx + sy) / 2.0 / 2.0).clamp(0.5, 4096.0);
            for pts in &contours {
                let n = pts.len();
                if n < 2 {
                    continue;
                }
                let segments = if shape.closed { n } else { n - 1 };
                for i in 0..segments {
                    stroke_segment(&mut canvas, pts[i], pts[(i + 1) % n], radius, stroke);
                }
            }
        }
    }
    Ok(canvas)
}

fn fill_contours_even_odd(canvas: &mut Canvas, contours: &[Vec<(f32, f32)>], color: u32) {
    let pts: Vec<(f32, f32)> = contours.iter().flatten().copied().collect();
    if pts.len() < 3 {
        return;
    }
    let min_y = pts.iter().map(|p| p.1).fold(f32::INFINITY, f32::min);
    let max_y = pts.iter().map(|p| p.1).fold(f32::NEG_INFINITY, f32::max);
    let y0 = (min_y.floor() as i32).max(0);
    let y1 = (max_y.ceil() as i32).min(canvas.height as i32 - 1);
    let mut crossings: Vec<f32> = Vec::new();
    for y in y0..=y1 {
        let scan = y as f32 + 0.5;
        crossings.clear();
        for contour in contours {
            if contour.len() < 2 {
                continue;
            }
            for i in 0..contour.len() {
                let a = contour[i];
                let b = contour[(i + 1) % contour.len()];
                if (a.1 <= scan && b.1 > scan) || (b.1 <= scan && a.1 > scan) {
                    let t = (scan - a.1) / (b.1 - a.1);
                    crossings.push(a.0 + t * (b.0 - a.0));
                }
            }
        }
        crossings.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        for pair in crossings.chunks_exact(2) {
            // Pixel centres inside the span: x+0.5 in
            // [left, right), so a 1px rect fills 1px.
            let x0 = ((pair[0] - 0.5).ceil() as i32).max(0);
            let x1 = ((pair[1] - 0.5).floor() as i32).min(canvas.width as i32 - 1);
            for x in x0..=x1 {
                let idx = (y as u32 * canvas.width + x as u32) as usize;
                canvas.pixels[idx] = blend_over(canvas.pixels[idx], color);
            }
        }
    }
}

fn stroke_segment(canvas: &mut Canvas, a: (f32, f32), b: (f32, f32), radius: f32, color: u32) {
    let len = ((b.0 - a.0).powi(2) + (b.1 - a.1).powi(2)).sqrt();
    let steps = (len.ceil() as usize).clamp(1, 65_536);
    for i in 0..=steps {
        let t = i as f32 / steps as f32;
        canvas.stamp(
            a.0 + (b.0 - a.0) * t,
            a.1 + (b.1 - a.1) * t,
            radius,
            color,
            1.0,
        );
    }
}

fn escape_xml(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars().take(256) {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c if c.is_control() || is_invisible_name_char(c) => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn paint_attr(color: Option<u32>) -> String {
    match color {
        None => "none".to_string(),
        // Fully transparent paint has no colour to export.
        Some(c) if c >> 24 == 0 => "none".to_string(),
        Some(c) => format!("#{:06x}", c & 0x00ff_ffff),
    }
}

fn opacity_attr(name: &str, color: Option<u32>) -> String {
    match color {
        Some(c) if c >> 24 != 0xff => {
            format!(" {name}=\"{:.3}\"", (c >> 24) as f32 / 255.0)
        }
        _ => String::new(),
    }
}

/// Serialise a document back to SVG text (polylines as
/// paths). Round-trips through [`parse_svg`].
pub fn export_svg(doc: &SvgDocument) -> String {
    // Hand-built documents may carry non-finite geometry;
    // exporting `NaN`/`inf` would produce text our own
    // parser (and every other) refuses. Sanitise to a
    // finite viewBox and skip non-finite shapes below.
    let finite = |v: f32, fallback: f32| if v.is_finite() { v } else { fallback };
    // Clamp into the parser's coordinate cap as well as
    // finiteness: a 1e30 viewBox exported text parse_svg
    // refuses, so the export did not round-trip (proof 14).
    let (vx, vy, vw, vh) = (
        finite(doc.view_box.0, 0.0).clamp(-MAX_SVG_COORD, MAX_SVG_COORD),
        finite(doc.view_box.1, 0.0).clamp(-MAX_SVG_COORD, MAX_SVG_COORD),
        finite(doc.view_box.2, 100.0).clamp(1.0, MAX_SVG_COORD),
        finite(doc.view_box.3, 100.0).clamp(1.0, MAX_SVG_COORD),
    );
    let mut out = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"{vx} {vy} {vw} {vh}\" width=\"{vw}\" height=\"{vh}\">\n"
    );
    if let Some(title) = &doc.title {
        out.push_str(&format!("<title>{}</title>\n", escape_xml(title)));
    }
    let mut exported_points = 0usize;
    for shape in doc.shapes.iter().take(MAX_SVG_SHAPES) {
        if shape.point_count() < 2
            || shape.point_count() > MAX_SVG_POINTS
            || exported_points + shape.point_count() > MAX_SVG_TOTAL_POINTS
            || shape.contours.iter().flatten().any(|p| {
                !p.0.is_finite()
                    || !p.1.is_finite()
                    || p.0.abs() > MAX_SVG_COORD
                    || p.1.abs() > MAX_SVG_COORD
            })
        {
            continue;
        }
        exported_points += shape.point_count();
        let mut d = String::new();
        for contour in &shape.contours {
            if contour.len() < 2 {
                continue;
            }
            d.push_str(&format!("M{} {}", contour[0].0, contour[0].1));
            for p in &contour[1..] {
                d.push_str(&format!("L{} {}", p.0, p.1));
            }
            if shape.closed {
                d.push('Z');
            }
        }
        out.push_str(&format!(
            "<path d=\"{d}\" fill=\"{}\"{} stroke=\"{}\"{} stroke-width=\"{}\" fill-rule=\"evenodd\"/>\n",
            paint_attr(shape.fill),
            opacity_attr("fill-opacity", shape.fill),
            paint_attr(shape.stroke),
            opacity_attr("stroke-opacity", shape.stroke),
            if shape.stroke_width.is_finite() {
                shape.stroke_width.clamp(0.0, 10_000.0)
            } else {
                1.0
            },
        ));
    }
    out.push_str("</svg>\n");
    out
}

/// Exact raster-to-SVG: one `<rect>` per horizontal run of
/// identical colour (transparent runs skipped). Honest but
/// verbose — capped, intended for icons/small artwork.
pub const MAX_SVG_EXPORT_PIXELS: u64 = 1_048_576;

pub fn canvas_to_svg(canvas: &Canvas, title: Option<&str>) -> Result<String, String> {
    if !is_consistent_canvas(canvas) {
        return Err("canvas dimensions do not match its pixel buffer".into());
    }
    if canvas.width as u64 * canvas.height as u64 > MAX_SVG_EXPORT_PIXELS {
        return Err(format!(
            "canvas exceeds the {MAX_SVG_EXPORT_PIXELS}-pixel SVG export cap"
        ));
    }
    let mut out = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {} {}\" width=\"{}\" height=\"{}\">\n",
        canvas.width, canvas.height, canvas.width, canvas.height
    );
    if let Some(title) = title {
        out.push_str(&format!("<title>{}</title>\n", escape_xml(title)));
    }
    for y in 0..canvas.height {
        let mut x = 0u32;
        while x < canvas.width {
            let color = canvas.pixels[(y * canvas.width + x) as usize];
            let mut run = 1u32;
            while x + run < canvas.width
                && canvas.pixels[(y * canvas.width + x + run) as usize] == color
            {
                run += 1;
            }
            if color >> 24 != 0 {
                out.push_str(&format!(
                    "<rect x=\"{x}\" y=\"{y}\" width=\"{run}\" height=\"1\" fill=\"{}\"{} />\n",
                    paint_attr(Some(color)),
                    opacity_attr("fill-opacity", Some(color)),
                ));
            }
            x += run;
        }
    }
    out.push_str("</svg>\n");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r##"<?xml version="1.0"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100" width="100" height="100">
<title>Test &amp; &lt;art&gt;</title>
<rect x="10" y="10" width="80" height="80" fill="#ff0000"/>
<circle cx="50" cy="50" r="20" fill="rgb(0,128,255)" fill-opacity="0.5"/>
<path d="M10 90 L50 60 L90 90 Z" fill="none" stroke="black" stroke-width="2"/>
<script>alert(1)</script>
<text x="0" y="0">hi</text>
</svg>"##;

    #[test]
    fn parse_and_rasterize_sample() {
        let doc = parse_svg(SAMPLE).unwrap();
        assert_eq!(doc.view_box, (0.0, 0.0, 100.0, 100.0));
        assert_eq!(doc.title.as_deref(), Some("Test & <art>"));
        assert_eq!(doc.shapes.len(), 3);
        assert_eq!(doc.skipped_elements, 2); // script + text
        assert_eq!(doc.shapes[0].fill, Some(0xffff_0000));
        // 0.5 opacity -> alpha 128.
        assert_eq!(doc.shapes[1].fill.map(|c| c >> 24), Some(128));
        assert_eq!(doc.shapes[2].fill, None);
        assert!(doc.shapes[2].closed);
        let canvas = rasterize_svg(&doc, 100, 100, 0xffff_ffff).unwrap();
        assert_eq!(canvas.get(15, 15), Some(0xffff_0000));
        assert_eq!(canvas.get(5, 5), Some(0xffff_ffff));
        // Centre: blue at 50% over red.
        let centre = canvas.get(50, 50).unwrap();
        assert!((centre >> 16) & 0xff > 100 && centre & 0xff > 100);
    }

    #[test]
    fn path_commands_relative_curves_and_implicit() {
        let doc = parse_svg(
            r##"<svg viewBox="0 0 10 10"><path d="m1 1 2 0 0 2-2 0z" fill="#00ff00"/>
            <path d="M0 0 C3 0 3 3 0 3 Q-3 0 0 0" fill="none" stroke="#000"/>
            <path d="M0 5 H9 V9 h-9 Z"/></svg>"##,
        )
        .unwrap();
        assert_eq!(doc.shapes.len(), 3);
        assert!(doc.shapes[0].closed);
        assert_eq!(doc.shapes[0].contours[0][0], (1.0, 1.0));
        assert!(doc.shapes[1].point_count() > 40); // flattened curves
        assert!(doc.shapes[2].closed);
        // Smooth cubic S reflects the previous control point.
        let smooth =
            parse_svg(r#"<svg viewBox="0 0 10 10"><path d="M0 0 C1 1 2 1 3 0 S5 -1 6 0"/></svg>"#)
                .unwrap();
        assert_eq!(smooth.shapes[0].contours[0].last(), Some(&(6.0, 0.0)));
    }

    #[test]
    fn export_round_trip_and_canvas_svg() {
        let doc = parse_svg(SAMPLE).unwrap();
        let text = export_svg(&doc);
        let back = parse_svg(&text).unwrap();
        assert_eq!(back.shapes.len(), doc.shapes.len());
        assert_eq!(back.title, doc.title);
        assert_eq!(back.shapes[0].fill, doc.shapes[0].fill);
        // Canvas -> SVG -> raster is exact for opaque art.
        let mut c = Canvas::new(4, 2, 0xffff_0000);
        c.pixels[1] = 0xff00_ff00;
        c.pixels[5] = 0x0000_0000;
        let svg = canvas_to_svg(&c, Some("a<b")).unwrap();
        assert!(svg.contains("a&lt;b"));
        let doc2 = parse_svg(&svg).unwrap();
        let back2 = rasterize_svg(&doc2, 4, 2, 0x0000_0000).unwrap();
        assert_eq!(back2.pixels, c.pixels);
    }

    #[test]
    fn hostile_svg_refused_or_skipped() {
        assert!(parse_svg("<html></html>").is_err());
        assert!(parse_svg("<svg viewBox=\"0 0 -1 10\"></svg>").is_err());
        assert!(parse_svg("<svg><path d=\"M0 0 A1 1 0 0 1 2 2\"/></svg>").is_err());
        assert!(parse_svg("<svg><path d=\"M1e999 0 L1 1\"/></svg>").is_err());
        assert!(parse_svg("<svg><path d=\"M0\"/></svg>").is_err());
        assert!(parse_svg(&format!("<svg>{}</svg>", "x".repeat(MAX_SVG_BYTES))).is_err());
        // Transform shapes are skipped, not drawn wrong.
        let doc = parse_svg(
            r#"<svg viewBox="0 0 10 10"><rect x="0" y="0" width="5" height="5" transform="rotate(45)"/></svg>"#,
        )
        .unwrap();
        assert!(doc.shapes.is_empty() && doc.skipped_elements == 1);
        // defs content is not rendered.
        let doc = parse_svg(
            r#"<svg viewBox="0 0 10 10"><defs><rect x="0" y="0" width="5" height="5"/></defs></svg>"#,
        )
        .unwrap();
        assert!(doc.shapes.is_empty());
        // Even-odd: a donut path leaves the hole unfilled.
        let doc = parse_svg(
            r##"<svg viewBox="0 0 10 10"><path d="M0 0 H10 V10 H0 Z M3 3 H7 V7 H3 Z" fill="#ff0000"/></svg>"##,
        )
        .unwrap();
        // One shape, two contours; even-odd leaves the
        // hole unfilled when rasterised.
        assert_eq!(doc.shapes.len(), 1);
        assert_eq!(doc.shapes[0].contours.len(), 2);
        let canvas = rasterize_svg(&doc, 10, 10, 0xffff_ffff).unwrap();
        assert_eq!(canvas.get(5, 5), Some(0xffff_ffff));
        assert_eq!(canvas.get(1, 1), Some(0xffff_0000));
    }

    #[test]
    fn paint_and_length_parsing() {
        assert_eq!(parse_paint("#f00"), Some(Some(0xffff_0000)));
        assert_eq!(parse_paint("#ff000080"), Some(Some(0x80ff_0000)));
        assert_eq!(parse_paint("rgba(255,0,0,0.5)"), Some(Some(0x80ff_0000)));
        assert_eq!(parse_paint("none"), Some(None));
        assert_eq!(parse_paint("url(#grad)"), None);
        assert_eq!(parse_length("1in"), Some(96.0));
        assert_eq!(parse_length("50%"), None);
        assert_eq!(parse_number("nan"), None);
        assert_eq!(parse_number("inf"), None);
    }
}
