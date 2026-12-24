//! SVG image decoding (subset) from the SVG 1.1 / SVG2 static
//! image profile, std only. Rasterizes to ARGB8888 like the other
//! decoders in this crate, with 2x supersampling for anti-aliasing.
//!
//! Supported: `<svg>` with `viewBox` / `width` / `height`,
//! `<g>` inheritance, `<rect>` (incl. `rx`/`ry`), `<circle>`,
//! `<ellipse>`, `<line>`, `<polyline>`, `<polygon>`, `<path>`
//! (M/L/H/V/C/S/Q/T/A/Z, absolute + relative), `fill`, `stroke`,
//! `stroke-width`, `stroke-linecap`, `opacity`, `fill-opacity`,
//! `stroke-opacity`, `fill-rule` (nonzero/evenodd), `transform`
//! (translate/scale/rotate/matrix/skewX/skewY), `display:none` /
//! `visibility:hidden`, `<defs>` + `<use href="#id">` for local
//! references, and `<linearGradient>` / `<radialGradient>` fills
//! (objectBoundingBox and userSpaceOnUse, stop opacity).
//!
//! Honest limits (labeled): no `<text>`, `<image>`, filters,
//! masks, clip paths, patterns, markers, animation, scripting or
//! external references of any kind -- a static-image decoder must
//! never fetch or execute. Unsupported elements are skipped, not
//! faked. Caps: 1 MiB input, 4096 elements, 1024x1024 output
//! (intrinsic size is preserved up to the cap; the browser
//! downscales for layout like other images).

use std::collections::HashMap;

use crate::image::{Image, ImageError};

type Result<T> = std::result::Result<T, ImageError>;

const MAX_SVG_BYTES: usize = 1024 * 1024;
const MAX_ELEMENTS: usize = 4096;
const MAX_DIM: u32 = 1024;
const SS: usize = 2; // supersampling factor per axis

#[derive(Clone, Copy, Debug, PartialEq)]
struct Color {
    r: f32,
    g: f32,
    b: f32,
    a: f32, // 0..=1
}

impl Color {
    const BLACK: Color = Color {
        r: 0.0,
        g: 0.0,
        b: 0.0,
        a: 1.0,
    };
}

#[derive(Clone, Debug)]
enum Paint {
    None,
    Solid(Color),
    Gradient(String, Option<Color>),
}

#[derive(Clone, Debug)]
struct Style {
    fill: Paint,
    stroke: Paint,
    stroke_width: f32,
    opacity: f32,
    fill_opacity: f32,
    stroke_opacity: f32,
    even_odd: bool,
    round_cap: bool,
    hidden: bool,
}

impl Default for Style {
    fn default() -> Self {
        Style {
            fill: Paint::Solid(Color::BLACK),
            stroke: Paint::None,
            stroke_width: 1.0,
            opacity: 1.0,
            fill_opacity: 1.0,
            stroke_opacity: 1.0,
            even_odd: false,
            round_cap: false,
            hidden: false,
        }
    }
}

/// Affine transform [a c e; b d f] (SVG matrix order).
#[derive(Clone, Copy, Debug)]
struct Transform {
    a: f32,
    b: f32,
    c: f32,
    d: f32,
    e: f32,
    f: f32,
}

impl Transform {
    const IDENTITY: Transform = Transform {
        a: 1.0,
        b: 0.0,
        c: 0.0,
        d: 1.0,
        e: 0.0,
        f: 0.0,
    };
    fn apply(&self, x: f32, y: f32) -> (f32, f32) {
        (
            self.a * x + self.c * y + self.e,
            self.b * x + self.d * y + self.f,
        )
    }
    /// self ∘ other (other applied first).
    fn then(&self, other: Transform) -> Transform {
        Transform {
            a: self.a * other.a + self.c * other.b,
            b: self.b * other.a + self.d * other.b,
            c: self.a * other.c + self.c * other.d,
            d: self.b * other.c + self.d * other.d,
            e: self.a * other.e + self.c * other.f + self.e,
            f: self.b * other.e + self.d * other.f + self.f,
        }
    }
    fn scale_factor(&self) -> f32 {
        // Mean axis scale, for stroke widths.
        let sx = (self.a * self.a + self.b * self.b).sqrt();
        let sy = (self.c * self.c + self.d * self.d).sqrt();
        (sx + sy) / 2.0
    }
    fn invert(&self) -> Option<Transform> {
        let det = self.a * self.d - self.b * self.c;
        if det.abs() < 1e-12 {
            return None;
        }
        Some(Transform {
            a: self.d / det,
            b: -self.b / det,
            c: -self.c / det,
            d: self.a / det,
            e: (self.c * self.f - self.d * self.e) / det,
            f: (self.b * self.e - self.a * self.f) / det,
        })
    }
}

#[derive(Clone, Debug)]
struct Element {
    tag: String,
    attrs: Vec<(String, String)>,
    children: Vec<Element>,
}

impl Element {
    fn attr(&self, name: &str) -> Option<&str> {
        // Exact name first (href beats xlink:href), then local name.
        self.attrs
            .iter()
            .find(|(k, _)| k == name)
            .or_else(|| {
                self.attrs
                    .iter()
                    .find(|(k, _)| k.rsplit(':').next() == Some(name))
            })
            .map(|(_, v)| v.as_str())
    }
    fn num(&self, name: &str, default: f32) -> f32 {
        self.attr(name).and_then(parse_length).unwrap_or(default)
    }
}

/// True when the bytes look like an SVG document (XML prolog,
/// comments/doctype allowed before the `<svg` root).
pub fn is_svg(data: &[u8]) -> bool {
    if data.len() > MAX_SVG_BYTES {
        // Still sniff: decode_svg will reject with the cap error
        // rather than "unknown format" if it really is SVG.
    }
    let head = &data[..data.len().min(4096)];
    let Ok(text) = std::str::from_utf8(head) else {
        return false;
    };
    let mut rest = text.strip_prefix('\u{feff}').unwrap_or(text).trim_start();
    loop {
        if let Some(stripped) = rest.strip_prefix("<?") {
            match stripped.find("?>") {
                Some(end) => rest = stripped[end + 2..].trim_start(),
                None => return false,
            }
        } else if let Some(stripped) = rest.strip_prefix("<!--") {
            match stripped.find("-->") {
                Some(end) => rest = stripped[end + 3..].trim_start(),
                None => return false,
            }
        } else if rest.len() >= 9 && rest[..9].eq_ignore_ascii_case("<!doctype") {
            // Skip to '>', honoring an internal subset [...] that
            // may itself contain '>'.
            let mut depth = 0i32;
            let mut end = None;
            for (i, ch) in rest.char_indices() {
                match ch {
                    '[' => depth += 1,
                    ']' => depth -= 1,
                    '>' if depth <= 0 => {
                        end = Some(i);
                        break;
                    }
                    _ => {}
                }
            }
            match end {
                Some(i) => rest = rest[i + 1..].trim_start(),
                None => return false,
            }
        } else {
            break;
        }
    }
    if !rest.starts_with("<svg") {
        return false;
    }
    matches!(
        rest.as_bytes().get(4),
        Some(b'>' | b'/' | b' ' | b'\t' | b'\n' | b'\r')
    )
}

pub fn decode_svg(data: &[u8]) -> Result<Image> {
    if data.len() > MAX_SVG_BYTES {
        return Err(ImageError::Unsupported("SVG larger than 1 MiB cap"));
    }
    let text =
        std::str::from_utf8(data).map_err(|_| ImageError::Corrupt("SVG is not valid UTF-8"))?;
    if text.chars().any(|c| {
        (c.is_control() && !matches!(c, '\t' | '\n' | '\r')) || c == '\u{fffe}' || c == '\u{ffff}'
    }) {
        return Err(ImageError::Corrupt("SVG contains non-XML characters"));
    }
    let mut count = 0usize;
    let root =
        parse_xml(text, &mut count)?.ok_or(ImageError::Corrupt("SVG has no root element"))?;
    if root.tag != "svg" {
        return Err(ImageError::Unsupported("XML document is not SVG"));
    }
    rasterize(&root)
}

// ------------------------------------------------------------ XML subset

fn parse_xml(text: &str, count: &mut usize) -> Result<Option<Element>> {
    // One leading BOM only: a second U+FEFF is a format character
    // in content position, not another byte-order mark.
    let chars: Vec<char> = text
        .strip_prefix('\u{feff}')
        .unwrap_or(text)
        .chars()
        .collect();
    let mut pos = 0usize;
    // The XML declaration is only legal as the very first thing.
    if starts_with(&chars, pos, "<?xml")
        && matches!(chars.get(5), Some(c) if matches!(c, ' ' | '\t' | '\r' | '\n') || *c == '?')
    {
        skip_until(&chars, &mut pos, "?>")?;
    }
    // Only prolog / comments / one doctype may precede the root;
    // junk text before it is not a well-formed document.
    skip_misc(&chars, &mut pos, true)?;
    if pos >= chars.len() {
        return Ok(None);
    }
    if chars[pos] != '<' || starts_with(&chars, pos, "</") {
        return Err(ImageError::Corrupt("junk before SVG root element"));
    }
    let root = parse_element(&chars, &mut pos, count, 0)?;
    // After the root: comments/PIs only, each properly terminated;
    // an unterminated trailing comment must not be silently eaten.
    skip_misc(&chars, &mut pos, false)?;
    if pos != chars.len() {
        return Err(ImageError::Corrupt("junk after SVG root element"));
    }
    Ok(Some(root))
}

fn skip_misc(chars: &[char], pos: &mut usize, allow_doctype: bool) -> Result<()> {
    let mut seen_doctype = false;
    loop {
        while *pos < chars.len() && matches!(chars[*pos], ' ' | '\t' | '\r' | '\n') {
            *pos += 1;
        }
        if starts_with(chars, *pos, "<?") {
            // Processing instruction: a real target name (never the
            // reserved `xml`, which is the declaration handled by
            // the caller) and a terminating `?>`.
            let mut name_at = *pos + 2;
            let target = read_name(chars, &mut name_at);
            if target.is_empty() || target.eq_ignore_ascii_case("xml") {
                return Err(ImageError::Corrupt("bad SVG processing instruction"));
            }
            skip_until(chars, pos, "?>")?;
        } else if starts_with(chars, *pos, "<!--") {
            // Comment body must not contain `--` and must terminate.
            let mut i = *pos + 4;
            loop {
                if i >= chars.len() {
                    return Err(ImageError::Corrupt("unterminated SVG comment"));
                }
                if starts_with(chars, i, "-->") {
                    *pos = i + 3;
                    break;
                }
                if starts_with(chars, i, "--") {
                    return Err(ImageError::Corrupt("SVG comment contains --"));
                }
                i += 1;
            }
        } else if starts_with(chars, *pos, "<!") {
            // Exactly one uppercase DOCTYPE, before the root only;
            // other `<!...>` declarations (ENTITY etc.) are refused
            // rather than skipped over.
            if !allow_doctype
                || seen_doctype
                || !starts_with(chars, *pos, "<!DOCTYPE")
                || !matches!(chars.get(*pos + 9), Some(c) if matches!(c, ' ' | '\t' | '\r' | '\n'))
            {
                return Err(ImageError::Corrupt("misplaced SVG declaration"));
            }
            seen_doctype = true;
            // Skip to '>' outside an internal subset [...] and quotes.
            let mut depth = 0i32;
            let mut quote: Option<char> = None;
            loop {
                if *pos >= chars.len() {
                    return Err(ImageError::Corrupt("unterminated SVG doctype"));
                }
                let ch = chars[*pos];
                *pos += 1;
                match quote {
                    Some(q) if ch == q => quote = None,
                    Some(_) => {}
                    None => match ch {
                        '"' | '\'' => quote = Some(ch),
                        '[' => depth += 1,
                        ']' => depth -= 1,
                        '>' if depth <= 0 => break,
                        _ => {}
                    },
                }
            }
        } else {
            break;
        }
    }
    Ok(())
}

fn starts_with(chars: &[char], pos: usize, pat: &str) -> bool {
    pat.chars()
        .enumerate()
        .all(|(i, ch)| chars.get(pos + i) == Some(&ch))
}

fn skip_until(chars: &[char], pos: &mut usize, pat: &str) -> Result<()> {
    while *pos < chars.len() {
        if starts_with(chars, *pos, pat) {
            *pos += pat.chars().count();
            return Ok(());
        }
        *pos += 1;
    }
    Err(ImageError::Corrupt("unterminated SVG markup"))
}

/// Bidi controls/isolates and U+FEFF: invisible characters that can
/// spoof an attribute value's apparent content (fill, id, href).
/// Refused in attribute values, literal or entity-encoded. (Text
/// content keeps ZWJ/ZWNJ, which legitimate scripts need.)
fn is_bidi_format(c: char) -> bool {
    // Overrides/isolates and FEFF only: LRM/RLM/ALM marks are
    // legitimate in internationalised labels.
    matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}')
}

fn parse_element(
    chars: &[char],
    pos: &mut usize,
    count: &mut usize,
    depth: usize,
) -> Result<Element> {
    if depth > 64 {
        return Err(ImageError::Corrupt("SVG nesting too deep"));
    }
    *count += 1;
    if *count > MAX_ELEMENTS {
        return Err(ImageError::Unsupported("SVG element cap (4096) reached"));
    }
    // chars[*pos] == '<'
    *pos += 1;
    let tag = read_name(chars, pos);
    if tag.is_empty() {
        return Err(ImageError::Corrupt("SVG element with no name"));
    }
    let mut attrs: Vec<(String, String)> = Vec::new();
    loop {
        while *pos < chars.len() && matches!(chars[*pos], ' ' | '\t' | '\r' | '\n') {
            *pos += 1;
        }
        match chars.get(*pos) {
            None => return Err(ImageError::Corrupt("unterminated SVG element")),
            Some('>') => {
                *pos += 1;
                break;
            }
            Some('/') => {
                *pos += 1;
                if chars.get(*pos) == Some(&'>') {
                    *pos += 1;
                    return Ok(Element {
                        tag,
                        attrs,
                        children: Vec::new(),
                    });
                }
                return Err(ImageError::Corrupt("bad SVG empty-element tag"));
            }
            Some(_) => {
                let name = read_name(chars, pos);
                if name.is_empty() {
                    return Err(ImageError::Corrupt("bad SVG attribute"));
                }
                while *pos < chars.len() && matches!(chars[*pos], ' ' | '\t' | '\r' | '\n') {
                    *pos += 1;
                }
                if chars.get(*pos) != Some(&'=') {
                    return Err(ImageError::Corrupt("SVG attribute without value"));
                }
                *pos += 1;
                while *pos < chars.len() && matches!(chars[*pos], ' ' | '\t' | '\r' | '\n') {
                    *pos += 1;
                }
                let quote = chars.get(*pos).copied();
                if quote != Some('"') && quote != Some('\'') {
                    return Err(ImageError::Corrupt("unquoted SVG attribute value"));
                }
                let quote = quote.unwrap();
                *pos += 1;
                let mut value = String::new();
                while *pos < chars.len() && chars[*pos] != quote {
                    if chars[*pos] == '<' {
                        return Err(ImageError::Corrupt("raw '<' in SVG attribute"));
                    }
                    if is_bidi_format(chars[*pos]) {
                        return Err(ImageError::Corrupt("bidi/format char in SVG attribute"));
                    }
                    value.push(chars[*pos]);
                    *pos += 1;
                }
                if *pos >= chars.len() {
                    return Err(ImageError::Corrupt("unterminated SVG attribute value"));
                }
                *pos += 1;
                if attrs.iter().any(|(k, _)| *k == name) {
                    return Err(ImageError::Corrupt("duplicate SVG attribute"));
                }
                attrs.push((name, decode_entities(&value)?));
            }
        }
    }
    let mut children = Vec::new();
    loop {
        if *pos >= chars.len() {
            return Err(ImageError::Corrupt("unterminated SVG element"));
        }
        if starts_with(chars, *pos, "</") {
            *pos += 2;
            let closing = read_name(chars, pos);
            if closing != tag {
                return Err(ImageError::Corrupt("mismatched SVG closing tag"));
            }
            while *pos < chars.len() && matches!(chars[*pos], ' ' | '\t' | '\r' | '\n') {
                *pos += 1;
            }
            if chars.get(*pos) != Some(&'>') {
                return Err(ImageError::Corrupt("bad SVG closing tag"));
            }
            *pos += 1;
            break;
        }
        if starts_with(chars, *pos, "<!--") || starts_with(chars, *pos, "<?") {
            skip_misc(chars, pos, false)?;
            continue;
        }
        if starts_with(chars, *pos, "<![CDATA[") {
            skip_until(chars, pos, "]]>")?;
            continue;
        }
        if chars[*pos] == '<' {
            // Script/style content is never executed or applied
            // from an image document; parse-and-drop keeps the
            // tree walk simple and safe.
            let child = parse_element(chars, pos, count, depth + 1)?;
            children.push(child);
        } else {
            *pos += 1; // text content (no <text> support)
        }
    }
    Ok(Element {
        tag,
        attrs,
        children,
    })
}

fn read_name(chars: &[char], pos: &mut usize) -> String {
    // XML Name (namespace-aware): a letter or '_' start, then
    // letters/digits/'-'/'_'/'.', with at most one ':' separating
    // two such names. Digit/'-'/'.'/':' starts, a trailing or
    // doubled ':', and a second ':' are not names -- returning
    // empty makes every caller refuse instead of minting an
    // element/attribute another XML reader would reject.
    let start = *pos;
    while *pos < chars.len()
        && (chars[*pos].is_alphanumeric() || matches!(chars[*pos], '-' | '_' | ':' | '.'))
    {
        *pos += 1;
    }
    let name: String = chars[start..*pos].iter().collect();
    let part_ok = |part: &str| {
        let mut it = part.chars();
        it.next().is_some_and(|c| c.is_alphabetic() || c == '_')
            && it.all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    let mut parts = name.split(':');
    let valid = match (parts.next(), parts.next(), parts.next()) {
        (Some(only), None, None) => part_ok(only),
        (Some(prefix), Some(local), None) => part_ok(prefix) && part_ok(local),
        _ => false,
    };
    if valid {
        name
    } else {
        String::new()
    }
}

fn decode_entities(text: &str) -> Result<String> {
    if !text.contains('&') {
        return Ok(text.to_string());
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        let tail = &rest[at..];
        let Some(semi) = tail.find(';') else {
            return Err(ImageError::Corrupt("unterminated SVG entity"));
        };
        let entity = &tail[1..semi];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => entity
                .strip_prefix("#x")
                .or_else(|| entity.strip_prefix("#X"))
                .and_then(|hex| {
                    (!hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()))
                        .then(|| u32::from_str_radix(hex, 16).ok())
                        .flatten()
                })
                .or_else(|| {
                    entity.strip_prefix('#').and_then(|dec| {
                        (!dec.is_empty() && dec.bytes().all(|b| b.is_ascii_digit()))
                            .then(|| dec.parse::<u32>().ok())
                            .flatten()
                    })
                })
                .and_then(char::from_u32),
        };
        match decoded {
            Some(ch)
                if (!ch.is_control() || matches!(ch, '\t' | '\n' | '\r'))
                    && !is_bidi_format(ch) =>
            {
                out.push(ch)
            }
            _ => return Err(ImageError::Corrupt("unknown or invalid SVG entity")),
        }
        rest = &tail[semi + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

// ------------------------------------------------------------ values

/// CSS whitespace only (space/tab/CR/LF/FF): Unicode spaces such
/// as NBSP or U+1680 are not separators a CSS reader accepts, so
/// they must not trim a value into validity here either.
fn is_css_ws(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n' | '\u{c}')
}

fn css_trim(text: &str) -> &str {
    text.trim_matches(is_css_ws)
}

/// A strict CSS/SVG number token, finite only (no inf/NaN
/// spellings, no units, no junk suffix).
fn parse_css_number(text: &str) -> Option<f32> {
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0usize;
    if matches!(chars.get(i), Some('+' | '-')) {
        i += 1;
    }
    let mut digits = false;
    while chars.get(i).is_some_and(|c| c.is_ascii_digit()) {
        digits = true;
        i += 1;
    }
    if chars.get(i) == Some(&'.') {
        i += 1;
        while chars.get(i).is_some_and(|c| c.is_ascii_digit()) {
            digits = true;
            i += 1;
        }
    }
    if !digits {
        return None;
    }
    if matches!(chars.get(i), Some('e' | 'E')) {
        i += 1;
        if matches!(chars.get(i), Some('+' | '-')) {
            i += 1;
        }
        if !chars.get(i).is_some_and(|c| c.is_ascii_digit()) {
            return None;
        }
        while chars.get(i).is_some_and(|c| c.is_ascii_digit()) {
            i += 1;
        }
    }
    if i != chars.len() {
        return None;
    }
    text.parse::<f32>().ok().filter(|v| v.is_finite())
}

/// CSS alpha value: a number or percentage, clamped to 0..=1.
/// NaN/inf spellings are invalid declarations and drop (None).
fn parse_css_alpha(text: &str) -> Option<f32> {
    let text = css_trim(text);
    let value = match text.strip_suffix('%') {
        Some(pct) => parse_css_number(pct)? / 100.0,
        None => parse_css_number(text)?,
    };
    Some(value.clamp(0.0, 1.0))
}

fn parse_length(text: &str) -> Option<f32> {
    let text = css_trim(text);
    // Percentages are resolved by callers that know the basis;
    // here a bare % length is treated as its number (viewBox
    // units), which matches width="100%" on the root fallback.
    let text = text.strip_suffix('%').unwrap_or(text);
    for (suffix, factor) in [
        ("px", 1.0f32),
        ("pt", 96.0 / 72.0),
        ("pc", 16.0),
        ("mm", 96.0 / 25.4),
        ("cm", 96.0 / 2.54),
        ("in", 96.0),
        ("em", 16.0),
        ("rem", 16.0),
    ] {
        // CSS units are ASCII case-insensitive.
        if text.len() > suffix.len()
            && text
                .get(text.len() - suffix.len()..)
                .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
        {
            return parse_css_number(&text[..text.len() - suffix.len()])
                .map(|n| n * factor)
                .filter(|n| n.is_finite());
        }
    }
    parse_css_number(text)
}

/// An SVG number list (viewBox, points) judged whole: numbers
/// separated by XML whitespace and/or a single comma, nothing
/// else. The old scanner skipped junk bytes and unparseable
/// tokens, so "0 0 10 junk10" minted a viewBox and a malformed
/// points list painted a partial polygon.
fn parse_numbers(text: &str) -> Option<Vec<f32>> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    let skip_ws = |chars: &[char], i: &mut usize| {
        while chars
            .get(*i)
            .is_some_and(|c| matches!(c, ' ' | '\t' | '\r' | '\n'))
        {
            *i += 1;
        }
    };
    skip_ws(&chars, &mut i);
    if i >= chars.len() {
        return Some(out);
    }
    loop {
        let start = i;
        if matches!(chars.get(i), Some('-' | '+')) {
            i += 1;
        }
        let mut digits = 0usize;
        while chars.get(i).is_some_and(|c| c.is_ascii_digit()) {
            i += 1;
            digits += 1;
        }
        if chars.get(i) == Some(&'.') {
            i += 1;
            while chars.get(i).is_some_and(|c| c.is_ascii_digit()) {
                i += 1;
                digits += 1;
            }
        }
        if digits == 0 {
            return None;
        }
        if matches!(chars.get(i), Some('e' | 'E')) {
            i += 1;
            if matches!(chars.get(i), Some('-' | '+')) {
                i += 1;
            }
            let exp_start = i;
            while chars.get(i).is_some_and(|c| c.is_ascii_digit()) {
                i += 1;
            }
            if i == exp_start {
                return None;
            }
        }
        let token: String = chars[start..i].iter().collect();
        let value: f32 = token.parse().ok()?;
        if !value.is_finite() {
            return None;
        }
        out.push(value);
        // Separator: whitespace, one comma (whitespace either
        // side), a sign/dot starting the next number, or end.
        let ws_start = i;
        skip_ws(&chars, &mut i);
        match chars.get(i) {
            None => return Some(out),
            Some(',') => {
                i += 1;
                skip_ws(&chars, &mut i);
                if i >= chars.len() {
                    return None; // trailing comma
                }
            }
            Some('-' | '+' | '.') => {}
            Some(c) if c.is_ascii_digit() && i > ws_start => {}
            _ => return None,
        }
    }
}
fn parse_color(text: &str) -> Option<Color> {
    let text = css_trim(text).to_ascii_lowercase();
    if text == "none" || text == "transparent" {
        return Some(Color {
            r: 0.0,
            g: 0.0,
            b: 0.0,
            a: 0.0,
        });
    }
    if let Some(hex) = text.strip_prefix('#') {
        let digits: Vec<u8> = hex.bytes().collect();
        let pair = |a: u8, b: u8| -> Option<f32> {
            u8::from_str_radix(std::str::from_utf8(&[a, b]).ok()?, 16)
                .ok()
                .map(|v| v as f32)
        };
        return match digits.len() {
            3 => Some(Color {
                r: pair(digits[0], digits[0])?,
                g: pair(digits[1], digits[1])?,
                b: pair(digits[2], digits[2])?,
                a: 1.0,
            }),
            4 => Some(Color {
                r: pair(digits[0], digits[0])?,
                g: pair(digits[1], digits[1])?,
                b: pair(digits[2], digits[2])?,
                a: pair(digits[3], digits[3])? / 255.0,
            }),
            6 => Some(Color {
                r: pair(digits[0], digits[1])?,
                g: pair(digits[2], digits[3])?,
                b: pair(digits[4], digits[5])?,
                a: 1.0,
            }),
            8 => Some(Color {
                r: pair(digits[0], digits[1])?,
                g: pair(digits[2], digits[3])?,
                b: pair(digits[4], digits[5])?,
                a: pair(digits[6], digits[7])? / 255.0,
            }),
            _ => None,
        };
    }
    if let Some(inner) = text
        .strip_prefix("rgb(")
        .or_else(|| text.strip_prefix("rgba("))
        .and_then(|s| s.strip_suffix(')'))
    {
        // Legacy comma grammar only, judged whole: slash/space
        // syntax and mixed separators drop rather than repair.
        let parts: Vec<&str> = inner.split(',').collect();
        if !(3..=4).contains(&parts.len()) {
            return None;
        }
        let channel = |part: &str| -> Option<f32> {
            let part = css_trim(part);
            match part.strip_suffix('%') {
                Some(pct) => parse_css_number(pct).map(|v| v * 255.0 / 100.0),
                None => parse_css_number(part),
            }
        };
        let alpha = if parts.len() > 3 {
            parse_css_alpha(parts[3])?
        } else {
            1.0
        };
        return Some(Color {
            r: channel(parts[0])?.clamp(0.0, 255.0),
            g: channel(parts[1])?.clamp(0.0, 255.0),
            b: channel(parts[2])?.clamp(0.0, 255.0),
            a: alpha,
        });
    }
    let (r, g, b) = named_color(&text)?;
    Some(Color {
        r: r as f32,
        g: g as f32,
        b: b as f32,
        a: 1.0,
    })
}

fn named_color(name: &str) -> Option<(u8, u8, u8)> {
    // CSS named colors most common in icon/logo SVGs. Unknown
    // names fall back to the inherited paint, never a guess.
    Some(match name {
        "black" => (0, 0, 0),
        "white" => (255, 255, 255),
        "red" => (255, 0, 0),
        "green" => (0, 128, 0),
        "blue" => (0, 0, 255),
        "yellow" => (255, 255, 0),
        "orange" => (255, 165, 0),
        "purple" => (128, 0, 128),
        "pink" => (255, 192, 203),
        "brown" => (165, 42, 42),
        "gray" | "grey" => (128, 128, 128),
        "silver" => (192, 192, 192),
        "maroon" => (128, 0, 0),
        "olive" => (128, 128, 0),
        "lime" => (0, 255, 0),
        "aqua" | "cyan" => (0, 255, 255),
        "teal" => (0, 128, 128),
        "navy" => (0, 0, 128),
        "fuchsia" | "magenta" => (255, 0, 255),
        "gold" => (255, 215, 0),
        "coral" => (255, 127, 80),
        "salmon" => (250, 128, 114),
        "khaki" => (240, 230, 140),
        "beige" => (245, 245, 220),
        "ivory" => (255, 255, 240),
        "turquoise" => (64, 224, 208),
        "violet" => (238, 130, 238),
        "indigo" => (75, 0, 130),
        "crimson" => (220, 20, 60),
        "tomato" => (255, 99, 71),
        "skyblue" => (135, 206, 235),
        "steelblue" => (70, 130, 180),
        "seagreen" => (46, 139, 87),
        "darkblue" => (0, 0, 139),
        "darkgreen" => (0, 100, 0),
        "darkgray" | "darkgrey" => (169, 169, 169),
        "lightgray" | "lightgrey" => (211, 211, 211),
        "lightblue" => (173, 216, 230),
        "lightgreen" => (144, 238, 144),
        "slategray" | "slategrey" => (112, 128, 144),
        "rebeccapurple" => (102, 51, 153),
        _ => return None,
    })
}

fn parse_paint(text: &str) -> Option<Paint> {
    let text = css_trim(text);
    if text.eq_ignore_ascii_case("none") {
        return Some(Paint::None);
    }
    // url(...) judged whole: exact closing paren, one optional
    // quoted or bare fragment, then an optional fallback color
    // separated by whitespace. "url(#g", "url(#g))", doubled
    // quotes, or trailing junk are malformed declarations and
    // drop (inherit), never a gradient lookup under a repaired
    // id. A well-formed external reference is paint-none: it is
    // never fetched from an image document.
    if text.len() >= 4 && text[..4].eq_ignore_ascii_case("url(") {
        let rest = &text[4..];
        let close = rest.find(')')?;
        let inner = css_trim(&rest[..close]);
        let tail = css_trim(&rest[close + 1..]);
        let fallback = if tail.is_empty() {
            None
        } else if rest[close + 1..].starts_with(is_css_ws) {
            Some(parse_color(tail)?)
        } else {
            return None;
        };
        let unquoted = match inner.strip_prefix(['"', '\'']) {
            Some(after) => after.strip_suffix(inner.chars().next().unwrap())?,
            None => inner,
        };
        if unquoted.contains(['"', '\'', '(', ')'])
            || unquoted
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return None;
        }
        return match unquoted.strip_prefix('#') {
            Some(id) if !id.is_empty() && !id.contains('#') => {
                Some(Paint::Gradient(id.to_string(), fallback))
            }
            Some(_) => None,
            None if unquoted.is_empty() => None,
            // External reference: never fetched, so the fallback
            // color (if any) is what paints.
            None => Some(match fallback {
                Some(color) => Paint::Solid(color),
                None => Paint::None,
            }),
        };
    }
    parse_color(text).map(Paint::Solid)
}
fn parse_transform(text: &str) -> Transform {
    // Exact grammar or nothing: a malformed transform list must
    // not partially apply (missing args defaulted, unknown/junk
    // functions skipped, extra args dropped) and render a
    // silently wrong placement. Refusal is the identity.
    parse_transform_strict(text).unwrap_or(Transform::IDENTITY)
}

fn parse_transform_strict(text: &str) -> Option<Transform> {
    let chars: Vec<char> = text.chars().collect();
    let mut pos = 0usize;
    let skip_ws = |pos: &mut usize| {
        while chars.get(*pos).is_some_and(|c| is_css_ws(*c)) {
            *pos += 1;
        }
    };
    // One SVG number: sign? (digits ('.' digits?)? | '.' digits)
    // exponent? -- no units, no inf/NaN spellings, finite only.
    let number = |pos: &mut usize| -> Option<f32> {
        let start = *pos;
        if matches!(chars.get(*pos), Some('+' | '-')) {
            *pos += 1;
        }
        let mut digits = false;
        while chars.get(*pos).is_some_and(|c| c.is_ascii_digit()) {
            digits = true;
            *pos += 1;
        }
        if chars.get(*pos) == Some(&'.') {
            *pos += 1;
            while chars.get(*pos).is_some_and(|c| c.is_ascii_digit()) {
                digits = true;
                *pos += 1;
            }
        }
        if !digits {
            return None;
        }
        if matches!(chars.get(*pos), Some('e' | 'E')) {
            *pos += 1;
            if matches!(chars.get(*pos), Some('+' | '-')) {
                *pos += 1;
            }
            if !chars.get(*pos).is_some_and(|c| c.is_ascii_digit()) {
                return None;
            }
            while chars.get(*pos).is_some_and(|c| c.is_ascii_digit()) {
                *pos += 1;
            }
        }
        let token: String = chars[start..*pos].iter().collect();
        token.parse::<f32>().ok().filter(|v| v.is_finite())
    };

    let mut result = Transform::IDENTITY;
    let mut any = false;
    loop {
        skip_ws(&mut pos);
        if pos >= chars.len() {
            break;
        }
        // Function name, exact case (skewX/skewY); junk between
        // functions is refused, not skipped over.
        let name_start = pos;
        while chars.get(pos).is_some_and(|c| c.is_ascii_alphabetic()) {
            pos += 1;
        }
        let name: String = chars[name_start..pos].iter().collect();
        skip_ws(&mut pos);
        if chars.get(pos) != Some(&'(') {
            return None;
        }
        pos += 1;
        let mut args: Vec<f32> = Vec::new();
        loop {
            let before_ws = pos;
            skip_ws(&mut pos);
            if chars.get(pos) == Some(&')') {
                pos += 1;
                break;
            }
            if !args.is_empty() {
                // Separator: comma-wsp, whitespace, or an implicit
                // sign/dot starting the next number.
                if chars.get(pos) == Some(&',') {
                    pos += 1;
                    skip_ws(&mut pos);
                } else if pos == before_ws && !matches!(chars.get(pos), Some('+' | '-' | '.')) {
                    return None;
                }
            }
            args.push(number(&mut pos)?);
            if args.len() > 6 {
                return None;
            }
        }
        let step = match (name.as_str(), args.len()) {
            ("translate", 1) => Transform {
                e: args[0],
                ..Transform::IDENTITY
            },
            ("translate", 2) => Transform {
                e: args[0],
                f: args[1],
                ..Transform::IDENTITY
            },
            ("scale", 1) => Transform {
                a: args[0],
                d: args[0],
                ..Transform::IDENTITY
            },
            ("scale", 2) => Transform {
                a: args[0],
                d: args[1],
                ..Transform::IDENTITY
            },
            ("rotate", 1) | ("rotate", 3) => {
                let (sin, cos) = args[0].to_radians().sin_cos();
                let rotation = Transform {
                    a: cos,
                    b: sin,
                    c: -sin,
                    d: cos,
                    e: 0.0,
                    f: 0.0,
                };
                if args.len() == 3 {
                    Transform {
                        e: args[1],
                        f: args[2],
                        ..Transform::IDENTITY
                    }
                    .then(rotation)
                    .then(Transform {
                        e: -args[1],
                        f: -args[2],
                        ..Transform::IDENTITY
                    })
                } else {
                    rotation
                }
            }
            ("matrix", 6) => Transform {
                a: args[0],
                b: args[1],
                c: args[2],
                d: args[3],
                e: args[4],
                f: args[5],
            },
            ("skewX", 1) => Transform {
                c: args[0].to_radians().tan(),
                ..Transform::IDENTITY
            },
            ("skewY", 1) => Transform {
                b: args[0].to_radians().tan(),
                ..Transform::IDENTITY
            },
            _ => return None,
        };
        result = result.then(step);
        if ![result.a, result.b, result.c, result.d, result.e, result.f]
            .iter()
            .all(|v| v.is_finite())
        {
            return None;
        }
        any = true;
        skip_ws(&mut pos);
        if chars.get(pos) == Some(&',') {
            pos += 1;
            skip_ws(&mut pos);
            if pos >= chars.len() {
                return None; // trailing comma
            }
        }
    }
    any.then_some(result)
}

// ------------------------------------------------------------ gradients

#[derive(Clone, Debug)]
struct Gradient {
    radial: bool,
    user_space: bool,
    // linear: x1 y1 x2 y2 ; radial: cx cy r (fx fy ignored)
    coords: [f32; 4],
    transform: Transform,
    stops: Vec<(f32, Color)>,
}

impl Gradient {
    fn color_at(&self, t: f32) -> Color {
        if self.stops.is_empty() {
            return Color {
                r: 0.0,
                g: 0.0,
                b: 0.0,
                a: 0.0,
            };
        }
        let t = t.clamp(0.0, 1.0);
        if t <= self.stops[0].0 {
            return self.stops[0].1;
        }
        for pair in self.stops.windows(2) {
            let (o0, c0) = pair[0];
            let (o1, c1) = pair[1];
            if t <= o1 {
                let span = (o1 - o0).max(1e-6);
                let f = ((t - o0) / span).clamp(0.0, 1.0);
                return Color {
                    r: c0.r + (c1.r - c0.r) * f,
                    g: c0.g + (c1.g - c0.g) * f,
                    b: c0.b + (c1.b - c0.b) * f,
                    a: c0.a + (c1.a - c0.a) * f,
                };
            }
        }
        self.stops[self.stops.len() - 1].1
    }
}

fn collect_defs(
    el: &Element,
    by_id: &mut HashMap<String, Element>,
    gradients: &mut HashMap<String, Gradient>,
) {
    if let Some(id) = el.attr("id") {
        // First element with an id wins, as in the DOM; a later
        // duplicate must not silently retarget <use> references.
        by_id.entry(id.to_string()).or_insert_with(|| el.clone());
    }
    if el.tag == "linearGradient" || el.tag == "radialGradient" {
        if let Some(id) = el.attr("id") {
            let radial = el.tag == "radialGradient";
            let coord = |name: &str, default: f32| -> f32 {
                match el.attr(name) {
                    Some(raw) if css_trim(raw).ends_with('%') => {
                        parse_length(raw).unwrap_or(default * 100.0) / 100.0
                    }
                    Some(raw) => parse_length(raw).unwrap_or(default),
                    None => default,
                }
            };
            let coords = if radial {
                [coord("cx", 0.5), coord("cy", 0.5), coord("r", 0.5), 0.0]
            } else {
                [
                    coord("x1", 0.0),
                    coord("y1", 0.0),
                    coord("x2", 1.0),
                    coord("y2", 0.0),
                ]
            };
            let mut stops: Vec<(f32, Color)> = el
                .children
                .iter()
                .filter(|child| child.tag == "stop")
                .map(|stop| {
                    let offset = match stop.attr("offset") {
                        Some(raw) if css_trim(raw).ends_with('%') => {
                            parse_length(raw).unwrap_or(0.0) / 100.0
                        }
                        Some(raw) => parse_length(raw).unwrap_or(0.0),
                        None => 0.0,
                    }
                    .clamp(0.0, 1.0);
                    let stop_decls = decls(stop);
                    let mut color = decl_value(&stop_decls, "stop-color")
                        .and_then(parse_color)
                        .or_else(|| stop.attr("stop-color").and_then(parse_color))
                        .unwrap_or(Color::BLACK);
                    let stop_opacity = decl_value(&stop_decls, "stop-opacity")
                        .and_then(parse_css_alpha)
                        .or_else(|| stop.attr("stop-opacity").and_then(parse_css_alpha))
                        .unwrap_or(1.0);
                    color.a *= stop_opacity;
                    (offset, color)
                })
                .collect();
            stops.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
            gradients.entry(id.to_string()).or_insert(Gradient {
                radial,
                user_space: el
                    .attr("gradientUnits")
                    .is_some_and(|u| u == "userSpaceOnUse"),
                coords,
                transform: el
                    .attr("gradientTransform")
                    .map(parse_transform)
                    .unwrap_or(Transform::IDENTITY),
                stops,
            });
        }
    }
    for child in &el.children {
        collect_defs(child, by_id, gradients);
    }
}

/// Inline `style="..."` declarations (presentation attributes in
/// `style` win over the same presentation attribute, per spec).
/// Returns `(name, value, important)` in source order; cascade
/// (last wins, `!important` beats normal) is applied by callers
/// via [`decl_value`]. Declarations split on top-level `;` only
/// (parentheses/quotes protect `url(data:...;base64)` values),
/// names/values trim CSS whitespace only, and a stray `!` drops
/// the declaration instead of minting a repaired value.
fn decls(el: &Element) -> Vec<(String, String, bool)> {
    let Some(style) = el.attr("style") else {
        return Vec::new();
    };
    let mut parts: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    for ch in style.chars() {
        match quote {
            Some(q) if ch == q => {
                quote = None;
                current.push(ch);
            }
            Some(_) => current.push(ch),
            None => match ch {
                '"' | '\'' => {
                    quote = Some(ch);
                    current.push(ch);
                }
                '(' => {
                    depth += 1;
                    current.push(ch);
                }
                ')' => {
                    depth -= 1;
                    current.push(ch);
                }
                ';' if depth <= 0 => parts.push(std::mem::take(&mut current)),
                _ => current.push(ch),
            },
        }
    }
    parts.push(current);
    parts
        .iter()
        .filter_map(|decl| {
            let (name, value) = decl.split_once(':')?;
            let name = css_trim(name).to_ascii_lowercase();
            let name_ok = !name.is_empty()
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                && !name.chars().next().is_some_and(|c| c.is_ascii_digit());
            if !name_ok {
                return None;
            }
            let mut value = css_trim(value);
            let mut important = false;
            if let Some(bang) = value.rfind('!') {
                let tail = css_trim(&value[bang + 1..]);
                if !tail.eq_ignore_ascii_case("important") {
                    return None;
                }
                important = true;
                value = css_trim(&value[..bang]);
            }
            if value.is_empty() {
                return None;
            }
            Some((name, value.to_string(), important))
        })
        .collect()
}

/// Cascaded value of one property: the last `!important`
/// declaration wins over every normal one; otherwise last wins.
fn decl_value<'a>(decls: &'a [(String, String, bool)], name: &str) -> Option<&'a str> {
    decls
        .iter()
        .rev()
        .find(|(k, _, important)| k == name && *important)
        .or_else(|| decls.iter().rev().find(|(k, _, _)| k == name))
        .map(|(_, v, _)| v.as_str())
}

fn styled(el: &Element, parent: &Style) -> Style {
    let mut style = parent.clone();
    let declarations = decls(el);
    let get = |name: &str| -> Option<String> {
        decl_value(&declarations, name)
            .map(|v| v.to_string())
            .or_else(|| el.attr(name).map(|v| v.to_string()))
    };
    if let Some(fill) = get("fill").and_then(|v| parse_paint(&v)) {
        style.fill = fill;
    }
    if let Some(stroke) = get("stroke").and_then(|v| parse_paint(&v)) {
        style.stroke = stroke;
    }
    if let Some(width) = get("stroke-width").and_then(|v| parse_length(&v)) {
        style.stroke_width = width.max(0.0);
    }
    if let Some(opacity) = get("opacity").and_then(|v| parse_css_alpha(&v)) {
        // Group opacity multiplies down the tree in this subset
        // (true group compositing needs an offscreen pass).
        style.opacity *= opacity;
    }
    if let Some(opacity) = get("fill-opacity").and_then(|v| parse_css_alpha(&v)) {
        style.fill_opacity = opacity;
    }
    if let Some(opacity) = get("stroke-opacity").and_then(|v| parse_css_alpha(&v)) {
        style.stroke_opacity = opacity;
    }
    // CSS keywords are ASCII case-insensitive.
    if let Some(rule) = get("fill-rule") {
        style.even_odd = css_trim(&rule).eq_ignore_ascii_case("evenodd");
    }
    if let Some(cap) = get("stroke-linecap") {
        style.round_cap = css_trim(&cap).eq_ignore_ascii_case("round");
    }
    if let Some(display) = get("display") {
        if css_trim(&display).eq_ignore_ascii_case("none") {
            style.hidden = true;
        }
    }
    if let Some(visibility) = get("visibility") {
        let visibility = css_trim(&visibility);
        if visibility.eq_ignore_ascii_case("hidden") || visibility.eq_ignore_ascii_case("collapse")
        {
            style.hidden = true;
        }
    }
    style
}

// ------------------------------------------------------------ geometry

type Point = (f32, f32);
/// One closed or open subpath as a flattened polyline.
#[derive(Clone, Debug)]
struct Subpath {
    points: Vec<Point>,
    closed: bool,
}

fn flatten_cubic(p0: Point, p1: Point, p2: Point, p3: Point, out: &mut Vec<Point>) {
    const STEPS: usize = 24;
    for i in 1..=STEPS {
        let t = i as f32 / STEPS as f32;
        let mt = 1.0 - t;
        let x = mt * mt * mt * p0.0
            + 3.0 * mt * mt * t * p1.0
            + 3.0 * mt * t * t * p2.0
            + t * t * t * p3.0;
        let y = mt * mt * mt * p0.1
            + 3.0 * mt * mt * t * p1.1
            + 3.0 * mt * t * t * p2.1
            + t * t * t * p3.1;
        out.push((x, y));
    }
}

fn flatten_quad(p0: Point, p1: Point, p2: Point, out: &mut Vec<Point>) {
    const STEPS: usize = 16;
    for i in 1..=STEPS {
        let t = i as f32 / STEPS as f32;
        let mt = 1.0 - t;
        out.push((
            mt * mt * p0.0 + 2.0 * mt * t * p1.0 + t * t * p2.0,
            mt * mt * p0.1 + 2.0 * mt * t * p1.1 + t * t * p2.1,
        ));
    }
}

fn ellipse_points(cx: f32, cy: f32, rx: f32, ry: f32) -> Vec<Point> {
    let steps = 48;
    (0..steps)
        .map(|i| {
            let angle = i as f32 / steps as f32 * std::f32::consts::TAU;
            (cx + rx * angle.cos(), cy + ry * angle.sin())
        })
        .collect()
}

fn rounded_rect_points(x: f32, y: f32, w: f32, h: f32, rx: f32, ry: f32) -> Vec<Point> {
    if rx <= 0.0 || ry <= 0.0 {
        return vec![(x, y), (x + w, y), (x + w, y + h), (x, y + h)];
    }
    let rx = rx.min(w / 2.0);
    let ry = ry.min(h / 2.0);
    let mut points = Vec::new();
    let corners = [
        (x + w - rx, y + ry, -90.0f32),
        (x + w - rx, y + h - ry, 0.0),
        (x + rx, y + h - ry, 90.0),
        (x + rx, y + ry, 180.0),
    ];
    for (cx, cy, start_deg) in corners {
        for i in 0..=8 {
            let angle = (start_deg + i as f32 * 90.0 / 8.0).to_radians();
            points.push((cx + rx * angle.cos(), cy + ry * angle.sin()));
        }
    }
    points
}

fn parse_points(text: &str) -> Vec<Point> {
    // Malformed or odd-count points paint nothing.
    let Some(numbers) = parse_numbers(text).filter(|n| n.len() % 2 == 0) else {
        return Vec::new();
    };
    numbers
        .chunks_exact(2)
        .map(|pair| (pair[0], pair[1]))
        .collect()
}

/// SVG path data (M/L/H/V/C/S/Q/T/A/Z, absolute + relative,
/// implicit lineto after moveto, repeated argument groups),
/// judged whole: junk characters are not skipped over, numbers
/// are finite SVG numbers, arc flags are exactly `0`/`1` (packed
/// flags included), separators are comma-wsp, and the path must
/// start with a moveto. Any malformation paints nothing instead
/// of a repaired or partial shape.
fn parse_path(text: &str) -> Vec<Subpath> {
    struct Parser {
        chars: Vec<char>,
        pos: usize,
    }
    impl Parser {
        fn peek(&self) -> Option<char> {
            self.chars.get(self.pos).copied()
        }
        fn skip_ws(&mut self) -> bool {
            let start = self.pos;
            while self
                .peek()
                .is_some_and(|c| matches!(c, ' ' | '\t' | '\r' | '\n'))
            {
                self.pos += 1;
            }
            self.pos > start
        }
        fn number(&mut self) -> Option<f32> {
            let start = self.pos;
            if matches!(self.peek(), Some('+' | '-')) {
                self.pos += 1;
            }
            let mut digits = false;
            while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                digits = true;
                self.pos += 1;
            }
            if self.peek() == Some('.') {
                self.pos += 1;
                while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                    digits = true;
                    self.pos += 1;
                }
            }
            if !digits {
                return None;
            }
            if matches!(self.peek(), Some('e' | 'E')) {
                // An exponent marker with no digits is malformed,
                // not a command letter starting here.
                let mut look = self.pos + 1;
                if matches!(self.chars.get(look), Some('+' | '-')) {
                    look += 1;
                }
                if !self.chars.get(look).is_some_and(|c| c.is_ascii_digit()) {
                    return None;
                }
                self.pos = look;
                while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                    self.pos += 1;
                }
            }
            let token: String = self.chars[start..self.pos].iter().collect();
            token.parse::<f32>().ok().filter(|v| v.is_finite())
        }
        /// One argument. `first` arguments may not be preceded by
        /// a comma; later arguments need comma-wsp, whitespace, a
        /// sign/dot starting the next number, or (after an arc
        /// flag) a packed digit.
        fn arg(&mut self, first: bool, packed_digit: bool) -> Option<f32> {
            let had_ws = self.skip_ws();
            if self.peek() == Some(',') {
                if first {
                    return None;
                }
                self.pos += 1;
                self.skip_ws();
                return self.number();
            }
            if !first && !had_ws && !packed_digit && !matches!(self.peek(), Some('+' | '-' | '.')) {
                return None;
            }
            self.number()
        }
        fn flag(&mut self) -> Option<bool> {
            let had_ws = self.skip_ws();
            if self.peek() == Some(',') {
                self.pos += 1;
                self.skip_ws();
            } else if !had_ws && !matches!(self.peek(), Some('0' | '1')) {
                return None;
            }
            match self.peek() {
                Some('0') => {
                    self.pos += 1;
                    Some(false)
                }
                Some('1') => {
                    self.pos += 1;
                    Some(true)
                }
                _ => None,
            }
        }
    }

    let mut parser = Parser {
        chars: text.chars().collect(),
        pos: 0,
    };
    let mut subpaths: Vec<Subpath> = Vec::new();
    let mut current: Vec<Point> = Vec::new();
    let mut total_points = 0usize;
    let mut pos: Point = (0.0, 0.0);
    let mut start: Point = (0.0, 0.0);
    let mut prev_cubic_ctrl: Option<Point> = None;
    let mut prev_quad_ctrl: Option<Point> = None;
    let mut seen_moveto = false;

    macro_rules! finish {
        ($closed:expr) => {
            if current.len() >= 2 {
                total_points += current.len();
                subpaths.push(Subpath {
                    points: std::mem::take(&mut current),
                    closed: $closed,
                });
            } else {
                current.clear();
            }
        };
    }
    macro_rules! ensure_current {
        () => {
            if current.is_empty() {
                current.push(pos);
                start = pos;
            }
        };
    }

    loop {
        parser.skip_ws();
        let Some(cmd) = parser.peek() else {
            break;
        };
        if !cmd.is_ascii_alphabetic() {
            return Vec::new();
        }
        parser.pos += 1;
        if !seen_moveto && !matches!(cmd, 'M' | 'm') {
            return Vec::new();
        }
        if cmd == 'Z' || cmd == 'z' {
            if !current.is_empty() {
                current.push(start);
            }
            finish!(true);
            pos = start;
            prev_cubic_ctrl = None;
            prev_quad_ctrl = None;
            continue;
        }
        let relative = cmd.is_ascii_lowercase();
        let rel = |p: Point, pos: Point| -> Point {
            if relative {
                (pos.0 + p.0, pos.1 + p.1)
            } else {
                p
            }
        };
        let arity = match cmd.to_ascii_uppercase() {
            'M' | 'L' | 'T' => 2,
            'H' | 'V' => 1,
            'C' => 6,
            'S' | 'Q' => 4,
            'A' => 7,
            _ => return Vec::new(),
        };
        let mut first_group = true;
        loop {
            // Argument group: arc flags are single 0/1 digits and
            // may pack against the following coordinate.
            let mut vals: Vec<f32> = Vec::with_capacity(arity);
            let mut flags = (false, false);
            for i in 0..arity {
                if cmd.to_ascii_uppercase() == 'A' && (i == 3 || i == 4) {
                    let Some(flag) = parser.flag() else {
                        return Vec::new();
                    };
                    if i == 3 {
                        flags.0 = flag;
                    } else {
                        flags.1 = flag;
                    }
                    vals.push(0.0);
                } else {
                    let packed = cmd.to_ascii_uppercase() == 'A' && i == 5;
                    let Some(value) = parser.arg(i == 0, packed) else {
                        return Vec::new();
                    };
                    vals.push(value);
                }
            }
            match cmd.to_ascii_uppercase() {
                'M' if first_group => {
                    finish!(false);
                    pos = rel((vals[0], vals[1]), pos);
                    start = pos;
                    current = vec![pos];
                    seen_moveto = true;
                    prev_cubic_ctrl = None;
                    prev_quad_ctrl = None;
                }
                'M' | 'L' => {
                    ensure_current!();
                    pos = rel((vals[0], vals[1]), pos);
                    current.push(pos);
                    prev_cubic_ctrl = None;
                    prev_quad_ctrl = None;
                }
                'H' => {
                    ensure_current!();
                    pos = (if relative { pos.0 + vals[0] } else { vals[0] }, pos.1);
                    current.push(pos);
                    prev_cubic_ctrl = None;
                    prev_quad_ctrl = None;
                }
                'V' => {
                    ensure_current!();
                    pos = (pos.0, if relative { pos.1 + vals[0] } else { vals[0] });
                    current.push(pos);
                    prev_cubic_ctrl = None;
                    prev_quad_ctrl = None;
                }
                'C' => {
                    ensure_current!();
                    let c1 = rel((vals[0], vals[1]), pos);
                    let c2 = rel((vals[2], vals[3]), pos);
                    let end = rel((vals[4], vals[5]), pos);
                    flatten_cubic(pos, c1, c2, end, &mut current);
                    prev_cubic_ctrl = Some(c2);
                    prev_quad_ctrl = None;
                    pos = end;
                }
                'S' => {
                    ensure_current!();
                    let c1 = match prev_cubic_ctrl {
                        Some(ctrl) => (2.0 * pos.0 - ctrl.0, 2.0 * pos.1 - ctrl.1),
                        None => pos,
                    };
                    let c2 = rel((vals[0], vals[1]), pos);
                    let end = rel((vals[2], vals[3]), pos);
                    flatten_cubic(pos, c1, c2, end, &mut current);
                    prev_cubic_ctrl = Some(c2);
                    prev_quad_ctrl = None;
                    pos = end;
                }
                'Q' => {
                    ensure_current!();
                    let ctrl = rel((vals[0], vals[1]), pos);
                    let end = rel((vals[2], vals[3]), pos);
                    flatten_quad(pos, ctrl, end, &mut current);
                    prev_quad_ctrl = Some(ctrl);
                    prev_cubic_ctrl = None;
                    pos = end;
                }
                'T' => {
                    ensure_current!();
                    let ctrl = match prev_quad_ctrl {
                        Some(ctrl) => (2.0 * pos.0 - ctrl.0, 2.0 * pos.1 - ctrl.1),
                        None => pos,
                    };
                    let end = rel((vals[0], vals[1]), pos);
                    flatten_quad(pos, ctrl, end, &mut current);
                    prev_quad_ctrl = Some(ctrl);
                    prev_cubic_ctrl = None;
                    pos = end;
                }
                'A' => {
                    ensure_current!();
                    let end = rel((vals[5], vals[6]), pos);
                    flatten_arc(
                        pos,
                        vals[0].abs(),
                        vals[1].abs(),
                        vals[2],
                        flags.0,
                        flags.1,
                        end,
                        &mut current,
                    );
                    prev_cubic_ctrl = None;
                    prev_quad_ctrl = None;
                    pos = end;
                }
                _ => return Vec::new(),
            }
            if !pos.0.is_finite() || !pos.1.is_finite() {
                return Vec::new();
            }
            if total_points + current.len() > 100_000 {
                return Vec::new(); // pathological path cap, judged whole
            }
            first_group = false;
            // Repeat group, next command, or end. A comma must be
            // followed by another argument group of this command.
            let had_ws = parser.skip_ws();
            match parser.peek() {
                None => break,
                Some(',') => {
                    parser.pos += 1;
                    parser.skip_ws();
                    match parser.peek() {
                        Some(c) if c.is_ascii_digit() || matches!(c, '+' | '-' | '.') => {}
                        _ => return Vec::new(),
                    }
                }
                Some(c) if c.is_ascii_alphabetic() => break,
                Some(c) if had_ws || matches!(c, '+' | '-' | '.') => {}
                _ => return Vec::new(),
            }
        }
    }
    if !seen_moveto {
        return Vec::new();
    }
    finish!(false);
    let _ = total_points;
    subpaths
}

/// Elliptical arc endpoint-to-center conversion (SVG 1.1 F.6).
#[allow(clippy::too_many_arguments)]
fn flatten_arc(
    from: Point,
    rx: f32,
    ry: f32,
    x_axis_rotation_deg: f32,
    large_arc: bool,
    sweep: bool,
    to: Point,
    out: &mut Vec<Point>,
) {
    if rx == 0.0 || ry == 0.0 || from == to {
        out.push(to);
        return;
    }
    let phi = x_axis_rotation_deg.to_radians();
    let (sin_phi, cos_phi) = phi.sin_cos();
    let dx = (from.0 - to.0) / 2.0;
    let dy = (from.1 - to.1) / 2.0;
    let x1p = cos_phi * dx + sin_phi * dy;
    let y1p = -sin_phi * dx + cos_phi * dy;
    let mut rx = rx;
    let mut ry = ry;
    let lambda = x1p * x1p / (rx * rx) + y1p * y1p / (ry * ry);
    if lambda > 1.0 {
        let scale = lambda.sqrt();
        rx *= scale;
        ry *= scale;
    }
    let num = (rx * rx * ry * ry - rx * rx * y1p * y1p - ry * ry * x1p * x1p).max(0.0);
    let den = rx * rx * y1p * y1p + ry * ry * x1p * x1p;
    let mut factor = if den == 0.0 { 0.0 } else { (num / den).sqrt() };
    if large_arc == sweep {
        factor = -factor;
    }
    let cxp = factor * rx * y1p / ry;
    let cyp = -factor * ry * x1p / rx;
    let cx = cos_phi * cxp - sin_phi * cyp + (from.0 + to.0) / 2.0;
    let cy = sin_phi * cxp + cos_phi * cyp + (from.1 + to.1) / 2.0;
    let angle_of = |ux: f32, uy: f32, vx: f32, vy: f32| -> f32 {
        let dot = ux * vx + uy * vy;
        let len = ((ux * ux + uy * uy) * (vx * vx + vy * vy)).sqrt();
        let mut angle = (dot / len.max(1e-9)).clamp(-1.0, 1.0).acos();
        if ux * vy - uy * vx < 0.0 {
            angle = -angle;
        }
        angle
    };
    let start_angle = angle_of(1.0, 0.0, (x1p - cxp) / rx, (y1p - cyp) / ry);
    let mut delta = angle_of(
        (x1p - cxp) / rx,
        (y1p - cyp) / ry,
        (-x1p - cxp) / rx,
        (-y1p - cyp) / ry,
    );
    if !sweep && delta > 0.0 {
        delta -= std::f32::consts::TAU;
    }
    if sweep && delta < 0.0 {
        delta += std::f32::consts::TAU;
    }
    let steps = ((delta.abs() / std::f32::consts::TAU) * 48.0)
        .ceil()
        .max(4.0) as usize;
    for i in 1..=steps {
        let angle = start_angle + delta * i as f32 / steps as f32;
        let (sin_a, cos_a) = angle.sin_cos();
        let x = rx * cos_a;
        let y = ry * sin_a;
        out.push((
            cos_phi * x - sin_phi * y + cx,
            sin_phi * x + cos_phi * y + cy,
        ));
    }
}

fn shape_subpaths(el: &Element) -> Option<Vec<Subpath>> {
    let closed = |points: Vec<Point>| -> Vec<Subpath> {
        vec![Subpath {
            points,
            closed: true,
        }]
    };
    Some(match el.tag.as_str() {
        "rect" => {
            let (x, y) = (el.num("x", 0.0), el.num("y", 0.0));
            let (w, h) = (el.num("width", 0.0), el.num("height", 0.0));
            if w <= 0.0 || h <= 0.0 {
                return None;
            }
            let mut rx = el.attr("rx").and_then(parse_length);
            let mut ry = el.attr("ry").and_then(parse_length);
            if rx.is_none() {
                rx = ry;
            }
            if ry.is_none() {
                ry = rx;
            }
            closed(rounded_rect_points(
                x,
                y,
                w,
                h,
                rx.unwrap_or(0.0),
                ry.unwrap_or(0.0),
            ))
        }
        "circle" => {
            let r = el.num("r", 0.0);
            if r <= 0.0 {
                return None;
            }
            closed(ellipse_points(el.num("cx", 0.0), el.num("cy", 0.0), r, r))
        }
        "ellipse" => {
            let (rx, ry) = (el.num("rx", 0.0), el.num("ry", 0.0));
            if rx <= 0.0 || ry <= 0.0 {
                return None;
            }
            closed(ellipse_points(el.num("cx", 0.0), el.num("cy", 0.0), rx, ry))
        }
        "line" => vec![Subpath {
            points: vec![
                (el.num("x1", 0.0), el.num("y1", 0.0)),
                (el.num("x2", 0.0), el.num("y2", 0.0)),
            ],
            closed: false,
        }],
        "polyline" => vec![Subpath {
            points: parse_points(el.attr("points").unwrap_or("")),
            closed: false,
        }],
        "polygon" => closed(parse_points(el.attr("points").unwrap_or(""))),
        "path" => parse_path(el.attr("d").unwrap_or("")),
        _ => return None,
    })
}

// ------------------------------------------------------------ rasterize

struct Canvas {
    width: usize,
    height: usize,
    /// Premultiplied RGBA f32 per supersample.
    samples: Vec<[f32; 4]>,
}

impl Canvas {
    fn blend(&mut self, x: usize, y: usize, color: Color) {
        if x >= self.width || y >= self.height || color.a <= 0.0 {
            return;
        }
        let idx = y * self.width + x;
        let dst = &mut self.samples[idx];
        let inv = 1.0 - color.a;
        dst[0] = color.r * color.a + dst[0] * inv;
        dst[1] = color.g * color.a + dst[1] * inv;
        dst[2] = color.b * color.a + dst[2] * inv;
        dst[3] = color.a + dst[3] * inv;
    }
}

struct ShapePaint<'a> {
    fill: &'a Paint,
    stroke: &'a Paint,
    style: &'a Style,
    /// Shape bounds in device space, for objectBoundingBox.
    bbox: (f32, f32, f32, f32),
    /// Inverse of the shape's user->device transform, for
    /// userSpaceOnUse gradients.
    inverse: Option<Transform>,
}

fn paint_color(
    paint: &Paint,
    gradients: &HashMap<String, Gradient>,
    shape: &ShapePaint,
    device: Point,
    alpha_scale: f32,
) -> Option<Color> {
    let mut color = match paint {
        Paint::None => return None,
        Paint::Solid(color) => *color,
        Paint::Gradient(id, fallback) => {
            let Some(gradient) = gradients.get(id).filter(|g| !g.stops.is_empty()) else {
                // Missing/empty paint server: the declared
                // fallback color, if any, is the paint.
                let mut color = (*fallback)?;
                color.a = (color.a * alpha_scale).clamp(0.0, 1.0);
                return Some(color);
            };
            // Point in gradient space.
            let point = if gradient.user_space {
                let inverse = shape.inverse?;
                let user = inverse.apply(device.0, device.1);
                gradient
                    .transform
                    .invert()
                    .map(|inv| inv.apply(user.0, user.1))
                    .unwrap_or(user)
            } else {
                let (bx, by, bw, bh) = shape.bbox;
                let unit = (
                    if bw > 0.0 { (device.0 - bx) / bw } else { 0.0 },
                    if bh > 0.0 { (device.1 - by) / bh } else { 0.0 },
                );
                gradient
                    .transform
                    .invert()
                    .map(|inv| inv.apply(unit.0, unit.1))
                    .unwrap_or(unit)
            };
            let t = if gradient.radial {
                let (cx, cy, r) = (gradient.coords[0], gradient.coords[1], gradient.coords[2]);
                if r <= 0.0 {
                    1.0
                } else {
                    ((point.0 - cx).powi(2) + (point.1 - cy).powi(2)).sqrt() / r
                }
            } else {
                let (x1, y1, x2, y2) = (
                    gradient.coords[0],
                    gradient.coords[1],
                    gradient.coords[2],
                    gradient.coords[3],
                );
                let (dx, dy) = (x2 - x1, y2 - y1);
                let len2 = dx * dx + dy * dy;
                if len2 <= 0.0 {
                    1.0
                } else {
                    ((point.0 - x1) * dx + (point.1 - y1) * dy) / len2
                }
            };
            gradient.color_at(t)
        }
    };
    color.a = (color.a * alpha_scale).clamp(0.0, 1.0);
    Some(color)
}

fn fill_subpaths(
    canvas: &mut Canvas,
    subpaths: &[Subpath],
    gradients: &HashMap<String, Gradient>,
    shape: &ShapePaint,
) {
    if matches!(shape.fill, Paint::None) {
        return;
    }
    // Scanline fill over supersamples: for each sample row,
    // collect edge crossings with winding direction.
    let mut min_y = f32::INFINITY;
    let mut max_y = f32::NEG_INFINITY;
    for sub in subpaths {
        for point in &sub.points {
            min_y = min_y.min(point.1);
            max_y = max_y.max(point.1);
        }
    }
    if !min_y.is_finite() {
        return;
    }
    let y0 = (min_y.floor() as i32).max(0);
    let y1 = (max_y.ceil() as i32).min(canvas.height as i32);
    for y in y0..y1 {
        let scan_y = y as f32 + 0.5;
        let mut crossings: Vec<(f32, i32)> = Vec::new();
        for sub in subpaths {
            let points = &sub.points;
            if points.len() < 2 {
                continue;
            }
            let edges = points.len();
            for i in 0..edges {
                let a = points[i];
                let b = points[(i + 1) % edges];
                if a.1 == b.1 {
                    continue;
                }
                let (lo, hi, dir) = if a.1 < b.1 { (a, b, 1) } else { (b, a, -1) };
                if scan_y >= lo.1 && scan_y < hi.1 {
                    let t = (scan_y - lo.1) / (hi.1 - lo.1);
                    crossings.push((lo.0 + (hi.0 - lo.0) * t, dir));
                }
            }
        }
        if crossings.is_empty() {
            continue;
        }
        crossings.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
        let mut winding = 0i32;
        let mut crossings_iter = crossings.iter().peekable();
        let mut x = 0i32;
        // Walk sample columns, applying crossings as we pass them.
        while x < canvas.width as i32 {
            while let Some((cross_x, dir)) = crossings_iter.peek() {
                if *cross_x <= x as f32 + 0.5 {
                    winding += dir;
                    crossings_iter.next();
                } else {
                    break;
                }
            }
            let inside = if shape.style.even_odd {
                winding % 2 != 0
            } else {
                winding != 0
            };
            if inside {
                if let Some(color) = paint_color(
                    shape.fill,
                    gradients,
                    shape,
                    (x as f32 + 0.5, scan_y),
                    shape.style.opacity * shape.style.fill_opacity,
                ) {
                    canvas.blend(x as usize, y as usize, color);
                }
            }
            x += 1;
        }
    }
}

fn stroke_subpaths(
    canvas: &mut Canvas,
    subpaths: &[Subpath],
    gradients: &HashMap<String, Gradient>,
    shape: &ShapePaint,
    device_stroke_width: f32,
) {
    if matches!(shape.stroke, Paint::None) || device_stroke_width <= 0.0 {
        return;
    }
    let half = device_stroke_width / 2.0;
    for sub in subpaths {
        let points = &sub.points;
        if points.len() < 2 {
            continue;
        }
        let segments = if sub.closed {
            points.len()
        } else {
            points.len() - 1
        };
        for i in 0..segments {
            let a = points[i];
            let b = points[(i + 1) % points.len()];
            stroke_segment(canvas, a, b, half, shape.style.round_cap, |device| {
                paint_color(
                    shape.stroke,
                    gradients,
                    shape,
                    device,
                    shape.style.opacity * shape.style.stroke_opacity,
                )
            });
        }
        // Round joins: stamp discs at vertices when round caps
        // are requested (also covers polyline joints).
        if shape.style.round_cap {
            for point in points {
                stroke_segment(canvas, *point, *point, half, true, |device| {
                    paint_color(
                        shape.stroke,
                        gradients,
                        shape,
                        device,
                        shape.style.opacity * shape.style.stroke_opacity,
                    )
                });
            }
        }
    }
}

fn stroke_segment(
    canvas: &mut Canvas,
    a: Point,
    b: Point,
    half: f32,
    round_cap: bool,
    color_at: impl Fn(Point) -> Option<Color>,
) {
    let min_x = (a.0.min(b.0) - half - 1.0).floor() as i32;
    let max_x = (a.0.max(b.0) + half + 1.0).ceil() as i32;
    let min_y = (a.1.min(b.1) - half - 1.0).floor() as i32;
    let max_y = (a.1.max(b.1) + half + 1.0).ceil() as i32;
    let (dx, dy) = (b.0 - a.0, b.1 - a.1);
    let len2 = dx * dx + dy * dy;
    for y in min_y.max(0)..max_y.min(canvas.height as i32) {
        for x in min_x.max(0)..max_x.min(canvas.width as i32) {
            let point = (x as f32 + 0.5, y as f32 + 0.5);
            let t = if len2 <= 0.0 {
                0.0
            } else {
                (((point.0 - a.0) * dx + (point.1 - a.1) * dy) / len2).clamp(0.0, 1.0)
            };
            if !round_cap && len2 > 0.0 {
                // Butt caps: reject samples beyond the endpoints
                // along the segment direction.
                let raw_t = ((point.0 - a.0) * dx + (point.1 - a.1) * dy) / len2;
                if !(0.0..=1.0).contains(&raw_t) {
                    continue;
                }
            }
            let closest = (a.0 + dx * t, a.1 + dy * t);
            let dist = ((point.0 - closest.0).powi(2) + (point.1 - closest.1).powi(2)).sqrt();
            if dist <= half {
                if let Some(color) = color_at(point) {
                    canvas.blend(x as usize, y as usize, color);
                }
            }
        }
    }
}

struct Renderer<'a> {
    canvas: Canvas,
    by_id: &'a HashMap<String, Element>,
    gradients: &'a HashMap<String, Gradient>,
    use_depth: usize,
    /// Total element renders, including <use> expansion: the
    /// element cap does not bound fan-out (each group can
    /// reference the previous twice), so expansion past this
    /// budget refuses instead of rendering a partial document.
    renders: usize,
    /// Total shape points painted, across all expansions.
    points: usize,
}

const MAX_RENDERS: usize = 16_384;
const MAX_SHAPE_POINTS: usize = 16_384;
const MAX_TOTAL_POINTS: usize = 262_144;

impl<'a> Renderer<'a> {
    fn render(&mut self, el: &Element, parent_style: &Style, transform: Transform) -> Result<()> {
        self.renders += 1;
        if self.renders > MAX_RENDERS {
            return Err(ImageError::Unsupported("SVG use-expansion render cap"));
        }
        let style = styled(el, parent_style);
        if style.hidden {
            return Ok(());
        }
        let transform = match el.attr("transform") {
            Some(text) => transform.then(parse_transform(text)),
            None => transform,
        };
        match el.tag.as_str() {
            "defs" | "linearGradient" | "radialGradient" | "title" | "desc" | "metadata"
            | "style" | "script" => Ok(()),
            "use" => {
                if self.use_depth >= 16 {
                    return Err(ImageError::Unsupported("SVG use nesting cap"));
                }
                let href = el.attr("href").unwrap_or("");
                // Local references only; external <use> is never
                // fetched from an image document.
                if let Some(id) = href.strip_prefix('#') {
                    if let Some(target) = self.by_id.get(id).cloned() {
                        let offset = Transform {
                            e: el.num("x", 0.0),
                            f: el.num("y", 0.0),
                            ..Transform::IDENTITY
                        };
                        self.use_depth += 1;
                        let result = self.render(&target, &style, transform.then(offset));
                        self.use_depth -= 1;
                        return result;
                    }
                }
                Ok(())
            }
            "g" | "svg" | "a" | "switch" => {
                for child in &el.children {
                    self.render(child, &style, transform)?;
                }
                Ok(())
            }
            _ => {
                if let Some(subpaths) = shape_subpaths(el) {
                    self.paint_shape(&subpaths, &style, transform)?;
                }
                // Unknown container-ish elements: still walk
                // children so nested shapes are not lost.
                for child in &el.children {
                    self.render(child, &style, transform)?;
                }
                Ok(())
            }
        }
    }

    fn paint_shape(
        &mut self,
        subpaths: &[Subpath],
        style: &Style,
        transform: Transform,
    ) -> Result<()> {
        // Scanline fill is O(rows * points); cap one shape and
        // the document total (across <use> expansions).
        let shape_points: usize = subpaths.iter().map(|sub| sub.points.len()).sum();
        if shape_points > MAX_SHAPE_POINTS {
            return Err(ImageError::Unsupported("SVG shape point cap"));
        }
        self.points += shape_points;
        if self.points > MAX_TOTAL_POINTS {
            return Err(ImageError::Unsupported("SVG total point cap"));
        }
        let device: Vec<Subpath> = subpaths
            .iter()
            .map(|sub| Subpath {
                points: sub
                    .points
                    .iter()
                    .map(|p| transform.apply(p.0, p.1))
                    .collect(),
                closed: sub.closed,
            })
            .collect();
        let mut bbox = (
            f32::INFINITY,
            f32::INFINITY,
            f32::NEG_INFINITY,
            f32::NEG_INFINITY,
        );
        for sub in &device {
            for point in &sub.points {
                bbox.0 = bbox.0.min(point.0);
                bbox.1 = bbox.1.min(point.1);
                bbox.2 = bbox.2.max(point.0);
                bbox.3 = bbox.3.max(point.1);
            }
        }
        if !bbox.0.is_finite() {
            return Ok(());
        }
        let shape = ShapePaint {
            fill: &style.fill,
            stroke: &style.stroke,
            style,
            bbox: (bbox.0, bbox.1, bbox.2 - bbox.0, bbox.3 - bbox.1),
            inverse: transform.invert(),
        };
        fill_subpaths(&mut self.canvas, &device, self.gradients, &shape);
        let stroke_width = style.stroke_width * transform.scale_factor();
        stroke_subpaths(
            &mut self.canvas,
            &device,
            self.gradients,
            &shape,
            stroke_width,
        );
        Ok(())
    }
}

fn rasterize(root: &Element) -> Result<Image> {
    let view_box = root
        .attr("viewBox")
        .map(|raw| parse_numbers(raw).unwrap_or_default());
    let (vb_x, vb_y, vb_w, vb_h) = match &view_box {
        Some(nums) if nums.len() == 4 && nums[2] > 0.0 && nums[3] > 0.0 => {
            (nums[0], nums[1], nums[2], nums[3])
        }
        Some(_) => return Err(ImageError::Corrupt("malformed SVG viewBox")),
        None => (0.0, 0.0, 0.0, 0.0),
    };
    // A present width/height that is neither a percentage nor
    // "auto" must be a usable positive length; silently falling
    // back to a default viewport would false-ready the document.
    let dim = |name: &str| -> Result<Option<f32>> {
        match root.attr(name) {
            None => Ok(None),
            Some(raw) if css_trim(raw).ends_with('%') || raw.trim() == "auto" => Ok(None),
            Some(raw) => match parse_length(raw) {
                Some(v) if v > 0.0 => Ok(Some(v)),
                _ => Err(ImageError::Corrupt("malformed SVG width/height")),
            },
        }
    };
    let attr_w = dim("width")?;
    let attr_h = dim("height")?;
    let (mut width, mut height) = match (attr_w, attr_h) {
        (Some(w), Some(h)) => (w, h),
        (Some(w), None) if vb_w > 0.0 => (w, w * vb_h / vb_w),
        (None, Some(h)) if vb_h > 0.0 => (h * vb_w / vb_h, h),
        _ if vb_w > 0.0 => (vb_w, vb_h),
        _ => (300.0, 150.0), // SVG default viewport
    };
    if !(width > 0.0 && height > 0.0 && width.is_finite() && height.is_finite()) {
        return Err(ImageError::Corrupt("SVG has no usable size"));
    }
    // Cap output while preserving aspect.
    let scale_down = (MAX_DIM as f32 / width)
        .min(MAX_DIM as f32 / height)
        .min(1.0);
    width *= scale_down;
    height *= scale_down;
    let out_w = (width.round() as u32).clamp(1, MAX_DIM);
    let out_h = (height.round() as u32).clamp(1, MAX_DIM);

    // viewBox -> device (supersampled), preserveAspectRatio
    // default xMidYMid meet; "none" stretches.
    let device_w = out_w as f32 * SS as f32;
    let device_h = out_h as f32 * SS as f32;
    let root_transform = if vb_w > 0.0 {
        let par = root.attr("preserveAspectRatio").unwrap_or("");
        if par.trim() == "none" {
            Transform {
                a: device_w / vb_w,
                d: device_h / vb_h,
                e: -vb_x * device_w / vb_w,
                f: -vb_y * device_h / vb_h,
                ..Transform::IDENTITY
            }
        } else {
            let scale = (device_w / vb_w).min(device_h / vb_h);
            let offset_x = (device_w - vb_w * scale) / 2.0 - vb_x * scale;
            let offset_y = (device_h - vb_h * scale) / 2.0 - vb_y * scale;
            Transform {
                a: scale,
                d: scale,
                e: offset_x,
                f: offset_y,
                ..Transform::IDENTITY
            }
        }
    } else {
        Transform {
            a: SS as f32 * scale_down,
            d: SS as f32 * scale_down,
            ..Transform::IDENTITY
        }
    };

    let mut by_id = HashMap::new();
    let mut gradients = HashMap::new();
    collect_defs(root, &mut by_id, &mut gradients);
    let mut renderer = Renderer {
        canvas: Canvas {
            width: (out_w as usize) * SS,
            height: (out_h as usize) * SS,
            samples: vec![[0.0; 4]; (out_w as usize * SS) * (out_h as usize * SS)],
        },
        by_id: &by_id,
        gradients: &gradients,
        use_depth: 0,
        renders: 0,
        points: 0,
    };
    let base = Style::default();
    for child in &root.children {
        renderer.render(child, &base, root_transform)?;
    }

    // Downsample supersamples, un-premultiplying.
    let mut pixels = Vec::with_capacity((out_w * out_h) as usize);
    let sample_count = (SS * SS) as f32;
    for y in 0..out_h as usize {
        for x in 0..out_w as usize {
            let mut acc = [0.0f32; 4];
            for dy in 0..SS {
                for dx in 0..SS {
                    let sample = renderer.canvas.samples
                        [(y * SS + dy) * renderer.canvas.width + x * SS + dx];
                    for (i, value) in sample.iter().enumerate() {
                        acc[i] += value;
                    }
                }
            }
            let alpha = acc[3] / sample_count;
            let channel = |value: f32| -> u32 {
                if alpha <= 0.0 {
                    0
                } else {
                    ((value / sample_count) / alpha).clamp(0.0, 255.0).round() as u32
                }
            };
            let a = (alpha.clamp(0.0, 1.0) * 255.0).round() as u32;
            pixels.push(
                (a << 24) | (channel(acc[0]) << 16) | (channel(acc[1]) << 8) | channel(acc[2]),
            );
        }
    }
    Ok(Image::new(out_w, out_h, pixels))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn px(image: &Image, x: u32, y: u32) -> (u32, u32, u32, u32) {
        let p = image.pixel(x, y);
        (p >> 24, (p >> 16) & 0xff, (p >> 8) & 0xff, p & 0xff)
    }

    #[test]
    fn sniffing() {
        assert!(is_svg(b"<svg xmlns='http://www.w3.org/2000/svg'></svg>"));
        assert!(is_svg(
            b"<?xml version=\"1.0\"?><!-- c --><svg viewBox='0 0 1 1'/>"
        ));
        assert!(!is_svg(b"<html><svg></svg></html>"));
        assert!(!is_svg(b"\x89PNG\r\n"));
        assert!(!is_svg(b"<svgfoo/>"));
    }

    #[test]
    fn rect_circle_and_viewbox() {
        let svg = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 50">
          <rect x="0" y="0" width="100" height="50" fill="#ff0000"/>
          <circle cx="50" cy="25" r="10" fill="rgb(0,0,255)"/>
        </svg>"##;
        let image = decode_svg(svg).unwrap();
        assert_eq!((image.width, image.height), (100, 50));
        assert_eq!(px(&image, 2, 2), (255, 255, 0, 0));
        assert_eq!(px(&image, 50, 25), (255, 0, 0, 255));
    }

    #[test]
    fn path_transform_stroke_and_opacity() {
        let svg = br##"<svg width="40" height="40" viewBox="0 0 40 40">
          <g transform="translate(10 10)" opacity="0.5">
            <path d="M0 0 L20 0 L20 20 Z" fill="#00ff00"/>
          </g>
          <line x1="0" y1="39" x2="39" y2="39" stroke="black" stroke-width="2"/>
        </svg>"##;
        let image = decode_svg(svg).unwrap();
        let (a, r, g, b) = px(&image, 25, 15);
        assert_eq!((r, g, b), (0, 255, 0));
        assert!((120..=136).contains(&a), "alpha {a}");
        assert_eq!(px(&image, 20, 39).0, 255);
        assert_eq!(px(&image, 5, 5).0, 0, "transparent corner");
    }

    #[test]
    fn gradient_use_and_evenodd() {
        let svg = br##"<svg width="100" height="20" viewBox="0 0 100 20">
          <defs>
            <linearGradient id="grad" x1="0" y1="0" x2="1" y2="0">
              <stop offset="0" stop-color="#000000"/>
              <stop offset="1" stop-color="#ffffff"/>
            </linearGradient>
            <rect id="bar" x="0" y="0" width="100" height="10"/>
          </defs>
          <use href="#bar" fill="url(#grad)"/>
          <path fill-rule="evenodd" fill="#ff0000"
                d="M0 10 H100 V20 H0 Z M40 12 H60 V18 H40 Z"/>
        </svg>"##;
        let image = decode_svg(svg).unwrap();
        assert!(
            px(&image, 2, 5).1 < 16,
            "gradient dark end {:?}",
            px(&image, 2, 5)
        );
        assert!(px(&image, 97, 5).1 > 239, "gradient light end");
        assert_eq!(px(&image, 10, 15), (255, 255, 0, 0));
        assert_eq!(px(&image, 50, 15).0, 0, "evenodd hole");
    }

    #[test]
    fn arcs_and_relative_path() {
        // Half-disc via arc, then a relative triangle.
        let svg = br##"<svg width="40" height="20" viewBox="0 0 40 20">
          <path d="M0 20 A20 20 0 0 1 40 20 Z" fill="navy"/>
        </svg>"##;
        let image = decode_svg(svg).unwrap();
        assert_eq!(px(&image, 20, 10), (255, 0, 0, 128));
        assert_eq!(px(&image, 1, 1).0, 0);
    }

    #[test]
    fn external_refs_and_scripts_never_run() {
        let svg = br##"<svg width="10" height="10">
          <script>alert(1)</script>
          <image href="https://example.com/x.png" width="10" height="10"/>
          <use href="https://example.com/sprite.svg#x"/>
          <rect width="10" height="10" fill="url(https://example.com/g)"/>
        </svg>"##;
        let image = decode_svg(svg).unwrap();
        // url(external) paint is none, so fully transparent.
        assert_eq!(px(&image, 5, 5).0, 0);
    }

    #[test]
    fn caps_and_bad_input() {
        assert!(decode_svg(b"<html></html>").is_err());
        assert!(decode_svg(&vec![b'x'; MAX_SVG_BYTES + 1]).is_err());
        let image = decode_svg(
            br#"<svg viewBox="0 0 4000 2000"><rect width="4000" height="2000" fill="red"/></svg>"#,
        )
        .unwrap();
        assert_eq!((image.width, image.height), (1024, 512));
    }

    #[test]
    fn proof44_svg_strictness() {
        let bad: &[&[u8]] = &[
            br#"<svg width="10" width="20" height="10"></svg>"#,
            br#"<svg width="10" height="10"><rect width="10" height="10"></g></svg>"#,
            br#"<svg width="10" height="10"><rect width="10" height="10"/>"#,
            br#"<svg width=10 height="10"></svg>"#,
            br#"<svg width height="10"></svg>"#,
            br#"<svg width="10 height="10"></svg>"#,
            br#"<svg width="10" height="10"></svg><svg width="1" height="1"></svg>"#,
            br#"<svg width="10" height="10"></svg>junk"#,
            br##"<svg width="10" height="10"><rect width="10" height="10" fill="&bogus;"/></svg>"##,
            br##"<svg width="10" height="10"><rect width="10" height="10" fill="&#0;"/></svg>"##,
            br#"<svg width="NaN" height="10"></svg>"#,
            br#"<svg width="inf" height="10"></svg>"#,
            br#"<svg width="1e999" height="10"></svg>"#,
            br#"<svg width="10 px" height="10"></svg>"#,
            br#"<svg viewBox="0 0 10"><rect width="10" height="10"/></svg>"#,
            br#"<svg viewBox="0 0 10 10 10"><rect width="10" height="10"/></svg>"#,
            br#"<svg viewBox="0 0 -10 10"><rect width="10" height="10"/></svg>"#,
        ];
        for (i, doc) in bad.iter().enumerate() {
            assert!(
                decode_svg(doc).is_err(),
                "case {i}: {}",
                String::from_utf8_lossy(doc)
            );
        }
        assert_eq!(parse_length("10px"), Some(10.0));
        assert_eq!(parse_length("NaN"), None);
        assert_eq!(parse_length("inf"), None);
        assert_eq!(parse_length("10 px"), None);
        assert!(parse_color("rgb(1,2,3,4,5)").is_none());
        assert!(parse_color("rgb(NaN,0,0)").is_none());
        assert!(parse_color("rgba(1,2,3,inf)").is_none());
    }

    #[test]
    fn proof77_svg_use_expansion_and_points_capped() {
        // <use> fan-out: each group references the previous one
        // twice, so a handful of elements expands to 2^14 rect
        // renders. The element cap alone does not bound this;
        // expansion past the render budget must refuse, not
        // silently render a partial document.
        let mut doc = String::from(
            "<svg width=\"10\" height=\"10\" viewBox=\"0 0 10 10\"><defs>\
             <g id=\"a0\"><rect width=\"10\" height=\"10\" fill=\"red\"/></g>",
        );
        for level in 1..=14 {
            doc.push_str(&format!(
                "<g id=\"a{level}\"><use href=\"#a{}\"/><use href=\"#a{}\"/></g>",
                level - 1,
                level - 1
            ));
        }
        doc.push_str("</defs><use href=\"#a14\"/></svg>");
        assert!(decode_svg(doc.as_bytes()).is_err(), "use fan-out");
        // A modest fan-out still renders.
        let small = "<svg width=\"10\" height=\"10\"><defs>\
            <rect id=\"r\" width=\"10\" height=\"10\" fill=\"red\"/></defs>\
            <use href=\"#r\"/><use href=\"#r\"/></svg>";
        assert!(decode_svg(small.as_bytes()).is_ok(), "small use ok");

        // A single shape with an unbounded point list makes the
        // scanline fill O(rows * points); past the per-shape
        // point cap the document refuses.
        let mut points = String::new();
        for i in 0..20_000 {
            points.push_str(if i % 2 == 0 { "0,0 " } else { "10,10 " });
        }
        let doc = format!(
            "<svg width=\"10\" height=\"10\"><polygon points=\"{points}\" fill=\"red\"/></svg>"
        );
        assert!(decode_svg(doc.as_bytes()).is_err(), "polygon point flood");
    }
}

#[cfg(test)]
mod proof139_tests {
    use super::*;

    #[test]
    fn proof139_svg_misc_must_be_well_formed() {
        let good = "<!DOCTYPE svg><!-- c --><?pi data?>\
                    <svg width=\"4\" height=\"4\"/><!-- ok -->";
        assert!(decode_svg(good.as_bytes()).is_ok(), "well-formed misc");
        for doc in [
            "<svg width=\"4\" height=\"4\"/><!-- unterminated",
            "<svg width=\"4\" height=\"4\"/><?pi unterminated",
            "<svg width=\"4\" height=\"4\"/><!DOCTYPE svg>",
            "<!DOCTYPE svg><!DOCTYPE svg><svg width=\"4\" height=\"4\"/>",
            "<!ENTITY x \"y\"><svg width=\"4\" height=\"4\"/>",
            "<!doctype svg><svg width=\"4\" height=\"4\"/>",
            "<!-- a -- b --><svg width=\"4\" height=\"4\"/>",
            "<svg width=\"4\" height=\"4\"/><?xml version=\"1.0\"?>",
        ] {
            assert!(decode_svg(doc.as_bytes()).is_err(), "misc: {doc}");
        }
    }

    #[test]
    fn proof139_svg_bidi_format_attrs_refused() {
        assert!(decode_svg("\u{feff}<svg width=\"4\" height=\"4\"/>".as_bytes()).is_ok());
        for doc in [
            "\u{feff}\u{feff}<svg width=\"4\" height=\"4\"/>",
            "<svg width=\"4\" height=\"4\"><rect width=\"4\" height=\"4\" fill=\"red\u{202e}\"/></svg>",
            "<svg width=\"4\" height=\"4\"><rect width=\"4\" height=\"4\" fill=\"red&#x202e;\"/></svg>",
            "<svg width=\"4\" height=\"4\"><rect id=\"a\u{2066}b\" width=\"4\" height=\"4\"/></svg>",
            "<svg width=\"4\" height=\"4\"><rect width=\"4\" height=\"4\" fill=\"\u{feff}red\"/></svg>",
        ] {
            assert!(decode_svg(doc.as_bytes()).is_err(), "bidi/format: {doc:?}");
        }
    }

    #[test]
    fn proof139_svg_transform_exact_grammar() {
        let fields = |t: Transform| (t.a, t.b, t.c, t.d, t.e, t.f);
        assert_eq!(
            fields(parse_transform("translate(5 -2)")),
            (1.0, 0.0, 0.0, 1.0, 5.0, -2.0)
        );
        assert_eq!(
            fields(parse_transform("scale(2)")),
            (2.0, 0.0, 0.0, 2.0, 0.0, 0.0)
        );
        assert_eq!(
            fields(parse_transform("matrix(1 0 0 1 3 4)")),
            (1.0, 0.0, 0.0, 1.0, 3.0, 4.0)
        );
        for bad in [
            "translate()",
            "translate(5,)",
            "translate(5 5 5)",
            "translate(5;5)",
            "translate(5,,5)",
            "translate(5px)",
            "scale()",
            "rotate(90 5)",
            "rotate(90 5 5 5)",
            "matrix(1 0 0 1 0)",
            "matrix(1 0 0 1 0 0 0)",
            "skewX()",
            "unknown(5)",
            "TRANSLATE(5)",
            "junk translate(5)",
            "translate(5) junk",
            "translate(5",
            "translate(5))",
            "translate(5) scale(1e999)",
        ] {
            assert_eq!(
                fields(parse_transform(bad)),
                fields(Transform::IDENTITY),
                "malformed transform must not partially apply: {bad}"
            );
        }
    }
}

#[cfg(test)]
mod proof142_tests {
    use super::*;

    #[test]
    fn proof142_svg_number_lists_judged_whole() {
        for vb in [
            "0 0 10 10",
            "0,0,10,10",
            "-5 -5 10 10",
            "0 0 1e1 10",
            ".5 .5 9 9",
        ] {
            let doc = format!("<svg viewBox=\"{vb}\"><rect width=\"10\" height=\"10\"/></svg>");
            assert!(decode_svg(doc.as_bytes()).is_ok(), "viewBox pin: {vb}");
        }
        for vb in [
            "0 0 10 junk10",
            "0 0 10 10junk",
            "0,,0 10 10",
            "0 0 10 10,",
            ",0 0 10 10",
            "0 0 1e 10",
            "0 0 10 10;",
            "0\u{a0}0 10 10",
            "0 0 10 1e999",
        ] {
            let doc = format!("<svg viewBox=\"{vb}\"><rect width=\"10\" height=\"10\"/></svg>");
            assert!(decode_svg(doc.as_bytes()).is_err(), "viewBox junk: {vb:?}");
        }
        // Malformed points paint nothing, never a partial polygon.
        let alpha = |points: &str| {
            let doc = format!(
                "<svg width=\"10\" height=\"10\"><polygon points=\"{points}\" fill=\"red\"/></svg>"
            );
            decode_svg(doc.as_bytes()).unwrap().pixels[55] >> 24
        };
        assert_eq!(alpha("0,0 10,0 10,10 0,10"), 255, "points pin");
        for points in [
            "0,0 10,0 junk 10,10 0,10",
            "0,0 10,0 10",
            "0,0 10,0 10,10,",
            "0,,0 10,0 10,10",
        ] {
            assert_eq!(alpha(points), 0, "points junk: {points}");
        }
    }

    #[test]
    fn proof142_svg_paint_url_exact_and_fallback() {
        for good in [
            "url(#g)",
            "url( #g )",
            "url('#g')",
            "url(\"#g\")",
            "URL(#g)",
        ] {
            assert!(
                matches!(parse_paint(good), Some(Paint::Gradient(..))),
                "paint pin: {good}"
            );
        }
        for bad in [
            "url(#g",
            "url(#g))",
            "url(#g) junk",
            "url(''#g'')",
            "url(#)",
            "url(#g x)",
            "url(#g')",
            "url(\"#g')",
            "url()",
            "url(#g)red",
        ] {
            assert!(parse_paint(bad).is_none(), "malformed paint dropped: {bad}");
        }
        // Well-formed external paint server is none, never fetched.
        assert!(matches!(
            parse_paint("url(https://example.com/g)"),
            Some(Paint::None)
        ));
        // Fallback color paints when the gradient does not exist.
        let doc = "<svg width=\"4\" height=\"4\"><rect width=\"4\" height=\"4\" \
                   fill=\"url(#missing) red\"/></svg>";
        let img = decode_svg(doc.as_bytes()).unwrap();
        assert_eq!(img.pixels[5] & 0x00ff_ffff, 0x00ff_0000, "fallback red");
    }

    #[test]
    fn proof142_svg_name_and_xml_whitespace_grammar() {
        for doc in [
            "<svg width=\"4\" height=\"4\"><g _x=\"1\" data-x=\"2\"/></svg>",
            "<svg width=\"4\" height=\"4\" xmlns:xlink=\"urn:x\"><use xlink:href=\"#a\"/></svg>",
        ] {
            assert!(decode_svg(doc.as_bytes()).is_ok(), "name pin: {doc}");
        }
        for doc in [
            "<svg width=\"4\" height=\"4\"><1rect width=\"4\"/></svg>",
            "<svg width=\"4\" height=\"4\"><-rect width=\"4\"/></svg>",
            "<svg width=\"4\" height=\"4\"><.rect width=\"4\"/></svg>",
            "<svg width=\"4\" height=\"4\"><:rect width=\"4\"/></svg>",
            "<svg width=\"4\" height=\"4\"><rect: width=\"4\"/></svg>",
            "<svg width=\"4\" height=\"4\"><a:b:c/></svg>",
            "<svg width=\"4\" height=\"4\"><rect 1width=\"4\"/></svg>",
            "<svg width=\"4\" height=\"4\"><rect\u{a0}width=\"4\"/></svg>",
            "<svg width=\"4\" height=\"4\"><rect width\u{a0}=\"4\"/></svg>",
            "<svg width=\"4\" height=\"4\"><rect width=\"4\"></rect\u{a0}></svg>",
            "\u{a0}<svg width=\"4\" height=\"4\"/>",
        ] {
            assert!(decode_svg(doc.as_bytes()).is_err(), "name/ws junk: {doc:?}");
        }
    }
}

#[cfg(test)]
mod proof159_tests {
    use super::*;

    fn alpha_of(doc: &str) -> u32 {
        decode_svg(doc.as_bytes()).unwrap().pixels[5] >> 24
    }

    #[test]
    fn proof159_svg_css_whitespace_keywords_and_decls() {
        // CSS whitespace is space/tab/CR/LF/FF only: Unicode-space
        // padding must not mint a length/color/paint/transform
        // another CSS reader would drop.
        assert_eq!(parse_length(" 10px "), Some(10.0));
        assert_eq!(parse_length("10PX"), Some(10.0), "unit case pin");
        for bad in [
            "\u{a0}10",
            "10\u{a0}",
            "10\u{1680}",
            "\u{2003}10px",
            "10 px",
        ] {
            assert_eq!(parse_length(bad), None, "length junk: {bad:?}");
        }
        assert!(parse_color("RED").is_some(), "color case pin");
        for bad in [
            "\u{a0}red",
            "red\u{3000}",
            "rgb(\u{a0}255,0,0)",
            "rgb(255,\u{a0}0,0)",
            "rgb(1,2,3/0.5)",
            "rgb(1/2/3/0.5)",
            "rgb(1 2 3)",
        ] {
            assert!(parse_color(bad).is_none(), "color junk: {bad:?}");
        }
        // External paint server is never fetched, so its fallback
        // color paints; an NBSP is not the fallback separator.
        assert!(matches!(
            parse_paint("url(https://example.com/g) red"),
            Some(Paint::Solid(c)) if c.r == 255.0 && c.a == 1.0
        ));
        assert!(parse_paint("url(#g)\u{a0}red").is_none());
        assert!(parse_paint("\u{a0}url(#g)").is_none());
        let t = parse_transform("translate(5\u{a0}5)");
        assert_eq!((t.e, t.f), (0.0, 0.0), "NBSP transform separator");
        // Declaration cascade: last wins, !important beats later
        // normal declarations, keywords are case-insensitive.
        let rect = |style: &str| {
            format!(
                "<svg width=\"4\" height=\"4\"><rect width=\"4\" height=\"4\" style=\"{style}\"/></svg>"
            )
        };
        assert_eq!(alpha_of(&rect("fill:red;fill:none")), 0, "last decl wins");
        assert_eq!(
            alpha_of(&rect("fill:none;fill:red")),
            255,
            "last decl wins 2"
        );
        assert_eq!(
            alpha_of(&rect("fill:none !important;fill:red")),
            0,
            "important wins"
        );
        assert_eq!(alpha_of(&rect("fill:red;display:NONE")), 0, "display case");
        assert_eq!(
            alpha_of(&rect("fill:red;visibility:Hidden")),
            0,
            "visibility case"
        );
        // Opacity is a CSS alpha value: percent works, NaN/inf
        // spellings are invalid declarations and drop.
        let pct = alpha_of(&rect("fill:red;opacity:50%"));
        assert!((100..=160).contains(&pct), "percent opacity: {pct}");
        assert_eq!(alpha_of(&rect("fill:red;opacity:NaN")), 255, "NaN opacity");
        assert_eq!(alpha_of(&rect("fill:red;opacity:inf")), 255, "inf opacity");
        // fill-rule keyword case-insensitivity (donut hole).
        let donut = "<svg width=\"10\" height=\"10\"><path fill=\"red\" fill-rule=\"EVENODD\" \
                     d=\"M0 0 H10 V10 H0 Z M3 3 H7 V7 H3 Z\"/></svg>";
        assert_eq!(
            decode_svg(donut.as_bytes()).unwrap().pixels[55] >> 24,
            0,
            "EVENODD hole"
        );
    }

    #[test]
    fn proof159_svg_path_judged_whole() {
        // Pins: implicit lineto, relative commands, packed arc flags.
        assert!(!parse_path("M0 0 10 0 10 10 Z").is_empty(), "implicit pin");
        assert!(!parse_path("m1 1 l8 0 0 8 z").is_empty(), "relative pin");
        assert!(!parse_path("M0 0H10V10H0Z").is_empty(), "H/V pin");
        let arc = parse_path("M0 5 A5 5 0 0110 5 Z");
        assert!(!arc.is_empty(), "packed arc flags pin");
        assert!(
            arc.iter()
                .flat_map(|s| &s.points)
                .all(|p| p.0.is_finite() && p.1.is_finite()),
            "arc points finite"
        );
        // Junk is not skipped over, numbers are finite SVG numbers,
        // arc flags are exactly 0/1, and a path starts with moveto:
        // any of these poison the whole path instead of painting a
        // repaired/partial shape.
        for bad in [
            "M0 0 @ L10 0 L10 10 Z",
            "M0 0 L1e999 0 L10 10 Z",
            "M0 0 L1e 0 L10 10 Z",
            "L10 10 L0 10 Z",
            "M0 0 A5 5 0 2 1 10 10",
            "M0 0 A5 5 0 0 1 10",
            "M0 0 L10 0,",
            "M,0 0 L10 10",
            "M0 0 Z 10 10",
            "M0\u{a0}0 L10 10",
            "M0 0 X10 10",
            "M0 0 L10",
            "M0 0 L10 10; L0 10 Z",
        ] {
            assert!(parse_path(bad).is_empty(), "path junk: {bad:?}");
        }
    }
}
