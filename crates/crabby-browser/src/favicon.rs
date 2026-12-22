//! Leap-19 real favicon pipeline: discovery, fetch, decode,
//! thumbnail, and bounded storage for reading-list tiles
//! (replacing the generated initial/hue tile when a real
//! icon was captured; the tile remains the honest fallback).
//!
//! Discovery ranks `<link rel=icon|shortcut icon|
//! apple-touch-icon|mask-icon>` candidates by declared size
//! (closest to 48px, at least 32 preferred) and type
//! (PNG, then SVG, then ICO, then JPEG/GIF/WebP), resolves
//! them against the document base, and refuses script/blob
//! schemes. Fetch goes through the engine binary-subresource
//! path, so cookie, third-party, cache, redirect and
//! private-host rules apply exactly as for `<img>`. The
//! origin `/favicon.ico` is the last resort for http/https
//! pages that declare nothing.
//!
//! Decode sniffs bytes, never the declared type: PNG/JPEG/
//! GIF/WebP/BMP/SVG via the render crate, ICO via the own
//! container parser below (PNG entries and BMP/DIB entries
//! with XOR + AND masks). Encoded input is capped, decoded
//! geometry is capped before thumbnailing, the stored form
//! is a re-encoded PNG thumbnail (<=48px) pinned by SHA-256,
//! so a corrupt or hand-edited profile field is detected on
//! load and the favicon dropped alone. Nothing here runs
//! script, follows a `data:` body beyond the image cap, or
//! stores credentials (source URLs are display-cleaned and
//! credential-bearing URLs refused).

use crate::engine::{fetch_binary_from, resolve_url, Document, Element, Node};
use crate::library::clean_display_text;

pub const MAX_FAVICON_BYTES: usize = 256 * 1024;
pub const MAX_FAVICON_DIM: u32 = 512;
pub const FAVICON_THUMB_PX: u32 = 48;
pub const MAX_FAVICON_CANDIDATES: usize = 8;
/// Base64 ceiling for the stored PNG thumbnail. A 48x48 PNG
/// is far below this; the cap stops profile bloat.
pub const MAX_FAVICON_B64_CHARS: usize = 96 * 1024;

/// A captured favicon: re-encoded PNG thumbnail plus the
/// provenance needed to label it honestly in the UI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Favicon {
    pub source_url: String,
    pub width: u32,
    pub height: u32,
    pub png_base64: String,
    pub sha256: String,
}

impl Favicon {
    /// Decode the stored thumbnail, verifying the SHA-256 pin
    /// and geometry. `None` on any mismatch (never panic,
    /// never paint unverified bytes).
    pub fn image(&self) -> Option<render::Image> {
        if self.width == 0
            || self.height == 0
            || self.width > FAVICON_THUMB_PX
            || self.height > FAVICON_THUMB_PX
            || self.png_base64.len() > MAX_FAVICON_B64_CHARS
        {
            return None;
        }
        let png = base64_decode(&self.png_base64)?;
        if crate::downloads::sha256_hex(&png) != self.sha256 {
            return None;
        }
        let img = render::decode_image(&png).ok()?;
        (img.width == self.width && img.height == self.height && img.is_consistent()).then_some(img)
    }

    pub fn data_uri(&self) -> String {
        format!("data:image/png;base64,{}", self.png_base64)
    }

    /// Validate a stored (profile) favicon. Same checks as
    /// [`Self::image`] plus a storable source URL.
    pub fn from_stored(
        source_url: &str,
        width: u32,
        height: u32,
        sha256: &str,
        png_base64: &str,
    ) -> Option<Favicon> {
        let source_url = clean_source_url(source_url)?;
        if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let fav = Favicon {
            source_url,
            width,
            height,
            png_base64: png_base64.to_string(),
            sha256: sha256.to_ascii_lowercase(),
        };
        fav.image().map(|_| fav)
    }
}

fn clean_source_url(url: &str) -> Option<String> {
    let cleaned = clean_display_text(url, 2048);
    if cleaned.is_empty() || cleaned.contains('@') && cleaned.contains("://") {
        // Credential-bearing (or email-like authority) URLs
        // never persist as provenance.
        let authority = cleaned.split("://").nth(1).unwrap_or("");
        if authority.split('/').next().unwrap_or("").contains('@') {
            return None;
        }
        if cleaned.is_empty() {
            return None;
        }
    }
    let lower = cleaned.to_ascii_lowercase();
    if lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("file://")
        || lower.starts_with("data:image/")
    {
        // A data: source is the icon body itself; keep only
        // the scheme label, never the payload, in storage.
        if lower.starts_with("data:") {
            return Some("data:image (inline icon)".to_string());
        }
        Some(cleaned)
    } else {
        None
    }
}

fn rel_is_icon(rel: &str) -> Option<u32> {
    // Rank: plain icon best, then shortcut icon, then
    // apple-touch-icon (usually large PNG), then mask-icon.
    let tokens: Vec<String> = rel
        .split_whitespace()
        .map(|t| t.to_ascii_lowercase())
        .collect();
    if tokens.iter().any(|t| t == "mask-icon") {
        Some(3)
    } else if tokens
        .iter()
        .any(|t| t == "apple-touch-icon" || t == "apple-touch-icon-precomposed")
    {
        Some(2)
    } else if tokens.iter().any(|t| t == "icon") {
        if tokens.iter().any(|t| t == "shortcut") {
            Some(1)
        } else {
            Some(0)
        }
    } else {
        None
    }
}

fn declared_size(sizes: Option<&str>) -> Option<u32> {
    // `sizes="32x32 16x16"` or `sizes="any"` (SVG).
    let sizes = sizes?;
    if sizes.trim().eq_ignore_ascii_case("any") {
        return Some(FAVICON_THUMB_PX);
    }
    sizes
        .split_whitespace()
        .filter_map(|part| {
            let (w, h) = part.split_once(['x', 'X'])?;
            let w: u32 = w.parse().ok()?;
            let h: u32 = h.parse().ok()?;
            Some(w.min(h))
        })
        .filter(|n| *n > 0 && *n <= 1024)
        .min_by_key(|n| (*n as i64 - FAVICON_THUMB_PX as i64).abs())
}

fn type_rank(type_attr: Option<&str>, href: &str) -> u32 {
    let hint = type_attr.unwrap_or("").to_ascii_lowercase();
    let path = href
        .split(['?', '#'])
        .next()
        .unwrap_or(href)
        .to_ascii_lowercase();
    if hint.contains("png") || path.ends_with(".png") {
        0
    } else if hint.contains("svg") || path.ends_with(".svg") {
        1
    } else if hint.contains("icon") || path.ends_with(".ico") {
        2
    } else if hint.contains("jpeg") || path.ends_with(".jpg") || path.ends_with(".jpeg") {
        3
    } else if hint.contains("gif") || path.ends_with(".gif") {
        4
    } else if hint.contains("webp") || path.ends_with(".webp") {
        5
    } else {
        6
    }
}

/// Ranked favicon candidate URLs declared by the document
/// (best first, deduped, capped). Empty when the page
/// declares no usable icon.
pub fn discover_candidates(doc: &Document) -> Vec<String> {
    let mut scored: Vec<(u32, i64, u32, usize, String)> = Vec::new();
    fn walk(
        el: &Element,
        base: &str,
        order: &mut usize,
        out: &mut Vec<(u32, i64, u32, usize, String)>,
    ) {
        if el.tag == "link" {
            if let (Some(rank), Some(href)) =
                (el.attr("rel").and_then(rel_is_icon), el.attr("href"))
            {
                let href = href.trim();
                if !href.is_empty() {
                    if let Some(url) = resolve_url(base, href) {
                        let lower = url.to_ascii_lowercase();
                        if lower.starts_with("http://")
                            || lower.starts_with("https://")
                            || lower.starts_with("file://")
                            || lower.starts_with("data:image/")
                        {
                            let size = declared_size(el.attr("sizes"));
                            // Prefer >=32 closest to 48; unknown
                            // sizes sit between known-good and
                            // known-tiny.
                            let size_penalty = match size {
                                Some(n) if n >= 32 => (n as i64 - 48).abs(),
                                Some(n) => 100 + (32 - n as i64),
                                None => 60,
                            };
                            out.push((
                                rank,
                                size_penalty,
                                type_rank(el.attr("type"), href),
                                *order,
                                url,
                            ));
                        }
                    }
                }
            }
            *order += 1;
        }
        for child in &el.children {
            if let Node::Element(e) = child {
                walk(e, base, order, out);
            }
        }
    }
    walk(&doc.root, &doc.base_url.clone(), &mut 0, &mut scored);
    scored.sort_by(|a, b| (a.0, a.1, a.2, a.3).cmp(&(b.0, b.1, b.2, b.3)));
    let mut out: Vec<String> = Vec::new();
    for (_, _, _, _, url) in scored {
        if !out.contains(&url) {
            out.push(url);
        }
        if out.len() >= MAX_FAVICON_CANDIDATES {
            break;
        }
    }
    out
}

/// Origin `/favicon.ico` fallback for http/https pages.
pub fn fallback_url(page_url: &str) -> Option<String> {
    let parsed = crate::url::parse_absolute(page_url)?;
    if parsed.scheme != "http" && parsed.scheme != "https" {
        return None;
    }
    let port = parsed.port.map(|p| format!(":{p}")).unwrap_or_default();
    Some(format!(
        "{}://{}{}/favicon.ico",
        parsed.scheme, parsed.host, port
    ))
}

/// Decode + thumbnail + pin one fetched icon body. `None`
/// for oversize, undecodable, over-geometry, or fully
/// transparent icons (a blank tile would be a lie).
pub fn capture(source_url: &str, bytes: &[u8]) -> Option<Favicon> {
    if bytes.is_empty() || bytes.len() > MAX_FAVICON_BYTES {
        return None;
    }
    let source_url = clean_source_url(source_url)?;
    let img = decode_icon(bytes)?;
    if img.width == 0
        || img.height == 0
        || img.width > MAX_FAVICON_DIM
        || img.height > MAX_FAVICON_DIM
        || !img.is_consistent()
    {
        return None;
    }
    if img.pixels.iter().all(|px| (px >> 24) == 0) {
        return None;
    }
    let thumb = img.thumbnail(FAVICON_THUMB_PX, FAVICON_THUMB_PX);
    if thumb.is_empty() || !thumb.is_consistent() {
        return None;
    }
    let png = crabby_suite_ui::png::encode_png_rgba(&thumb.pixels, thumb.width, thumb.height);
    let png_base64 = base64_encode(&png);
    if png_base64.len() > MAX_FAVICON_B64_CHARS {
        return None;
    }
    Some(Favicon {
        source_url,
        width: thumb.width,
        height: thumb.height,
        sha256: crate::downloads::sha256_hex(&png),
        png_base64,
    })
}

/// Fetch the best declared icon for a loaded document
/// (synchronous, like every engine fetch; labeled in
/// GAPS). Tries at most four candidates, then the origin
/// fallback. Failures are silent `None` -- the generated
/// tile stays, nothing is faked.
pub fn fetch_for_document(doc: &Document) -> Option<Favicon> {
    let mut candidates = discover_candidates(doc);
    if let Some(fallback) = fallback_url(&doc.source_url) {
        if !candidates.contains(&fallback) {
            candidates.push(fallback);
        }
    }
    for url in candidates.into_iter().take(5) {
        if let Ok((final_url, _mime, bytes)) = fetch_binary_from(&url, Some(&doc.source_url)) {
            if let Some(fav) = capture(&final_url, &bytes) {
                return Some(fav);
            }
        }
    }
    None
}

fn decode_icon(bytes: &[u8]) -> Option<render::Image> {
    if is_ico(bytes) {
        return decode_ico(bytes);
    }
    render::decode_image(bytes).ok()
}

fn is_ico(bytes: &[u8]) -> bool {
    bytes.len() >= 6
        && bytes[0] == 0
        && bytes[1] == 0
        && (bytes[2] == 1 || bytes[2] == 2)
        && bytes[3] == 0
}

/// ICO container: ICONDIR + entries; each entry is a PNG or
/// a BMP/DIB (BITMAPINFOHEADER with doubled height: XOR
/// color mask followed by 1bpp AND transparency mask).
/// Picks the entry closest to 48px, PNG preferred on ties.
/// Every offset/length is checked; hostile containers
/// return `None`, never panic or over-allocate.
pub fn decode_ico(bytes: &[u8]) -> Option<render::Image> {
    if !is_ico(bytes) {
        return None;
    }
    let count = u16::from_le_bytes([bytes[4], bytes[5]]) as usize;
    if count == 0 || count > 64 {
        return None;
    }
    let mut best: Option<(i64, u32, render::Image)> = None;
    for i in 0..count {
        let entry = 6 + i * 16;
        let Some(e) = bytes.get(entry..entry + 16) else {
            return None;
        };
        let w = if e[0] == 0 { 256 } else { e[0] as u32 };
        let h = if e[1] == 0 { 256 } else { e[1] as u32 };
        let size = u32::from_le_bytes([e[8], e[9], e[10], e[11]]) as usize;
        let offset = u32::from_le_bytes([e[12], e[13], e[14], e[15]]) as usize;
        let Some(data) = bytes.get(offset..offset.checked_add(size)?) else {
            continue;
        };
        let is_png = data.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]);
        let img = if is_png {
            render::decode_image(data).ok()
        } else {
            decode_ico_dib(data, w, h)
        };
        let Some(img) = img else { continue };
        if img.width == 0
            || img.height == 0
            || img.width > MAX_FAVICON_DIM
            || img.height > MAX_FAVICON_DIM
        {
            continue;
        }
        let penalty = (img.width.min(img.height) as i64 - FAVICON_THUMB_PX as i64).abs();
        let kind = if is_png { 0 } else { 1 };
        let better = match &best {
            None => true,
            Some((p, k, _)) => (penalty, kind) < (*p, *k),
        };
        if better {
            best = Some((penalty, kind, img));
        }
    }
    best.map(|(_, _, img)| img)
}

fn decode_ico_dib(data: &[u8], entry_w: u32, entry_h: u32) -> Option<render::Image> {
    if data.len() < 40 {
        return None;
    }
    let header_size = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
    if header_size < 40 || header_size > data.len() {
        return None;
    }
    let width = i32::from_le_bytes([data[4], data[5], data[6], data[7]]);
    let height2 = i32::from_le_bytes([data[8], data[9], data[10], data[11]]);
    let planes = u16::from_le_bytes([data[12], data[13]]);
    let bpp = u16::from_le_bytes([data[14], data[15]]);
    if width <= 0 || height2 <= 0 || planes != 1 {
        return None;
    }
    let (width, height) = (width as u32, (height2 as u32) / 2);
    if width == 0 || height == 0 || width > MAX_FAVICON_DIM || height > MAX_FAVICON_DIM {
        return None;
    }
    // Entry geometry and DIB geometry must agree (256 wraps
    // to 0 in the entry); disagreement is a corrupt icon.
    if (entry_w != 256 && entry_w != width) || (entry_h != 256 && entry_h != height) {
        return None;
    }
    let colors_used = u32::from_le_bytes([data[32], data[33], data[34], data[35]]) as usize;
    let palette_entries = match bpp {
        1 | 4 | 8 => {
            if colors_used == 0 {
                1usize << bpp
            } else {
                colors_used.min(256)
            }
        }
        24 | 32 => 0,
        _ => return None,
    };
    let palette_start = header_size;
    let xor_start = palette_start.checked_add(palette_entries * 4)?;
    if xor_start > data.len() {
        return None;
    }
    let palette: Vec<u32> = (0..palette_entries)
        .map(|i| {
            let o = palette_start + i * 4;
            let (b, g, r) = (data[o] as u32, data[o + 1] as u32, data[o + 2] as u32);
            0xff00_0000 | (r << 16) | (g << 8) | b
        })
        .collect();
    // XOR rows are bottom-up, padded to 4-byte boundaries.
    let xor_row = ((width as usize * bpp as usize + 31) / 32) * 4;
    let xor_len = xor_row.checked_mul(height as usize)?;
    let and_start = xor_start.checked_add(xor_len)?;
    let and_row = ((width as usize + 31) / 32) * 4;
    let and_len = and_row.checked_mul(height as usize)?;
    if and_start.checked_add(and_len)? > data.len() {
        return None;
    }
    let mut pixels = vec![0u32; (width * height) as usize];
    for y in 0..height {
        let src_row = (height - 1 - y) as usize;
        let xor_off = xor_start + src_row * xor_row;
        let and_off = and_start + src_row * and_row;
        for x in 0..width {
            let mut px = match bpp {
                32 => {
                    let o = xor_off + x as usize * 4;
                    let (b, g, r, a) = (
                        data[o] as u32,
                        data[o + 1] as u32,
                        data[o + 2] as u32,
                        data[o + 3] as u32,
                    );
                    (a << 24) | (r << 16) | (g << 8) | b
                }
                24 => {
                    let o = xor_off + x as usize * 3;
                    let (b, g, r) = (data[o] as u32, data[o + 1] as u32, data[o + 2] as u32);
                    0xff00_0000 | (r << 16) | (g << 8) | b
                }
                8 => *palette.get(data[xor_off + x as usize] as usize)?,
                4 => {
                    let byte = data[xor_off + x as usize / 2];
                    let idx = if x % 2 == 0 { byte >> 4 } else { byte & 0x0f };
                    *palette.get(idx as usize)?
                }
                1 => {
                    let byte = data[xor_off + x as usize / 8];
                    let idx = (byte >> (7 - (x % 8))) & 1;
                    *palette.get(idx as usize)?
                }
                _ => return None,
            };
            // AND mask: 1 = transparent. For 32bpp icons with
            // a real alpha channel the mask is often all-zero
            // padding; only apply it when alpha is opaque, so
            // alpha-authored icons keep their soft edges.
            let and_byte = data[and_off + x as usize / 8];
            let masked = (and_byte >> (7 - (x % 8))) & 1 == 1;
            if masked && (px >> 24) == 0xff {
                px = 0;
            }
            pixels[(y * width + x) as usize] = px;
        }
    }
    Some(render::Image::new(width, height, pixels))
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0] as u32,
            *chunk.get(1).unwrap_or(&0) as u32,
            *chunk.get(2).unwrap_or(&0) as u32,
        ];
        let n = (b[0] << 16) | (b[1] << 8) | b[2];
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            B64[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// Strict base64: alphabet + padding only, length % 4 == 0,
/// no whitespace. Stored favicons must round-trip exactly.
pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() % 4 != 0 || bytes.len() > MAX_FAVICON_B64_CHARS {
        return None;
    }
    let val = |b: u8| -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (i, quad) in bytes.chunks(4).enumerate() {
        let last = (i + 1) * 4 == bytes.len();
        let pad = if quad[3] == b'=' {
            if quad[2] == b'=' {
                2
            } else {
                1
            }
        } else {
            0
        };
        if pad > 0 && !last {
            return None;
        }
        let mut n: u32 = 0;
        for (j, &b) in quad.iter().enumerate() {
            n <<= 6;
            if j < 4 - pad {
                n |= val(b)?;
            } else if b != b'=' {
                return None;
            }
        }
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::parse_html;

    fn png_bytes(w: u32, h: u32, argb: u32) -> Vec<u8> {
        crabby_suite_ui::png::encode_png_rgba(&vec![argb; (w * h) as usize], w, h)
    }

    #[test]
    fn discovery_ranks_size_type_and_rel() {
        let doc = parse_html(
            "<html><head>\
             <link rel=\"shortcut icon\" href=\"/old.ico\">\
             <link rel=\"icon\" sizes=\"16x16\" type=\"image/png\" href=\"/small.png\">\
             <link rel=\"icon\" sizes=\"48x48\" type=\"image/png\" href=\"/best.png\">\
             <link rel=\"apple-touch-icon\" sizes=\"180x180\" href=\"/touch.png\">\
             <link rel=\"icon\" href=\"javascript:alert(1)\">\
             <link rel=\"stylesheet\" href=\"/x.css\">\
             </head><body>x</body></html>",
            "https://example.com/dir/page.html",
        );
        let got = discover_candidates(&doc);
        assert_eq!(got[0], "https://example.com/best.png", "{got:?}");
        assert!(got.contains(&"https://example.com/small.png".to_string()));
        assert!(got.iter().all(|u| !u.starts_with("javascript:")));
        assert_eq!(
            fallback_url("https://example.com:8443/a/b").as_deref(),
            Some("https://example.com:8443/favicon.ico")
        );
        assert_eq!(fallback_url("file:///tmp/x.html"), None);
    }

    #[test]
    fn capture_thumbnails_pins_and_round_trips() {
        let png = png_bytes(96, 96, 0xff12_3456);
        let fav = capture("https://example.com/icon.png", &png).expect("captured");
        assert_eq!((fav.width, fav.height), (48, 48));
        let img = fav.image().expect("verified image");
        assert_eq!(img.pixel(0, 0), 0xff12_3456);
        assert!(fav.data_uri().starts_with("data:image/png;base64,"));
        // Tampered storage is refused.
        let mut bad = fav.clone();
        bad.png_base64.replace_range(10..11, "A");
        if bad.png_base64 == fav.png_base64 {
            bad.png_base64.replace_range(10..11, "B");
        }
        assert!(bad.image().is_none());
        assert!(Favicon::from_stored(
            &fav.source_url,
            fav.width,
            fav.height,
            &fav.sha256,
            &fav.png_base64
        )
        .is_some());
        // Transparent, oversize and garbage icons refuse.
        assert!(capture("https://e.com/i.png", &png_bytes(16, 16, 0)).is_none());
        assert!(capture("https://e.com/i.png", &vec![0u8; MAX_FAVICON_BYTES + 1]).is_none());
        assert!(capture("https://e.com/i.png", b"not an image").is_none());
        assert!(capture("javascript:alert(1)", &png).is_none());
    }

    fn ico_with_png(png: &[u8], w: u8, h: u8) -> Vec<u8> {
        let mut out = vec![0, 0, 1, 0, 1, 0];
        out.extend_from_slice(&[w, h, 0, 0, 1, 0, 32, 0]);
        out.extend_from_slice(&(png.len() as u32).to_le_bytes());
        out.extend_from_slice(&22u32.to_le_bytes());
        out.extend_from_slice(png);
        out
    }

    #[test]
    fn ico_png_and_dib_entries_decode() {
        let ico = ico_with_png(&png_bytes(32, 32, 0xffaa_5500), 32, 32);
        let fav = capture("https://example.com/favicon.ico", &ico).expect("ico captured");
        assert_eq!((fav.width, fav.height), (32, 32));
        assert_eq!(fav.image().unwrap().pixel(4, 4), 0xffaa_5500);

        // 2x2 32bpp DIB: bottom-up XOR + AND mask clearing
        // the top-left pixel.
        let mut dib = Vec::new();
        dib.extend_from_slice(&40u32.to_le_bytes());
        dib.extend_from_slice(&2i32.to_le_bytes());
        dib.extend_from_slice(&4i32.to_le_bytes()); // doubled height
        dib.extend_from_slice(&1u16.to_le_bytes());
        dib.extend_from_slice(&32u16.to_le_bytes());
        dib.extend_from_slice(&[0u8; 24]);
        // Bottom row (blue, white), then top row (red, green) BGRA.
        for px in [
            [255, 0, 0, 255],
            [255, 255, 255, 255],
            [0, 0, 255, 255],
            [0, 255, 0, 255],
        ] {
            dib.extend_from_slice(&px);
        }
        // AND mask rows (bottom, top), 4-byte padded; top row
        // masks the first pixel.
        dib.extend_from_slice(&[0, 0, 0, 0]);
        dib.extend_from_slice(&[0b1000_0000, 0, 0, 0]);
        let mut ico = vec![0, 0, 1, 0, 1, 0];
        ico.extend_from_slice(&[2, 2, 0, 0, 1, 0, 32, 0]);
        ico.extend_from_slice(&(dib.len() as u32).to_le_bytes());
        ico.extend_from_slice(&22u32.to_le_bytes());
        ico.extend_from_slice(&dib);
        let img = decode_ico(&ico).expect("dib decoded");
        assert_eq!(img.pixel(0, 0), 0, "AND mask clears top-left");
        assert_eq!(img.pixel(1, 0), 0xff00_ff00);
        assert_eq!(img.pixel(0, 1), 0xff00_00ff);
        // Hostile containers refuse without panic.
        assert!(decode_ico(&[0, 0, 1, 0, 255, 255]).is_none());
        let mut truncated = ico.clone();
        truncated.truncate(20);
        assert!(decode_ico(&truncated).is_none());
    }

    #[test]
    fn base64_strict_round_trip() {
        for data in [&b""[..], b"a", b"ab", b"abc", b"abcd", &[0xff, 0x00, 0xfe]] {
            if data.is_empty() {
                continue;
            }
            assert_eq!(base64_decode(&base64_encode(data)).as_deref(), Some(data));
        }
        assert!(base64_decode("abc").is_none());
        assert!(base64_decode("ab=c").is_none());
        assert!(base64_decode("ab c").is_none());
    }
}
