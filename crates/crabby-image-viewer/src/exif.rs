//! Extended EXIF for the info panel: camera, lens, exposure and GPS,
//! parsed from JPEG APP1, PNG `eXIf`, WebP `EXIF` and raw
//! TIFF/BigTIFF (64-bit IFDs and LONG8 pointers included).
//!
//! `crabby-core::preview` already extracts make/model/datetime/GPS
//! for the explorer properties pane; a photo viewer needs the
//! shooting data too (shutter, aperture, ISO, focal length, lens),
//! so this parser covers the full ExifIFD/GPS tag set a camera
//! writes. Defensive throughout: hostile or truncated input yields
//! the fields that did parse, never a panic or an unbounded alloc.

use render::Image;

/// Ordered label/value pairs for display.
pub type Fields = Vec<(String, String)>;

/// Display cap for one EXIF field value: a hostile ASCII tag
/// can declare ~1M chars, which the info panel and agent facade
/// would otherwise carry whole.
const MAX_FIELD_CHARS: usize = 512;

/// Controls / bidi overrides / zero-width format chars in
/// an EXIF string: the stated value cannot be shown as-is,
/// and joining the pieces around them would report a
/// string the file never stated.
fn has_forbidden_chars(value: &str) -> bool {
    value.chars().any(|c| {
        c.is_control()
            || matches!(c, '\u{61C}' | '\u{200b}' | '\u{2060}' | '\u{00ad}' | '\u{200E}' | '\u{200F}' | '\u{2028}' | '\u{2029}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
    })
}

fn push(fields: &mut Fields, label: &str, value: String) {
    // EXIF strings are attacker-controlled text shown in the
    // UI and agent reports. A value carrying controls/bidi
    // overrides, or past the display cap, voids instead of
    // being stripped/truncated into a claim the file never
    // made (a 600-char Make is not its first 512 chars).
    let value = value.trim().trim_matches('\0').trim();
    if value.is_empty() || has_forbidden_chars(value) || value.chars().count() > MAX_FIELD_CHARS {
        return;
    }
    if !fields.iter().any(|(l, _)| l == label) {
        fields.push((label.to_string(), value.to_string()));
    }
}

/// Format name from magic bytes, for the info panel header.
pub fn format_name(data: &[u8]) -> &'static str {
    if data.len() >= 3 && data.starts_with(&[0xFF, 0xD8, 0xFF]) {
        "JPEG"
    } else if data.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]) {
        "PNG"
    } else if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        "GIF"
    } else if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        "WebP"
    } else if data.len() >= 26 && data.starts_with(b"BM") && data[6..10] == [0, 0, 0, 0] {
        // Magic plus the reserved-zero header fields; two
        // magic bytes alone are not a BMP header.
        "BMP"
    } else if data.len() >= 3
        && data[0] == b'P'
        && matches!(data[1], b'1' | b'4')
        && data[2].is_ascii_whitespace()
    {
        "PBM"
    } else if data.len() >= 3
        && data[0] == b'P'
        && matches!(data[1], b'2' | b'5')
        && data[2].is_ascii_whitespace()
    {
        "PGM"
    } else if data.len() >= 3
        && data[0] == b'P'
        && matches!(data[1], b'3' | b'6')
        && data[2].is_ascii_whitespace()
    {
        "PPM"
    } else if data.len() >= 6
        && data[0..4] == [0, 0, 2, 0]
        && u16::from_le_bytes([data[4], data[5]]) > 0
    {
        "CUR"
    } else if crate::formats::is_ico(data) {
        "ICO"
    } else if crate::formats::is_pam(data) {
        "PAM"
    } else if crate::formats::is_pfm(data) {
        "PFM"
    } else if data.len() >= 16 && crate::formats::is_farbfeld(data) {
        "farbfeld"
    } else if data.len() >= 14 && data.starts_with(b"qoif") {
        "QOI"
    } else if crate::formats::is_pcx(data) {
        "PCX"
    } else if crate::formats::is_tga(data) {
        "TGA"
    } else if data.starts_with(b"II+\0") || data.starts_with(b"MM\0+") {
        "BigTIFF"
    } else if data.starts_with(b"II*\0") || data.starts_with(b"MM\0*") {
        "TIFF"
    } else if let Some(kind) = crate::unsupported_bmff_brand(data) {
        kind
    } else if is_svg(data) {
        "SVG"
    } else {
        "Image"
    }
}

/// SVG is XML: an `<svg` root (optionally after a BOM,
/// whitespace, XML prolog, comments or doctype), not any
/// HTML page that embeds one.
pub(crate) fn is_svg(data: &[u8]) -> bool {
    let head = &data[..data.len().min(4096)];
    let text = String::from_utf8_lossy(head);
    let mut rest = text.trim_start_matches('\u{FEFF}').trim_start();
    loop {
        // Root element, optionally namespace-prefixed
        // (<svg:svg ...>): the local name must be svg.
        if let Some(tag) = rest.strip_prefix('<') {
            let name_len = tag
                .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':')))
                .unwrap_or(tag.len());
            let (name, after) = tag.split_at(name_len);
            let local = name.rsplit(':').next().unwrap_or(name);
            if local == "svg"
                && after.starts_with(|c: char| c.is_whitespace() || c == '>' || c == '/')
            {
                return true;
            }
        }
        let stripped = if rest.starts_with("<?") {
            rest.find("?>").map(|i| &rest[i + 2..])
        } else if rest.starts_with("<!--") {
            rest.find("-->").map(|i| &rest[i + 3..])
        } else if rest.to_ascii_lowercase().starts_with("<!doctype") {
            // An internal subset ([ <!ENTITY ...> ]) holds
            // '>' bytes of its own: the doctype ends at the
            // first '>' outside brackets and quotes.
            let mut depth = 0i32;
            let mut quote: Option<char> = None;
            let mut end = None;
            for (i, c) in rest.char_indices() {
                match quote {
                    Some(q) => {
                        if c == q {
                            quote = None;
                        }
                    }
                    None => match c {
                        '"' | '\'' => quote = Some(c),
                        '[' => depth += 1,
                        ']' => depth -= 1,
                        '>' if depth <= 0 => {
                            end = Some(i + 1);
                            break;
                        }
                        _ => {}
                    },
                }
            }
            end.map(|i| &rest[i..])
        } else {
            None
        };
        match stripped {
            Some(next) => rest = next.trim_start(),
            None => return false,
        }
    }
}

pub fn human_bytes(n: u64) -> String {
    const UNITS: &[&str] = &["B", "KB", "MB", "GB", "TB", "PB", "EB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else if v >= 1023.95 && u < UNITS.len() - 1 {
        // Rounding would print "1024.0 KB" for 1.0 MB.
        format!("{:.1} {}", v / 1024.0, UNITS[u + 1])
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

/// Locate the TIFF blob inside a container, if one is present.
pub(crate) fn tiff_blob(data: &[u8]) -> Option<&[u8]> {
    // Exactly one EXIF block, in the header area: a second
    // APP1/eXIf/EXIF (or one interleaved between progressive
    // scans / appended after EOI, which strip removes and the
    // audit reports) makes which block describes the photo
    // ambiguous — first-wins hid a GPS block behind a clean
    // first block. Ambiguity reads as no EXIF, never as the
    // convenient half.
    if !crate::metadata::container_has_image(data) {
        return None;
    }
    let mut found: Option<&[u8]> = None;
    if data.starts_with(&[0xFF, 0xD8]) {
        // JPEG segments until SOS/EOI.
        let mut pos = 2usize;
        let mut seen_scan = false;
        loop {
            if data.get(pos) != Some(&0xFF) {
                return None;
            }
            // Skip 0xFF fill bytes; standalone markers (TEM,
            // RSTn) carry no length field and must not be
            // misread as segment headers.
            let mut marker_at = pos + 1;
            while data.get(marker_at) == Some(&0xFF) {
                marker_at += 1;
            }
            let marker = *data.get(marker_at)?;
            if marker == 0xDA {
                seen_scan = true;
                // Scan entropy data for interleaved segments:
                // an EXIF APP1 between scans is a second (or
                // smuggled) block, not header metadata.
                let len_at = marker_at + 1;
                let len = u16::from_be_bytes([*data.get(len_at)?, *data.get(len_at + 1)?]) as usize;
                if len < 2 {
                    return None;
                }
                let mut i = len_at + len;
                loop {
                    if i + 1 >= data.len() {
                        // Entropy to EOF with no EOI: a
                        // truncated file strip/embed refuse;
                        // reporting its GPS/camera as fact
                        // disagreed with every other reader.
                        return None;
                    }
                    if data[i] == 0xFF && !matches!(data[i + 1], 0x00 | 0xD0..=0xD7) {
                        if data[i + 1] == 0xFF {
                            i += 1;
                            continue;
                        }
                        break;
                    }
                    i += if data[i] == 0xFF { 2 } else { 1 };
                }
                pos = i;
                continue;
            }
            if marker == 0xD9 {
                // Any trailing bytes after EOI are appended
                // data strip/embed refuse; reporting the
                // header EXIF as the whole story disagreed.
                if marker_at + 1 != data.len() {
                    return None;
                }
                return found;
            }
            if marker == 0x00 || marker == 0xD8 {
                // Nested SOI is not a segment.
                return None;
            }
            if marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
                pos = marker_at + 1;
                continue;
            }
            let len_at = marker_at + 1;
            let len = u16::from_be_bytes([*data.get(len_at)?, *data.get(len_at + 1)?]) as usize;
            if len < 2 {
                return None;
            }
            let segment = data.get(len_at + 2..len_at + len)?;
            if marker == 0xE1 && segment.starts_with(b"Exif\0\0") {
                // Interleaved between scans it is smuggled
                // metadata, not header metadata — even when
                // it is the only EXIF block.
                if found.is_some() || seen_scan {
                    return None;
                }
                found = Some(&segment[6..]);
            }
            pos = len_at + len;
        }
    }
    if data.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]) {
        // PNG chunks: len(4) type(4) data crc(4). IHDR
        // first, as every other PNG reader requires.
        let mut pos = 8usize;
        let mut first = true;
        loop {
            let len = u32::from_be_bytes([
                *data.get(pos)?,
                *data.get(pos + 1)?,
                *data.get(pos + 2)?,
                *data.get(pos + 3)?,
            ]) as usize;
            let kind = data.get(pos + 4..pos + 8)?;
            let body = data.get(pos.checked_add(8)?..pos.checked_add(8)?.checked_add(len)?)?;
            if first && kind != b"IHDR" {
                return None;
            }
            first = false;
            if kind == b"eXIf" {
                if found.is_some() || pos == 8 {
                    return None;
                }
                // A CRC-corrupt eXIf is not metadata to report.
                let stored =
                    u32::from_be_bytes(data.get(pos + 8 + len..pos + 12 + len)?.try_into().ok()?);
                if crate::hostile::crc32(&data[pos + 4..pos + 8 + len]) != stored {
                    return None;
                }
                found = Some(body);
            }
            if kind == b"IEND" {
                if len != 0 {
                    return None;
                }
                // Trailing bytes after IEND are appended
                // data; the eXIf before them is not the
                // whole story.
                let end = pos.checked_add(12)?.checked_add(len)?;
                return if end == data.len() { found } else { None };
            }
            pos = pos.checked_add(12)?.checked_add(len)?;
        }
    }
    if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        // WebP chunks: type(4) len-le(4) data padded to even,
        // bounded by the RIFF size (an EXIF chunk appended
        // past it is not part of this image).
        let end = crate::metadata::webp_exact_end(data)?;
        let mut pos = 12usize;
        // EXIF exists only in extended WebP: VP8X first,
        // EXIF flag (0x08) agreeing with the chunk, as
        // the ICC/XMP readers already require.
        let mut vp8x_exif_flag: Option<bool> = None;
        let mut first = true;
        while pos + 8 <= end {
            let kind = data.get(pos..pos + 4)?;
            let len = u32::from_le_bytes([
                *data.get(pos + 4)?,
                *data.get(pos + 5)?,
                *data.get(pos + 6)?,
                *data.get(pos + 7)?,
            ]) as usize;
            let body = data.get(pos.checked_add(8)?..pos.checked_add(8)?.checked_add(len)?)?;
            if pos + 8 + len > end {
                return None;
            }
            if kind == b"VP8X" {
                if !first || vp8x_exif_flag.is_some() || len != 10 {
                    return None;
                }
                vp8x_exif_flag = Some(body[0] & 0x08 != 0);
            }
            if kind == b"EXIF" {
                if found.is_some() {
                    return None;
                }
                found = Some(body);
            }
            first = false;
            pos = pos.checked_add(8 + len + (len % 2))?;
        }
        if pos != end {
            return None; // partial trailing chunk
        }
        if found.is_some() && vp8x_exif_flag != Some(true) {
            return None;
        }
        return found;
    }
    if data.starts_with(b"II*\0")
        || data.starts_with(b"MM\0*")
        || data.starts_with(b"II+\0")
        || data.starts_with(b"MM\0+")
    {
        return Some(data);
    }
    None
}

struct Tiff<'a> {
    data: &'a [u8],
    le: bool,
    /// BigTIFF (magic 43): 20-byte entries, u64 counts/offsets,
    /// 8-byte inline value field.
    big: bool,
}

impl<'a> Tiff<'a> {
    fn u16(&self, off: usize) -> Option<u16> {
        let b = self.data.get(off..off.checked_add(2)?)?;
        Some(if self.le {
            u16::from_le_bytes([b[0], b[1]])
        } else {
            u16::from_be_bytes([b[0], b[1]])
        })
    }
    fn u32(&self, off: usize) -> Option<u32> {
        let b = self.data.get(off..off.checked_add(4)?)?;
        Some(if self.le {
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        } else {
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        })
    }
    fn u64(&self, off: usize) -> Option<u64> {
        let b = self.data.get(off..off.checked_add(8)?)?;
        Some(if self.le {
            u64::from_le_bytes(b.try_into().ok()?)
        } else {
            u64::from_be_bytes(b.try_into().ok()?)
        })
    }
    /// Parse the container header: (reader, IFD0 offset) for
    /// classic TIFF (42) and BigTIFF (43, offset size 8).
    fn open(blob: &'a [u8]) -> Option<(Tiff<'a>, usize)> {
        let le = match blob.get(0..2)? {
            b"II" => true,
            b"MM" => false,
            _ => return None,
        };
        let probe = Tiff {
            data: blob,
            le,
            big: false,
        };
        // The IFD must lie inside the blob, past the header:
        // a forged BigTIFF IFD offset near usize::MAX made
        // entries() overflow its address arithmetic (panic in
        // debug, wrap in release) instead of reading as absent.
        match probe.u16(2)? {
            42 => {
                let ifd0 = probe.u32(4)? as usize;
                (8..blob.len()).contains(&ifd0).then_some((probe, ifd0))
            }
            43 => {
                if probe.u16(4)? != 8 || probe.u16(6)? != 0 {
                    return None;
                }
                let ifd0 = usize::try_from(probe.u64(8)?).ok()?;
                (16..blob.len()).contains(&ifd0).then_some((
                    Tiff {
                        data: blob,
                        le,
                        big: true,
                    },
                    ifd0,
                ))
            }
            _ => None,
        }
    }
    fn field_at(&self, entry: usize) -> usize {
        entry + if self.big { 12 } else { 8 }
    }
    fn value_bytes(&self, entry: usize, ty: u16, count: u64) -> Option<&'a [u8]> {
        let unit: usize = match ty {
            1 | 2 | 6 | 7 => 1,
            3 | 8 => 2,
            4 | 9 | 11 | 13 => 4,
            5 | 10 | 12 | 16 | 17 | 18 => 8,
            _ => return None,
        };
        // Cap counts so a hostile header cannot point us at a huge
        // slice computation (the slice itself is bounds-checked).
        if count > 1_000_000 {
            return None;
        }
        let total = unit.checked_mul(count as usize)?;
        let field = self.field_at(entry);
        if total <= if self.big { 8 } else { 4 } {
            self.data.get(field..field + total)
        } else {
            let off = if self.big {
                usize::try_from(self.u64(field)?).ok()?
            } else {
                self.u32(field)? as usize
            };
            self.data.get(off..off.checked_add(total)?)
        }
    }
    fn ascii(&self, entry: usize, ty: u16, count: u64) -> Option<String> {
        if ty != 2 {
            return None;
        }
        let bytes = self.value_bytes(entry, ty, count)?;
        // ASCII is NUL-terminated; only NUL padding may
        // follow the terminator. A nonzero tail or a
        // missing terminator voids the field instead of
        // reporting the truncated prefix ("Canon\0JUNK"
        // read as Camera make = Canon; audit errors
        // tiff-bad-ascii-value on both shapes).
        let Some(end) = bytes.iter().position(|&b| b == 0) else {
            return None;
        };
        if bytes[end..].iter().any(|&b| b != 0) {
            return None;
        }
        let bytes = &bytes[..end];
        // Over-cap voids, never truncates: past
        // MAX_FIELD_CHARS * 4 bytes the value is over the
        // char cap however it decodes, so it can be refused
        // before allocating. Within the cap the decode is
        // strict UTF-8 (lossy repair would report U+FFFD
        // text the file never stated) and control/bidi
        // chars void the field instead of being stripped
        // into a joined-up string.
        let trimmed = {
            let mut b = bytes;
            while b.first().is_some_and(|c| c.is_ascii_whitespace()) {
                b = &b[1..];
            }
            while b.last().is_some_and(|c| c.is_ascii_whitespace()) {
                b = &b[..b.len() - 1];
            }
            b
        };
        if trimmed.len() > MAX_FIELD_CHARS * 4 {
            return None;
        }
        let text = std::str::from_utf8(trimmed).ok()?;
        let text = text.trim_matches('\0').trim();
        if has_forbidden_chars(text) || text.chars().count() > MAX_FIELD_CHARS {
            return None;
        }
        Some(text.to_string())
    }
    fn long(&self, entry: usize, ty: u16, count: u64) -> Option<u32> {
        // Every caller reads a singleton (orientation, ISO,
        // sub-IFD pointer, ...). Some writers pad a singleton
        // to count 3 with zeros (proof2's ISO shape), which is
        // unambiguous; count 2 with two different nonzero
        // values is an ambiguous pair, not "first one wins".
        if count == 0 || count > 64 {
            return None;
        }
        // Read through value_bytes, not the raw field: when
        // count*unit exceeds the inline field the field holds
        // an *offset*, and reading it as the value reported
        // the pointer's low bytes as ISO/orientation/etc.
        let bytes = self.value_bytes(entry, ty, count)?;
        let sub = Tiff {
            data: bytes,
            le: self.le,
            big: false,
        };
        let unit = match ty {
            1 | 6 => 1,
            3 | 8 => 2,
            4 | 9 | 13 => 4,
            16 | 17 | 18 => 8,
            _ => return None,
        };
        // Signed types: a negative value is not a huge
        // unsigned one (ISO -1 must not report as 4294967295,
        // orientation -6 must not truncate into a valid tag).
        let value_at = |i: usize| -> Option<u32> {
            let at = i * unit;
            match ty {
                1 => bytes.get(at).map(|b| *b as u32),
                6 => bytes
                    .get(at)
                    .map(|b| *b as i8)
                    .filter(|v| *v >= 0)
                    .map(|v| v as u32),
                3 => sub.u16(at).map(|v| v as u32),
                8 => sub
                    .u16(at)
                    .map(|v| v as i16)
                    .filter(|v| *v >= 0)
                    .map(|v| v as u32),
                4 | 13 => sub.u32(at),
                9 => sub
                    .u32(at)
                    .map(|v| v as i32)
                    .filter(|v| *v >= 0)
                    .map(|v| v as u32),
                // BigTIFF LONG8/SLONG8 (sub-IFD pointers): only
                // values that fit u32 are usable offsets/counts.
                16 | 18 => sub.u64(at).and_then(|v| u32::try_from(v).ok()),
                17 => sub
                    .u64(at)
                    .map(|v| v as i64)
                    .filter(|v| *v >= 0)
                    .and_then(|v| u32::try_from(v).ok()),
                _ => None,
            }
        };
        let first = value_at(0)?;
        for i in 1..count as usize {
            let v = value_at(i)?;
            if v != 0 && v != first {
                return None;
            }
        }
        Some(first)
    }
    fn rationals(&self, entry: usize, ty: u16, count: u64) -> Option<Vec<f64>> {
        if count > 16 {
            return None;
        }
        let bytes = self.value_bytes(entry, ty, count)?;
        let sub = Tiff {
            data: bytes,
            le: self.le,
            big: false,
        };
        let mut out = Vec::new();
        for i in 0..count as usize {
            let v = match ty {
                5 => {
                    let (n, d) = (sub.u32(i * 8)?, sub.u32(i * 8 + 4)?);
                    // x/0 is a missing value, not 0: reporting
                    // it as 0 fabricates a GPS coordinate /
                    // exposure the file never stated.
                    if d == 0 {
                        return None;
                    }
                    n as f64 / d as f64
                }
                10 => {
                    let (n, d) = (sub.u32(i * 8)? as i32, sub.u32(i * 8 + 4)? as i32);
                    if d == 0 {
                        return None;
                    }
                    n as f64 / d as f64
                }
                _ => return None,
            };
            out.push(v);
        }
        Some(out)
    }
    fn rational(&self, entry: usize, ty: u16, count: u64) -> Option<f64> {
        // Singleton rational: count 2 of type 5/10 with two
        // different values is an ambiguous pair (the PIL pair
        // shape below is the SHORT/LONG form, a different
        // encoding); identical repeats are unambiguous.
        if matches!(ty, 5 | 10) {
            let values = self.rationals(entry, ty, count)?;
            let first = *values.first()?;
            return values.iter().all(|v| *v == first).then_some(first);
        }
        // Some writers (PIL) store rationals as a SHORT/LONG pair
        // instead of type 5; accept that shape too.
        if count == 2 && (ty == 3 || ty == 4) {
            let bytes = self.value_bytes(entry, ty, count)?;
            let sub = Tiff {
                data: bytes,
                le: self.le,
                big: false,
            };
            let (n, d) = if ty == 3 {
                (sub.u16(0)? as f64, sub.u16(2)? as f64)
            } else {
                (sub.u32(0)? as f64, sub.u32(4)? as f64)
            };
            if d != 0.0 {
                return Some(n / d);
            }
        }
        None
    }

    /// Ranges of every directory reachable from IFD0
    /// (chain + Exif/GPS/Interop/SubIFD pointers): an
    /// external value overlapping ANY directory reads
    /// parser geometry as field data, not just its own
    /// IFD (Make pointing into the GPS directory
    /// reported "GPS" as the camera make).
    fn directory_ranges(&self) -> Vec<(usize, usize)> {
        let mut ranges = Vec::new();
        let ifd0 = if self.big {
            self.u64(8).and_then(|v| usize::try_from(v).ok())
        } else {
            self.u32(4).map(|v| v as usize)
        };
        let Some(ifd0) = ifd0 else {
            return ranges;
        };
        let mut queue = vec![ifd0];
        let mut queued: std::collections::HashSet<usize> = [ifd0].into_iter().collect();
        let mut visited = std::collections::HashSet::new();
        while let Some(ifd) = queue.pop() {
            if ifd < if self.big { 16 } else { 8 }
                || ifd >= self.data.len()
                || !visited.insert(ifd)
                || visited.len() > 64
            {
                continue;
            }
            let (count, entry_size, header_size, next_size) = if self.big {
                match self.u64(ifd) {
                    Some(n) if n <= 512 => (n as usize, 20usize, 8usize, 8usize),
                    _ => continue,
                }
            } else {
                match self.u16(ifd) {
                    Some(n) if n <= 512 => (n as usize, 12usize, 2usize, 4usize),
                    _ => continue,
                }
            };
            let Some(end) = ifd
                .checked_add(header_size + count * entry_size + next_size)
                .filter(|&e| e <= self.data.len())
            else {
                continue;
            };
            ranges.push((ifd, end));
            for i in 0..count {
                let e = ifd + header_size + i * entry_size;
                let Some(tag) = self.u16(e) else { continue };
                if !matches!(tag, 330 | 0x8769 | 0x8825 | 0xA005) {
                    continue;
                }
                let ty = self.u16(e + 2).unwrap_or(0);
                let n = if self.big {
                    self.u64(e + 4).unwrap_or(0)
                } else {
                    self.u32(e + 4).unwrap_or(0) as u64
                };
                let unit = match ty {
                    3 => 2usize,
                    4 | 13 => 4,
                    16 | 18 => 8,
                    _ => continue,
                };
                if n == 0 || n > 64 {
                    continue;
                }
                let field = self.field_at(e);
                let total = unit * n as usize;
                let at = if total <= if self.big { 8 } else { 4 } {
                    field
                } else if self.big {
                    match self.u64(field).and_then(|v| usize::try_from(v).ok()) {
                        Some(v) => v,
                        None => continue,
                    }
                } else {
                    match self.u32(field) {
                        Some(v) => v as usize,
                        None => continue,
                    }
                };
                for j in 0..n as usize {
                    let v = match unit {
                        2 => self.u16(at + j * 2).map(|v| v as usize),
                        4 => self.u32(at + j * 4).map(|v| v as usize),
                        _ => self.u64(at + j * 8).and_then(|v| usize::try_from(v).ok()),
                    };
                    if let Some(v) = v.filter(|&v| v != 0) {
                        // Dedupe queue pushes: 512 pointer
                        // entries x 64 targets each queued
                        // the same directories repeatedly.
                        if queued.insert(v) {
                            queue.push(v);
                        }
                    }
                }
            }
            let next_at = ifd + header_size + count * entry_size;
            let next = if self.big {
                self.u64(next_at).and_then(|v| usize::try_from(v).ok())
            } else {
                self.u32(next_at).map(|v| v as usize)
            };
            if let Some(next) = next.filter(|&v| v != 0) {
                if queued.insert(next) {
                    queue.push(next);
                }
            }
        }
        ranges
    }
    fn entries(&self, ifd: usize) -> Vec<(u16, u16, u64, usize)> {
        // The whole IFD must be present: declared entries
        // plus the next-IFD pointer. A truncated IFD that
        // yielded its first entries reported fields from a
        // directory the file does not actually contain,
        // and a count past the cap silently dropped the
        // tail instead of reading as corrupt.
        let mut out = Vec::new();
        // A sub-IFD pointer into the header is parser
        // geometry, not a directory.
        if ifd < if self.big { 16 } else { 8 } || ifd >= self.data.len() {
            return out;
        }
        let (count, entry_size, header_size, next_size) = if self.big {
            let Some(n) = self.u64(ifd) else {
                return out;
            };
            if n > 512 {
                return out;
            }
            (n as usize, 20usize, 8usize, 8usize)
        } else {
            let Some(n) = self.u16(ifd) else {
                return out;
            };
            if n > 512 {
                return out;
            }
            (n as usize, 12usize, 2usize, 4usize)
        };
        let Some(ifd_end) = ifd
            .checked_add(header_size)
            .and_then(|v| v.checked_add(count * entry_size))
            .and_then(|v| v.checked_add(next_size))
        else {
            return out;
        };
        if ifd_end > self.data.len() {
            return out;
        }
        // Directory ranges are computed once per entries()
        // call, not per external-value entry: the walk is
        // up to 64 IFDs x 512 entries, and recomputing it
        // per entry made EXIF parsing quadratic.
        let mut ranges: Option<Vec<(usize, usize)>> = None;
        for i in 0..count {
            let e = ifd + header_size + i * entry_size;
            let (tag, ty, count) = if self.big {
                (self.u16(e), self.u16(e + 2), self.u64(e + 4))
            } else {
                (
                    self.u16(e),
                    self.u16(e + 2),
                    self.u32(e + 4).map(|v| v as u64),
                )
            };
            if let (Some(tag), Some(ty), Some(count)) = (tag, ty, count) {
                // An external value pointing into the
                // header or this IFD dereferences parser
                // geometry as field data (Make at offset 0
                // reported "II*"); omit such entries, as
                // the metadata TIFF reader already does.
                let unit = match ty {
                    1 | 2 | 6 | 7 => 1usize,
                    3 | 8 => 2,
                    4 | 9 | 11 | 13 => 4,
                    5 | 10 | 12 | 16 | 17 | 18 => 8,
                    _ => 0,
                };
                let total = unit.saturating_mul(count.min(1_000_001) as usize);
                if total > if self.big { 8 } else { 4 } {
                    let field = self.field_at(e);
                    let off = if self.big {
                        self.u64(field).and_then(|v| usize::try_from(v).ok())
                    } else {
                        self.u32(field).map(|v| v as usize)
                    };
                    let header_len = if self.big { 16 } else { 8 };
                    match off {
                        Some(off)
                            if off < header_len
                                || (off < ifd_end && off.saturating_add(total) > ifd)
                                || ranges
                                    .get_or_insert_with(|| self.directory_ranges())
                                    .iter()
                                    .any(|&(ds, de)| {
                                        off < de && ds < off.saturating_add(total)
                                    }) =>
                        {
                            // Keep a sentinel so duplicate-tag
                            // detection still sees this entry:
                            // omitting it let a valid first
                            // Make hide behind an overlapping
                            // duplicate.
                            out.push((tag, 0, 0, e));
                            continue;
                        }
                        _ => {}
                    }
                }
                out.push((tag, ty, count, e));
            }
        }
        out
    }
}

fn shutter(v: f64) -> String {
    // Absurd rationals (1e-300 s, 1e300 s) formatted into
    // "1/9223372036854775807 s" are fabricated precision.
    if !(v > 0.0) || !(1.0 / 100_000.0..=3600.0).contains(&v) {
        String::new()
    } else if v < 1.0 {
        format!("1/{} s", (1.0 / v).round() as i64)
    } else {
        format!("{v:.1} s")
    }
}

fn trim_num(v: f64) -> String {
    if (v - v.round()).abs() < 0.05 {
        format!("{}", v.round() as i64)
    } else {
        format!("{v:.1}")
    }
}

/// A stated EXIF datetime must be a real calendar moment:
/// "9999:99:99 99:99:99" reported as Taken/Modified is a
/// false claim, not a tolerant read.
pub(crate) fn valid_exif_datetime(s: &str) -> bool {
    let b = s.trim().trim_matches('\0').trim().as_bytes();
    if b.len() != 19
        || b[4] != b':'
        || b[7] != b':'
        || b[10] != b' '
        || b[13] != b':'
        || b[16] != b':'
    {
        return false;
    }
    let num = |at: usize, n: usize| -> Option<u32> {
        let mut v = 0u32;
        for &c in &b[at..at + n] {
            if !c.is_ascii_digit() {
                return None;
            }
            v = v * 10 + (c - b'0') as u32;
        }
        Some(v)
    };
    let (Some(year), Some(month), Some(day), Some(hh), Some(mm), Some(ss)) = (
        num(0, 4),
        num(5, 2),
        num(8, 2),
        num(11, 2),
        num(14, 2),
        num(17, 2),
    ) else {
        return false;
    };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    year >= 1 && (1..=days).contains(&day) && hh < 24 && mm < 60 && ss <= 60
}

fn push_datetime(fields: &mut Fields, label: &str, value: String) {
    if valid_exif_datetime(&value) {
        push(fields, label, value);
    }
}

/// Tags appearing more than once in one IFD. A duplicate
/// makes the fact ambiguous; first-wins let entry order
/// choose the make/orientation/GPS the viewer reported,
/// while the TIFF decoder and audit already refuse
/// duplicate tags outright.
fn duplicate_tags(entries: &[(u16, u16, u64, usize)]) -> std::collections::HashSet<u16> {
    let mut seen = std::collections::HashSet::new();
    let mut dup = std::collections::HashSet::new();
    for (tag, ..) in entries {
        if !seen.insert(*tag) {
            dup.insert(*tag);
        }
    }
    dup
}

/// EXIF orientation (tag 0x0112), 1..=8, if present and valid.
/// Phone cameras store the sensor frame plus this tag instead of
/// rotating pixels, so a viewer that ignores it shows most
/// portrait photos sideways.
pub fn parse_orientation(data: &[u8]) -> Option<u16> {
    let blob = tiff_blob(data)?;
    let (t, ifd0) = Tiff::open(blob)?;
    let entries = t.entries(ifd0);
    if duplicate_tags(&entries).contains(&0x0112) {
        return None;
    }
    for (tag, ty, count, e) in entries {
        if tag == 0x0112 {
            // Range-check before narrowing: 65542 must not
            // truncate to orientation 6.
            return t
                .long(e, ty, count)
                .filter(|v| (1..=8).contains(v))
                .map(|v| v as u16);
        }
    }
    None
}

/// Human label for an orientation value, for the info panel.
pub fn orientation_label(v: u16) -> &'static str {
    match v {
        1 => "Normal",
        2 => "Mirrored horizontally",
        3 => "Rotated 180\u{b0}",
        4 => "Mirrored vertically",
        5 => "Mirrored + rotated 270\u{b0}",
        6 => "Rotated 90\u{b0} CW",
        7 => "Mirrored + rotated 90\u{b0}",
        8 => "Rotated 90\u{b0} CCW",
        _ => "Unknown",
    }
}

/// Apply EXIF orientation to decoded pixels, returning the image
/// as it should be displayed. Orientations 5-8 swap width/height.
/// The file itself is never modified. Invalid/1 returns `img`.
pub fn apply_orientation(img: Image, orientation: u16) -> Image {
    if !(2..=8).contains(&orientation)
        || img.width == 0
        || img.height == 0
        // Image fields are pub and Image::new only debug-
        // asserts the match: a mismatched buffer must not
        // index-panic here.
        || img.pixels.len() as u64 != img.width as u64 * img.height as u64
    {
        return img;
    }
    let (w, h) = (img.width as usize, img.height as usize);
    let (ow, oh) = if orientation >= 5 { (h, w) } else { (w, h) };
    let mut out = vec![0u32; ow * oh];
    for y in 0..oh {
        for x in 0..ow {
            // Source coordinate for destination (x, y), per the
            // EXIF spec's row/column placement definitions.
            let (sx, sy) = match orientation {
                2 => (w - 1 - x, y),         // mirror horizontal
                3 => (w - 1 - x, h - 1 - y), // rotate 180
                4 => (x, h - 1 - y),         // mirror vertical
                5 => (y, x),                 // transpose
                6 => (y, h - 1 - x),         // rotate 90 CW
                7 => (w - 1 - y, h - 1 - x), // transverse
                _ => (w - 1 - y, x),         // 8: rotate 90 CCW
            };
            out[y * ow + x] = img.pixels[sy * w + sx];
        }
    }
    Image::new(ow as u32, oh as u32, out)
}

/// Parse EXIF from any supported container. Empty when none present.
/// Container pixel dimensions when the wrapper states
/// them (JPEG SOF, PNG IHDR, WebP VP8X/VP8/VP8L, raw TIFF
/// IFD0 ImageWidth/ImageLength), for cross-checking EXIF
/// PixelX/YDimension claims. Each axis is independent: a
/// raw TIFF may state one axis only. `Some(0)` is a stated
/// but unreadable/ambiguous axis (duplicate, wrong type,
/// zero): no Pixel claim can agree with it, so the claim
/// voids rather than passing unchecked.
fn container_dims(data: &[u8]) -> (Option<u32>, Option<u32>) {
    if data.starts_with(&[0xFF, 0xD8]) {
        let (segments, _) = crate::hostile::jpeg_segments(data);
        for segment in segments {
            if (0xC0..=0xCF).contains(&segment.marker)
                && !matches!(segment.marker, 0xC4 | 0xC8 | 0xCC)
            {
                let body = &data[segment.payload];
                if body.len() >= 5 {
                    let h = u16::from_be_bytes([body[1], body[2]]) as u32;
                    let w = u16::from_be_bytes([body[3], body[4]]) as u32;
                    if w > 0 && h > 0 {
                        return (Some(w), Some(h));
                    }
                }
                return (None, None);
            }
        }
        (None, None)
    } else if data.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]) {
        if data.len() >= 24 && &data[12..16] == b"IHDR" {
            let w = u32::from_be_bytes(data[16..20].try_into().unwrap());
            let h = u32::from_be_bytes(data[20..24].try_into().unwrap());
            if w > 0 && h > 0 {
                (Some(w), Some(h))
            } else {
                (None, None)
            }
        } else {
            (None, None)
        }
    } else if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        let mut pos = 12usize;
        while pos + 8 <= data.len() {
            let kind = &data[pos..pos + 4];
            let Ok(len_bytes) = data[pos + 4..pos + 8].try_into() else {
                return (None, None);
            };
            let len = u32::from_le_bytes(len_bytes) as usize;
            let Some(body) = data.get(pos + 8..pos + 8 + len) else {
                return (None, None);
            };
            match kind {
                b"VP8X" if len == 10 => {
                    let w = (body[4] as u32 | (body[5] as u32) << 8 | (body[6] as u32) << 16) + 1;
                    let h = (body[7] as u32 | (body[8] as u32) << 8 | (body[9] as u32) << 16) + 1;
                    return (Some(w), Some(h));
                }
                b"VP8 " | b"VP8L" => {
                    let Ok(kind4) = kind.try_into() else {
                        return (None, None);
                    };
                    return match crate::hostile::webp_image_dims(&kind4, body) {
                        Some((w, h)) => (Some(w as u32), Some(h as u32)),
                        None => (None, None),
                    };
                }
                _ => {}
            }
            pos += 8 + len + (len & 1);
        }
        (None, None)
    } else if data.starts_with(b"II*\0")
        || data.starts_with(b"MM\0*")
        || data.starts_with(b"II+\0")
        || data.starts_with(b"MM\0+")
    {
        // Raw TIFF: IFD0 geometry is the container frame.
        // Without this the PixelX/Y cross-check was vacuous
        // for TIFF (999 claimed against an 8x8 IFD0).
        let Some((t, ifd0)) = Tiff::open(data) else {
            return (None, None);
        };
        let entries = t.entries(ifd0);
        let axis = |want: u16| -> Option<u32> {
            let mut found = entries.iter().filter(|(tag, ..)| *tag == want);
            let &(_, ty, count, e) = found.next()?;
            if found.next().is_some() || count != 1 || !(matches!(ty, 3 | 4) || (t.big && ty == 16))
            {
                return Some(0);
            }
            Some(t.long(e, ty, count).unwrap_or(0))
        };
        (axis(256), axis(257))
    } else {
        (None, None)
    }
}

pub fn parse_exif_fields(data: &[u8]) -> Fields {
    let mut fields = Fields::new();
    let container = container_dims(data);
    let Some(blob) = tiff_blob(data) else {
        return fields;
    };
    let Some((t, ifd0)) = Tiff::open(blob) else {
        return fields;
    };
    let (mut exif_ifd, mut gps_ifd) = (None, None);
    // Shooting data duplicated in IFD0 is a fallback, not
    // the authority: the ExifIFD copy is where cameras write
    // it, and first-label-wins let a stale/forged IFD0 ISO
    // shadow the ExifIFD value. Collect IFD0's and push
    // after the ExifIFD loop (push dedupes by label).
    let mut ifd0_shooting: Vec<(&'static str, String)> = Vec::new();
    let ifd0_entries = t.entries(ifd0);
    let ifd0_dup = duplicate_tags(&ifd0_entries);
    for (tag, ty, count, e) in ifd0_entries {
        if ifd0_dup.contains(&tag) {
            continue;
        }
        match tag {
            0x010F => push(
                &mut fields,
                "Camera make",
                t.ascii(e, ty, count).unwrap_or_default(),
            ),
            0x0110 => push(
                &mut fields,
                "Camera model",
                t.ascii(e, ty, count).unwrap_or_default(),
            ),
            0x010E => push(
                &mut fields,
                "Description",
                t.ascii(e, ty, count).unwrap_or_default(),
            ),
            0x0112 => {
                if let Some(v) = t.long(e, ty, count) {
                    if (1..=8).contains(&v) {
                        push(
                            &mut fields,
                            "Orientation",
                            format!("{v} ({})", orientation_label(v as u16)),
                        );
                    }
                }
            }
            0x0131 => push(
                &mut fields,
                "Software",
                t.ascii(e, ty, count).unwrap_or_default(),
            ),
            0x0132 => push_datetime(
                &mut fields,
                "Modified",
                t.ascii(e, ty, count).unwrap_or_default(),
            ),
            0x013B => push(
                &mut fields,
                "Artist",
                t.ascii(e, ty, count).unwrap_or_default(),
            ),
            0x8298 => push(
                &mut fields,
                "Copyright",
                t.ascii(e, ty, count).unwrap_or_default(),
            ),
            0x829A => {
                if let Some(v) = t.rational(e, ty, count) {
                    ifd0_shooting.push(("Shutter", shutter(v)));
                }
            }
            0x829D => {
                if let Some(v) = t.rational(e, ty, count) {
                    if (0.5..=256.0).contains(&v) {
                        ifd0_shooting.push(("Aperture", format!("f/{}", trim_num(v))));
                    }
                }
            }
            0x8827 => {
                if let Some(v) = t.long(e, ty, count) {
                    if (1..=10_000_000).contains(&v) {
                        ifd0_shooting.push(("ISO", v.to_string()));
                    }
                }
            }
            0x920A => {
                if let Some(v) = t.rational(e, ty, count) {
                    if (1.0..=10_000.0).contains(&v) {
                        ifd0_shooting.push(("Focal length", format!("{} mm", trim_num(v))));
                    }
                }
            }
            0x8769 => {
                // Duplicate pointer tags: last-wins would let
                // entry order choose the shooting data.
                exif_ifd = if exif_ifd.is_some() {
                    Some(usize::MAX)
                } else {
                    t.long(e, ty, count).map(|v| v as usize)
                }
            }
            0x8825 => {
                gps_ifd = if gps_ifd.is_some() {
                    Some(usize::MAX)
                } else {
                    t.long(e, ty, count).map(|v| v as usize)
                }
            }
            _ => {}
        }
    }
    // A sub-IFD pointer back at IFD0 (or at the other
    // sub-IFD) re-reads one directory as another: the
    // audit calls it a cycle, so no fields come from it.
    if exif_ifd == Some(ifd0) || (exif_ifd.is_some() && exif_ifd == gps_ifd) {
        exif_ifd = None;
        gps_ifd = None;
    }
    if gps_ifd == Some(ifd0) {
        gps_ifd = None;
    }
    if let Some(ifd) = exif_ifd {
        let entries = t.entries(ifd);
        let dup = duplicate_tags(&entries);
        for (tag, ty, count, e) in entries {
            if dup.contains(&tag) {
                continue;
            }
            match tag {
                0x9003 => push_datetime(
                    &mut fields,
                    "Taken",
                    t.ascii(e, ty, count).unwrap_or_default(),
                ),
                0x829A => {
                    if let Some(v) = t.rational(e, ty, count) {
                        push(&mut fields, "Shutter", shutter(v));
                    }
                }
                0x829D => {
                    if let Some(v) = t.rational(e, ty, count) {
                        // Same sanity range as IFD0: the
                        // ExifIFD copy accepted f/1000000.
                        if (0.5..=256.0).contains(&v) {
                            push(&mut fields, "Aperture", format!("f/{}", trim_num(v)));
                        }
                    }
                }
                0x8827 => {
                    if let Some(v) = t.long(e, ty, count) {
                        if (1..=10_000_000).contains(&v) {
                            push(&mut fields, "ISO", v.to_string());
                        }
                    }
                }
                0x920A => {
                    if let Some(v) = t.rational(e, ty, count) {
                        if (1.0..=10_000.0).contains(&v) {
                            push(&mut fields, "Focal length", format!("{} mm", trim_num(v)));
                        }
                    }
                }
                0xA405 => {
                    if let Some(v) = t.long(e, ty, count) {
                        if (1..=10_000).contains(&v) {
                            push(&mut fields, "Focal (35mm)", format!("{v} mm"));
                        }
                    }
                }
                0xA434 => push(
                    &mut fields,
                    "Lens",
                    t.ascii(e, ty, count).unwrap_or_default(),
                ),
                0xA002 | 0xA003 => {
                    // PixelX/YDimension: one SHORT or LONG
                    // (LONG8 in BigTIFF). A BYTE-typed or
                    // multi-value dimension is not the
                    // dimension it would be read as.
                    let type_ok = count == 1 && (matches!(ty, 3 | 4) || (t.big && ty == 16));
                    if type_ok {
                        if let Some(v) = t.long(e, ty, count) {
                            // A dimension disagreeing with the
                            // container frame (JPEG/PNG/WebP
                            // header, or raw TIFF IFD0
                            // geometry) is not the image's
                            // dimension (orientation transposes
                            // are the reader's separate concern:
                            // EXIF dims are coded dims).
                            let axis = if tag == 0xA002 {
                                container.0
                            } else {
                                container.1
                            };
                            if (1..=1_000_000).contains(&v) && axis.is_none_or(|dim| v == dim) {
                                let label = if tag == 0xA002 {
                                    "EXIF width"
                                } else {
                                    "EXIF height"
                                };
                                push(&mut fields, label, v.to_string());
                            }
                        }
                    }
                }
                0x9209 => {
                    // Flash bits 0..=6 are defined; reserved
                    // bits make the claim unknowable.
                    if let Some(v) = t.long(e, ty, count) {
                        if v & !0x7F == 0 {
                            push(
                                &mut fields,
                                "Flash",
                                if v & 1 == 1 {
                                    "Fired".into()
                                } else {
                                    "Did not fire".into()
                                },
                            );
                        }
                    }
                }
                0xA001 => {
                    if let Some(v) = t.long(e, ty, count) {
                        push(
                            &mut fields,
                            "Color space",
                            match v {
                                1 => "sRGB".into(),
                                2 => "Adobe RGB".into(),
                                65535 => "Uncalibrated".into(),
                                // Undefined colour-space codes
                                // are not a space to report.
                                _ => String::new(),
                            },
                        );
                    }
                }
                _ => {}
            }
        }
    }
    for (label, value) in ifd0_shooting {
        push(&mut fields, label, value);
    }
    if let Some(ifd) = gps_ifd {
        let (mut lat_ref, mut lon_ref) = (String::new(), String::new());
        let (mut lat, mut lon, mut alt, mut alt_ref) = (None, None, None, None);
        let entries = t.entries(ifd);
        let dup = duplicate_tags(&entries);
        for (tag, ty, count, e) in entries {
            if dup.contains(&tag) {
                continue;
            }
            match tag {
                1 => lat_ref = t.ascii(e, ty, count).unwrap_or_default(),
                2 => lat = t.rationals(e, ty, count),
                3 => lon_ref = t.ascii(e, ty, count).unwrap_or_default(),
                4 => lon = t.rationals(e, ty, count),
                5 => alt_ref = t.long(e, ty, count),
                6 => alt = t.rational(e, ty, count),
                _ => {}
            }
        }
        // Strict DMS: a forged 999-degree latitude, 90
        // minutes, or a bogus hemisphere ref is not a place;
        // reporting it as coordinates is a false-ready claim.
        let dms =
            |parts: &[f64], reference: &str, limit: f64, pos: char, neg: char| -> Option<f64> {
                if parts.len() != 3 {
                    return None;
                }
                let (d, m, s) = (parts[0], parts[1], parts[2]);
                // Fractional degrees/minutes alongside
                // smaller units double-count the angle.
                if (d.fract() != 0.0 && (m != 0.0 || s != 0.0)) || (m.fract() != 0.0 && s != 0.0) {
                    return None;
                }
                if !(0.0..=limit).contains(&d)
                    || !(0.0..60.0).contains(&m)
                    || !(0.0..60.0).contains(&s)
                    || d + m / 60.0 + s / 3600.0 > limit
                {
                    return None;
                }
                let reference = reference.trim().trim_matches('\0').trim();
                let sign = if reference == pos.to_string() {
                    1.0
                } else if reference == neg.to_string() {
                    -1.0
                } else {
                    return None;
                };
                Some(sign * (d + m / 60.0 + s / 3600.0))
            };
        if let (Some(lat), Some(lon)) = (lat, lon) {
            if let (Some(la), Some(lo)) = (
                dms(&lat, &lat_ref, 90.0, 'N', 'S'),
                dms(&lon, &lon_ref, 180.0, 'E', 'W'),
            ) {
                push(&mut fields, "GPS", format!("{la:.6}, {lo:.6}"));
            }
        }
        if let Some(a) = alt {
            // GPSAltitudeRef: 0 above, 1 below sea level;
            // anything else makes the sign unknowable.
            // Altitude is an unsigned rational; its sign
            // comes from the ref alone. A negative value
            // with ref 0 contradicted itself.
            if matches!(alt_ref, None | Some(0) | Some(1)) && (0.0..=100_000.0).contains(&a) {
                let a = if alt_ref == Some(1) { -a.abs() } else { a };
                push(&mut fields, "Altitude", format!("{} m", trim_num(a)));
            }
        }
    }
    fields
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a little-endian TIFF with IFD0 + ExifIFD + GPS, wrapped
    /// in a JPEG APP1 segment. Offsets computed as we lay it out.
    fn exif_jpeg() -> Vec<u8> {
        let mut tiff: Vec<u8> = Vec::new();
        let u16le = |v: &mut Vec<u8>, x: u16| v.extend_from_slice(&x.to_le_bytes());
        let u32le = |v: &mut Vec<u8>, x: u32| v.extend_from_slice(&x.to_le_bytes());
        // Header.
        tiff.extend_from_slice(b"II");
        u16le(&mut tiff, 42);
        u32le(&mut tiff, 8); // IFD0 at 8
                             // Layout: IFD0 (2 entries = 2+24+4=30) at 8..38,
                             // strings at 38, ExifIFD after strings, rationals after that.
        let make = b"CrabbyCam\0";
        let model = b"CC-1\0";
        let strings_at = 38usize;
        let exif_at = strings_at + make.len() + model.len();
        // ExifIFD: 5 entries = 2+60+4 = 66 bytes.
        let rationals_at = exif_at + 66;
        // Rationals: shutter 1/250, aperture 28/10, focal 50/1.
        u16le(&mut tiff, 2);
        // Make (0x010F ascii)
        u16le(&mut tiff, 0x010F);
        u16le(&mut tiff, 2);
        u32le(&mut tiff, make.len() as u32);
        u32le(&mut tiff, strings_at as u32);
        // ExifIFD pointer (0x8769 long)
        u16le(&mut tiff, 0x8769);
        u16le(&mut tiff, 4);
        u32le(&mut tiff, 1);
        u32le(&mut tiff, exif_at as u32);
        u32le(&mut tiff, 0); // next IFD
        assert_eq!(tiff.len(), strings_at);
        tiff.extend_from_slice(make);
        tiff.extend_from_slice(model);
        assert_eq!(tiff.len(), exif_at);
        u16le(&mut tiff, 5);
        let rational_entry = |tiff: &mut Vec<u8>, tag: u16, off: usize| {
            u16le(tiff, tag);
            u16le(tiff, 5);
            u32le(tiff, 1);
            u32le(tiff, off as u32);
        };
        rational_entry(&mut tiff, 0x829A, rationals_at); // shutter
        rational_entry(&mut tiff, 0x829D, rationals_at + 8); // aperture
                                                             // ISO (0x8827 short, inline)
        u16le(&mut tiff, 0x8827);
        u16le(&mut tiff, 3);
        u32le(&mut tiff, 1);
        u16le(&mut tiff, 400);
        u16le(&mut tiff, 0);
        rational_entry(&mut tiff, 0x920A, rationals_at + 16); // focal
                                                              // Model is in IFD0 normally; use Lens (0xA434) pointing at model string.
        u16le(&mut tiff, 0xA434);
        u16le(&mut tiff, 2);
        u32le(&mut tiff, model.len() as u32);
        u32le(&mut tiff, (strings_at + make.len()) as u32);
        u32le(&mut tiff, 0);
        assert_eq!(tiff.len(), rationals_at);
        for (n, d) in [(1u32, 250u32), (28, 10), (50, 1)] {
            u32le(&mut tiff, n);
            u32le(&mut tiff, d);
        }
        // Wrap in JPEG APP1.
        let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE1];
        let len = (2 + 6 + tiff.len()) as u16;
        jpeg.extend_from_slice(&len.to_be_bytes());
        jpeg.extend_from_slice(b"Exif\0\0");
        jpeg.extend_from_slice(&tiff);
        jpeg.extend_from_slice(&[
            0xFF, 0xDB, 0, 67, 0, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
            16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
            16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
            16, 16, 16, 16, 0xFF, 0xC4, 0, 20, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0xFF, 0xC4, 0, 20, 0x10, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF,
            0xC0, 0, 11, 8, 0, 1, 0, 1, 1, 1, 0x11, 0, 0xFF, 0xDA, 0, 8, 1, 1, 0, 0, 63, 0, 0x11,
            0xFF, 0xD9,
        ]);
        jpeg
    }

    #[test]
    fn parses_shooting_data() {
        let fields = parse_exif_fields(&exif_jpeg());
        let get = |k: &str| fields.iter().find(|(l, _)| l == k).map(|(_, v)| v.as_str());
        assert_eq!(get("Camera make"), Some("CrabbyCam"));
        assert_eq!(get("Shutter"), Some("1/250 s"));
        assert_eq!(get("Aperture"), Some("f/2.8"));
        assert_eq!(get("ISO"), Some("400"));
        assert_eq!(get("Focal length"), Some("50 mm"));
        assert_eq!(get("Lens"), Some("CC-1"));
    }

    #[test]
    fn orientation_all_eight() {
        // 3x2 source, pixels labelled by position:
        //   1 2 3
        //   4 5 6
        let src = || Image::new(3, 2, vec![1, 2, 3, 4, 5, 6]);
        let cases: [(u16, u32, u32, &[u32]); 8] = [
            (1, 3, 2, &[1, 2, 3, 4, 5, 6]),
            (2, 3, 2, &[3, 2, 1, 6, 5, 4]),
            (3, 3, 2, &[6, 5, 4, 3, 2, 1]),
            (4, 3, 2, &[4, 5, 6, 1, 2, 3]),
            (5, 2, 3, &[1, 4, 2, 5, 3, 6]),
            (6, 2, 3, &[4, 1, 5, 2, 6, 3]),
            (7, 2, 3, &[6, 3, 5, 2, 4, 1]),
            (8, 2, 3, &[3, 6, 2, 5, 1, 4]),
        ];
        for (o, w, h, px) in cases {
            let img = apply_orientation(src(), o);
            assert_eq!((img.width, img.height), (w, h), "orientation {o} dims");
            assert_eq!(img.pixels, px, "orientation {o} pixels");
        }
        // Invalid values are a no-op, never a panic.
        assert_eq!(apply_orientation(src(), 0).pixels, vec![1, 2, 3, 4, 5, 6]);
        assert_eq!(apply_orientation(src(), 9).pixels, vec![1, 2, 3, 4, 5, 6]);
    }

    #[test]
    fn orientation_parsed_from_tiff() {
        // Minimal little-endian TIFF, IFD0 with only Orientation=6.
        let mut tiff = Vec::new();
        tiff.extend_from_slice(b"II");
        tiff.extend_from_slice(&42u16.to_le_bytes());
        tiff.extend_from_slice(&8u32.to_le_bytes());
        tiff.extend_from_slice(&1u16.to_le_bytes());
        tiff.extend_from_slice(&0x0112u16.to_le_bytes());
        tiff.extend_from_slice(&3u16.to_le_bytes()); // SHORT
        tiff.extend_from_slice(&1u32.to_le_bytes());
        tiff.extend_from_slice(&6u16.to_le_bytes());
        tiff.extend_from_slice(&0u16.to_le_bytes());
        tiff.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(parse_orientation(&tiff), Some(6));
        assert_eq!(parse_orientation(b"nope"), None);
        for cut in 0..tiff.len() {
            let _ = parse_orientation(&tiff[..cut]); // never panics
        }
    }

    #[test]
    fn hostile_input_is_empty_not_panic() {
        assert!(parse_exif_fields(b"").is_empty());
        assert!(parse_exif_fields(b"not an image at all").is_empty());
        assert!(parse_exif_fields(&[0xFF, 0xD8, 0xFF, 0xE1, 0xFF, 0xFF]).is_empty());
        // Every truncation of a valid file must parse without panic.
        let jpeg = exif_jpeg();
        for cut in 0..jpeg.len() {
            let _ = parse_exif_fields(&jpeg[..cut]);
        }
    }

    #[test]
    fn png_exif_chunk() {
        // Reuse the TIFF blob from the JPEG fixture inside a PNG eXIf.
        let jpeg = exif_jpeg();
        let tiff = &jpeg[12..jpeg.len() - 26];
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        let chunk = |png: &mut Vec<u8>, kind: &[u8; 4], body: &[u8]| {
            png.extend_from_slice(&(body.len() as u32).to_be_bytes());
            png.extend_from_slice(kind);
            png.extend_from_slice(body);
            let crc = crate::hostile::crc32(&[kind.as_slice(), body].concat());
            png.extend_from_slice(&crc.to_be_bytes());
        };
        chunk(&mut png, b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]);
        chunk(&mut png, b"eXIf", tiff);
        chunk(
            &mut png,
            b"IDAT",
            &[0x78, 0x01, 0x01, 4, 0, 0xFB, 0xFF, 0, 0, 0, 0, 0, 4, 0, 1],
        );
        chunk(&mut png, b"IEND", &[]);
        let fields = parse_exif_fields(&png);
        assert!(fields.iter().any(|(l, v)| l == "ISO" && v == "400"));
    }

    #[test]
    fn formatting() {
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(2048), "2.0 KB");
        assert_eq!(format_name(&[0xFF, 0xD8, 0xFF]), "JPEG");
        assert_eq!(shutter(2.0), "2.0 s");
    }
}

#[cfg(test)]
mod chunk4_tests {
    use super::*;

    fn tiff_with_orientation(ty: u16, value: u32) -> Vec<u8> {
        let mut t = Vec::new();
        t.extend_from_slice(b"II");
        t.extend_from_slice(&42u16.to_le_bytes());
        t.extend_from_slice(&8u32.to_le_bytes());
        t.extend_from_slice(&1u16.to_le_bytes());
        t.extend_from_slice(&0x0112u16.to_le_bytes());
        t.extend_from_slice(&ty.to_le_bytes());
        t.extend_from_slice(&1u32.to_le_bytes());
        t.extend_from_slice(&value.to_le_bytes());
        t.extend_from_slice(&0u32.to_le_bytes());
        t
    }

    #[test]
    fn orientation_does_not_truncate_into_range() {
        // 65542 as LONG must not become orientation 6.
        assert_eq!(parse_orientation(&tiff_with_orientation(4, 65542)), None);
        assert_eq!(parse_orientation(&tiff_with_orientation(4, 6)), Some(6));
        // Signed -6 (SLONG) is not a valid orientation either.
        assert_eq!(
            parse_orientation(&tiff_with_orientation(9, (-6i32) as u32)),
            None
        );
    }

    #[test]
    fn apply_orientation_tolerates_mismatched_buffer() {
        // Image::new pads to geometry, so build the mismatch
        // through the pub fields like a hostile caller could.
        let mut img = Image::new(3, 2, vec![1; 6]);
        img.pixels.truncate(1);
        let out = apply_orientation(img, 6);
        assert_eq!(out.pixels, vec![1], "returned unchanged, no panic");
    }

    #[test]
    fn gps_forged_coordinates_not_reported() {
        // Seed EXIF with a valid GPS fix reports it; forge the
        // latitude degrees to 999 and it must disappear.
        let seed = crate::hostile::seed_exif_tiff();
        let fields = parse_exif_fields(&seed);
        assert!(
            fields.iter().any(|(l, _)| l == "GPS"),
            "valid seed GPS reported: {fields:?}"
        );
        let mut forged = seed.clone();
        // Latitude rationals start after shutter rational:
        // find the 51/1 pair (51,0,0,0, 1,0,0,0) and forge it.
        let at = forged
            .windows(8)
            .position(|w| w == [51, 0, 0, 0, 1, 0, 0, 0])
            .unwrap();
        forged[at..at + 4].copy_from_slice(&999u32.to_le_bytes());
        let fields = parse_exif_fields(&forged);
        assert!(
            !fields.iter().any(|(l, _)| l == "GPS"),
            "999-degree latitude must not report: {fields:?}"
        );
    }

    #[test]
    fn bigtiff_exif_and_orientation() {
        // BigTIFF: IFD0 (Make external, Orientation inline,
        // ExifIFD LONG8 pointer) + ExifIFD (ISO).
        let make = b"CrabbyCam Big\0";
        let ifd0_at = 16usize;
        let ifd0_len = 8 + 3 * 20 + 8;
        let make_at = ifd0_at + ifd0_len;
        let exif_at = make_at + make.len() + (make.len() & 1);
        let mut d = Vec::new();
        d.extend(b"II+\0");
        d.extend(8u16.to_le_bytes());
        d.extend(0u16.to_le_bytes());
        d.extend((ifd0_at as u64).to_le_bytes());
        d.extend(3u64.to_le_bytes());
        let entry = |d: &mut Vec<u8>, tag: u16, ty: u16, count: u64, field: [u8; 8]| {
            d.extend(tag.to_le_bytes());
            d.extend(ty.to_le_bytes());
            d.extend(count.to_le_bytes());
            d.extend(field);
        };
        let mut f = [0u8; 8];
        f[..8].copy_from_slice(&(make_at as u64).to_le_bytes());
        entry(&mut d, 0x010F, 2, make.len() as u64, f);
        let mut f = [0u8; 8];
        f[..2].copy_from_slice(&6u16.to_le_bytes());
        entry(&mut d, 0x0112, 3, 1, f);
        let mut f = [0u8; 8];
        f.copy_from_slice(&(exif_at as u64).to_le_bytes());
        entry(&mut d, 0x8769, 16, 1, f); // LONG8 pointer
        d.extend(0u64.to_le_bytes());
        d.extend(make);
        if make.len() & 1 == 1 {
            d.push(0);
        }
        assert_eq!(d.len(), exif_at);
        d.extend(1u64.to_le_bytes());
        let mut f = [0u8; 8];
        f[..2].copy_from_slice(&400u16.to_le_bytes());
        entry(&mut d, 0x8827, 3, 1, f);
        d.extend(0u64.to_le_bytes());
        assert_eq!(parse_orientation(&d), Some(6));
        let fields = parse_exif_fields(&d);
        assert!(
            fields
                .iter()
                .any(|(l, v)| l == "Camera make" && v == "CrabbyCam Big"),
            "{fields:?}"
        );
        assert!(
            fields.iter().any(|(l, v)| l == "ISO" && v == "400"),
            "{fields:?}"
        );
        assert!(fields.iter().any(|(l, _)| l == "Orientation"), "{fields:?}");
        // Truncations never panic.
        for cut in 0..d.len() {
            let _ = parse_exif_fields(&d[..cut]);
            let _ = parse_orientation(&d[..cut]);
        }
    }
}

#[cfg(test)]
mod proof_tests {
    use super::*;

    #[test]
    fn bigtiff_ifd_offset_near_usize_max_no_panic() {
        let mut data = Vec::new();
        data.extend(b"II");
        data.extend(43u16.to_le_bytes());
        data.extend(8u16.to_le_bytes());
        data.extend(0u16.to_le_bytes());
        data.extend((u64::MAX - 3).to_le_bytes());
        assert!(parse_orientation(&data).is_none());
        assert!(parse_exif_fields(&data).is_empty());
    }
}

/// Hostile-EXIF coverage for `parse_exif_fields` /
/// `parse_orientation` (issue #757), complementing the
/// little-endian seed sweeps in `hostile.rs`: big-endian
/// blobs, subset-of-full-parse truncation, IFD cycles, and
/// count/offset overflow, each in both byte orders.
///
/// Termination note: the parser never walks next-IFD chains
/// and follows ExifIFD/GPS pointers exactly one level deep, so
/// cyclic layouts cannot loop; the cycle tests pin that down
/// (a hang would trip the test timeout).
#[cfg(test)]
mod hostile_exif_tests {
    use super::*;

    #[derive(Clone, Copy, Debug)]
    enum Order {
        Le,
        Be,
    }

    const ORDERS: [Order; 2] = [Order::Le, Order::Be];

    impl Order {
        fn mark(self) -> &'static [u8] {
            match self {
                Order::Le => b"II",
                Order::Be => b"MM",
            }
        }
        fn u16(self, v: u16) -> [u8; 2] {
            match self {
                Order::Le => v.to_le_bytes(),
                Order::Be => v.to_be_bytes(),
            }
        }
        fn u32(self, v: u32) -> [u8; 4] {
            match self {
                Order::Le => v.to_le_bytes(),
                Order::Be => v.to_be_bytes(),
            }
        }
        fn u64(self, v: u64) -> [u8; 8] {
            match self {
                Order::Le => v.to_le_bytes(),
                Order::Be => v.to_be_bytes(),
            }
        }
    }

    struct Writer {
        o: Order,
        buf: Vec<u8>,
    }

    impl Writer {
        fn new(o: Order) -> Self {
            Writer { o, buf: Vec::new() }
        }
        fn u16(&mut self, v: u16) {
            self.buf.extend_from_slice(&self.o.u16(v));
        }
        fn u32(&mut self, v: u32) {
            self.buf.extend_from_slice(&self.o.u32(v));
        }
        fn u64(&mut self, v: u64) {
            self.buf.extend_from_slice(&self.o.u64(v));
        }
        /// Classic 12-byte entry with a 4-byte value/offset field.
        fn entry(&mut self, tag: u16, ty: u16, count: u32, field: u32) {
            self.u16(tag);
            self.u16(ty);
            self.u32(count);
            self.u32(field);
        }
        /// Classic entry with one inline SHORT (left-justified).
        fn short(&mut self, tag: u16, v: u16) {
            self.u16(tag);
            self.u16(3);
            self.u32(1);
            self.u16(v);
            self.u16(0);
        }
        /// BigTIFF 20-byte entry with an 8-byte field.
        fn big_entry(&mut self, tag: u16, ty: u16, count: u64, field: [u8; 8]) {
            self.u16(tag);
            self.u16(ty);
            self.u64(count);
            self.buf.extend_from_slice(&field);
        }
    }

    fn put16(buf: &mut [u8], at: usize, o: Order, v: u16) {
        buf[at..at + 2].copy_from_slice(&o.u16(v));
    }

    fn put32(buf: &mut [u8], at: usize, o: Order, v: u32) {
        buf[at..at + 4].copy_from_slice(&o.u32(v));
    }

    // Fixture layout (classic TIFF), offsets asserted as built.
    const IFD0: usize = 8;
    const IFD0_NEXT: usize = IFD0 + 2 + 4 * 12;
    const MAKE_AT: usize = 62;
    const MODEL_AT: usize = 72;
    const TAKEN_AT: usize = 84;
    const EXIF_AT: usize = 104;
    const EXIF_NEXT: usize = EXIF_AT + 2 + 3 * 12;
    const RATIONAL_AT: usize = 146;
    const FIXTURE_LEN: usize = 154;
    // Entry indexes.
    const E_MAKE: usize = 0;
    const E_MODEL: usize = 1;
    const E_ORIENT: usize = 2;
    const E_EXIF_PTR: usize = 3;
    const E_ISO: usize = 0;
    const E_SHUTTER: usize = 1;

    const MAKE: &[u8] = b"CrabbyCam\0";
    const MODEL: &[u8] = b"CC-1 Mk II\0";
    const TAKEN: &[u8] = b"2024:05:01 12:34:56\0";

    /// Byte offset of entry `i` of the IFD at `ifd`.
    fn entry_at(ifd: usize, i: usize) -> usize {
        ifd + 2 + i * 12
    }

    /// Valid EXIF TIFF: IFD0 (Make, Model, Orientation SHORT,
    /// ExifIFD pointer) + ExifIFD (ISO, Shutter, Taken).
    fn fixture(o: Order, orientation: u16) -> Vec<u8> {
        let mut w = Writer::new(o);
        w.buf.extend_from_slice(o.mark());
        w.u16(42);
        w.u32(IFD0 as u32);
        w.u16(4);
        w.entry(0x010F, 2, MAKE.len() as u32, MAKE_AT as u32);
        w.entry(0x0110, 2, MODEL.len() as u32, MODEL_AT as u32);
        w.short(0x0112, orientation);
        w.entry(0x8769, 4, 1, EXIF_AT as u32);
        w.u32(0);
        assert_eq!(w.buf.len(), MAKE_AT);
        w.buf.extend_from_slice(MAKE);
        assert_eq!(w.buf.len(), MODEL_AT);
        w.buf.extend_from_slice(MODEL);
        w.buf.push(0); // word-align
        assert_eq!(w.buf.len(), TAKEN_AT);
        w.buf.extend_from_slice(TAKEN);
        assert_eq!(w.buf.len(), EXIF_AT);
        w.u16(3);
        w.short(0x8827, 400);
        w.entry(0x829A, 5, 1, RATIONAL_AT as u32);
        w.entry(0x9003, 2, TAKEN.len() as u32, TAKEN_AT as u32);
        w.u32(0);
        assert_eq!(w.buf.len(), RATIONAL_AT);
        w.u32(1);
        w.u32(250);
        assert_eq!(w.buf.len(), FIXTURE_LEN);
        w.buf
    }

    fn jpeg_wrap(tiff: &[u8]) -> Vec<u8> {
        let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE1];
        jpeg.extend_from_slice(&((2 + 6 + tiff.len()) as u16).to_be_bytes());
        jpeg.extend_from_slice(b"Exif\0\0");
        jpeg.extend_from_slice(tiff);
        // DQT + DHT + SOF0 + SOS + scan byte: a metadata
        // claim needs an image to attach to
        // (container_has_image), so a bare SOI+APP1+EOI stub
        // now reports no EXIF by design; proof23 also
        // requires the coding tables a real scan needs.
        jpeg.extend_from_slice(&[
            0xFF, 0xDB, 0, 67, 0, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
            16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
            16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
            16, 16, 16, 16, 0xFF, 0xC4, 0, 20, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0xFF, 0xC4, 0, 20, 0x10, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF,
            0xC0, 0, 11, 8, 0, 1, 0, 1, 1, 1, 0x11, 0, 0xFF, 0xDA, 0, 8, 1, 1, 0, 0, 63, 0, 0x11,
            0xFF, 0xD9,
        ]);
        jpeg
    }

    const ORIENT_6: &str = "6 (Rotated 90\u{b0} CW)";

    fn full_parse() -> Vec<(&'static str, &'static str)> {
        vec![
            ("Camera make", "CrabbyCam"),
            ("Camera model", "CC-1 Mk II"),
            ("Orientation", ORIENT_6),
            ("ISO", "400"),
            ("Shutter", "1/250 s"),
            ("Taken", "2024:05:01 12:34:56"),
        ]
    }

    fn pairs(fields: &Fields) -> Vec<(&str, &str)> {
        fields
            .iter()
            .map(|(l, v)| (l.as_str(), v.as_str()))
            .collect()
    }

    fn without(labels: &[&str]) -> Vec<(&'static str, &'static str)> {
        full_parse()
            .into_iter()
            .filter(|(l, _)| !labels.contains(l))
            .collect()
    }

    /// Invariants any parse of any input must hold.
    fn assert_sane(data: &[u8], ctx: &str) -> Fields {
        let fields = parse_exif_fields(data);
        for (i, (label, value)) in fields.iter().enumerate() {
            assert!(!value.is_empty(), "{ctx}: empty {label}");
            assert!(
                value.chars().count() <= MAX_FIELD_CHARS,
                "{ctx}: {label} over cap"
            );
            assert!(
                !fields[..i].iter().any(|(l, _)| l == label),
                "{ctx}: duplicate {label}"
            );
        }
        if let Some(v) = parse_orientation(data) {
            assert!((1..=8).contains(&v), "{ctx}: orientation {v}");
        }
        fields
    }

    #[test]
    fn fixture_parses_identically_in_both_byte_orders() {
        for o in ORDERS {
            let tiff = fixture(o, 6);
            assert_eq!(pairs(&parse_exif_fields(&tiff)), full_parse(), "{o:?}");
            assert_eq!(parse_orientation(&tiff), Some(6), "{o:?}");
            let jpeg = jpeg_wrap(&tiff);
            assert_eq!(pairs(&parse_exif_fields(&jpeg)), full_parse(), "{o:?}");
            assert_eq!(parse_orientation(&jpeg), Some(6), "{o:?}");
        }
    }

    #[test]
    fn prefix_truncation_sweep_yields_subset_of_full_parse() {
        let full = full_parse();
        for o in ORDERS {
            let tiff = fixture(o, 6);
            for blob in [tiff.clone(), jpeg_wrap(&tiff)] {
                for cut in 0..=blob.len() {
                    let ctx = format!("{o:?} cut {cut}/{}", blob.len());
                    let fields = assert_sane(&blob[..cut], &ctx);
                    for pair in pairs(&fields) {
                        assert!(full.contains(&pair), "{ctx}: {pair:?} not in full parse");
                    }
                    let orientation = parse_orientation(&blob[..cut]);
                    assert!(matches!(orientation, None | Some(6)), "{ctx}");
                }
            }
            // A raw TIFF cut right before the ExifIFD keeps the
            // IFD0 fields: truncation is partial, not all-or-none.
            assert_eq!(
                pairs(&parse_exif_fields(&tiff[..EXIF_AT])),
                without(&["ISO", "Shutter", "Taken"]),
                "{o:?}"
            );
        }
    }

    #[test]
    fn byte_flip_sweep_never_panics() {
        for o in ORDERS {
            let tiff = fixture(o, 6);
            for blob in [tiff.clone(), jpeg_wrap(&tiff)] {
                for at in 0..blob.len() {
                    let mut case = blob.clone();
                    case[at] ^= 0xFF;
                    assert_sane(&case, &format!("{o:?} flip {at}"));
                }
            }
        }
    }

    #[test]
    fn ifd0_next_pointer_to_itself_terminates() {
        for o in ORDERS {
            let mut tiff = fixture(o, 6);
            put32(&mut tiff, IFD0_NEXT, o, IFD0 as u32);
            assert_eq!(pairs(&assert_sane(&tiff, "self")), full_parse(), "{o:?}");
            assert_eq!(parse_orientation(&tiff), Some(6), "{o:?}");
        }
    }

    #[test]
    fn two_ifds_pointing_at_each_other_terminate() {
        for o in ORDERS {
            // IFD1 (Orientation 3) appended; IFD0 -> IFD1 -> IFD0.
            let mut tiff = fixture(o, 6);
            let ifd1 = tiff.len();
            put32(&mut tiff, IFD0_NEXT, o, ifd1 as u32);
            let mut w = Writer::new(o);
            w.u16(1);
            w.short(0x0112, 3);
            w.u32(IFD0 as u32);
            tiff.extend_from_slice(&w.buf);
            // IFD1 is a thumbnail IFD: never read, so its
            // orientation does not override IFD0's.
            assert_eq!(pairs(&assert_sane(&tiff, "pair")), full_parse(), "{o:?}");
            assert_eq!(parse_orientation(&tiff), Some(6), "{o:?}");
        }
    }

    #[test]
    fn exif_sub_ifd_pointer_cycles_terminate() {
        for o in ORDERS {
            // ExifIFD pointer back at IFD0: IFD0 re-read as the
            // ExifIFD holds no shooting tags, so only IFD0 fields.
            let mut back = fixture(o, 6);
            put32(&mut back, entry_at(IFD0, E_EXIF_PTR) + 8, o, IFD0 as u32);
            assert_eq!(
                pairs(&assert_sane(&back, "exif->ifd0")),
                without(&["ISO", "Shutter", "Taken"]),
                "{o:?}"
            );
            // ExifIFD whose next pointer is itself or IFD0.
            for next in [EXIF_AT, IFD0] {
                let mut tiff = fixture(o, 6);
                put32(&mut tiff, EXIF_NEXT, o, next as u32);
                put32(&mut tiff, IFD0_NEXT, o, EXIF_AT as u32);
                assert_eq!(
                    pairs(&assert_sane(&tiff, "exif next")),
                    full_parse(),
                    "{o:?} next {next}"
                );
            }
        }
    }

    #[test]
    fn duplicate_exif_pointer_is_ambiguous_not_last_wins() {
        for o in ORDERS {
            // Turn the Model entry into a second ExifIFD pointer.
            let mut tiff = fixture(o, 6);
            let e = entry_at(IFD0, E_MODEL);
            put16(&mut tiff, e, o, 0x8769);
            put16(&mut tiff, e + 2, o, 4);
            put32(&mut tiff, e + 4, o, 1);
            put32(&mut tiff, e + 8, o, EXIF_AT as u32);
            assert_eq!(
                pairs(&assert_sane(&tiff, "dup ptr")),
                without(&["Camera model", "ISO", "Shutter", "Taken"]),
                "{o:?}"
            );
        }
    }

    #[test]
    fn entry_count_0xffff_with_tiny_buffer() {
        for o in ORDERS {
            let mut w = Writer::new(o);
            w.buf.extend_from_slice(o.mark());
            w.u16(42);
            w.u32(IFD0 as u32);
            w.u16(0xFFFF);
            // Nothing after the count: nothing to report.
            assert!(assert_sane(&w.buf, "bare count").is_empty(), "{o:?}");
            assert_eq!(parse_orientation(&w.buf), None, "{o:?}");
            // One real entry and a dangling half entry: at most
            // the entry that is actually present may report.
            w.short(0x0112, 6);
            w.u16(0x010F);
            let fields = assert_sane(&w.buf, "count 0xffff");
            assert!(
                pairs(&fields)
                    .iter()
                    .all(|p| *p == ("Orientation", ORIENT_6)),
                "{o:?}: {fields:?}"
            );
            assert!(matches!(parse_orientation(&w.buf), None | Some(6)), "{o:?}");
        }
    }

    #[test]
    fn entries_past_the_512_cap_are_not_read() {
        for o in ORDERS {
            // Count 0xFFFF, 513 entries present: filler, then
            // Model at index 511 and Make at 512. A count past
            // the cap reads as a corrupt IFD (proof round 3),
            // not as a silently truncated directory, so no
            // field is reported from it at all.
            let n = 513;
            let strings_at = IFD0 + 2 + n * 12 + 4;
            let mut w = Writer::new(o);
            w.buf.extend_from_slice(o.mark());
            w.u16(42);
            w.u32(IFD0 as u32);
            w.u16(0xFFFF);
            for _ in 0..511 {
                w.short(0xC000, 1);
            }
            let model_at = strings_at + MAKE.len();
            w.entry(0x0110, 2, MODEL.len() as u32, model_at as u32);
            w.entry(0x010F, 2, MAKE.len() as u32, strings_at as u32);
            w.u32(0);
            assert_eq!(w.buf.len(), strings_at);
            w.buf.extend_from_slice(MAKE);
            w.buf.extend_from_slice(MODEL);
            assert!(
                assert_sane(&w.buf, "cap").is_empty(),
                "{o:?}: count past the cap must not report fields"
            );
            // Boundary: exactly 512 entries is inside the cap,
            // and the Model at index 511 (the last entry) reads.
            let n = 512;
            let strings_at = IFD0 + 2 + n * 12 + 4;
            let mut w = Writer::new(o);
            w.buf.extend_from_slice(o.mark());
            w.u16(42);
            w.u32(IFD0 as u32);
            w.u16(512);
            for _ in 0..511 {
                w.short(0xC000, 1);
            }
            w.entry(0x0110, 2, MODEL.len() as u32, strings_at as u32);
            w.u32(0);
            assert_eq!(w.buf.len(), strings_at);
            w.buf.extend_from_slice(MODEL);
            assert_eq!(
                pairs(&assert_sane(&w.buf, "cap boundary")),
                vec![("Camera model", "CC-1 Mk II")],
                "{o:?}"
            );
        }
    }

    #[test]
    fn component_count_overflow_is_absent_not_wrapped() {
        for o in ORDERS {
            let mut tiff = fixture(o, 6);
            // count * unit overflows u32 (and passes 4 GiB):
            // ASCII x 0xFFFF_FFFF, SHORT x 2^31, RATIONAL x 2^29.
            put32(&mut tiff, entry_at(IFD0, E_MAKE) + 4, o, u32::MAX);
            put32(&mut tiff, entry_at(IFD0, E_ORIENT) + 4, o, u32::MAX);
            put32(&mut tiff, entry_at(EXIF_AT, E_ISO) + 4, o, 1 << 31);
            put32(&mut tiff, entry_at(EXIF_AT, E_SHUTTER) + 4, o, 1 << 29);
            assert_eq!(
                pairs(&assert_sane(&tiff, "count")),
                without(&["Camera make", "Orientation", "ISO", "Shutter"]),
                "{o:?}"
            );
            assert_eq!(parse_orientation(&tiff), None, "{o:?}");
        }
    }

    #[test]
    fn value_offset_out_of_bounds_is_absent() {
        for o in ORDERS {
            let mut tiff = fixture(o, 6);
            // Far past EOF, straddling EOF, and at u32::MAX - 3.
            put32(&mut tiff, entry_at(IFD0, E_MAKE) + 8, o, u32::MAX);
            put32(
                &mut tiff,
                entry_at(IFD0, E_MODEL) + 8,
                o,
                (FIXTURE_LEN - 5) as u32,
            );
            put32(&mut tiff, entry_at(EXIF_AT, E_SHUTTER) + 8, o, u32::MAX - 3);
            assert_eq!(
                pairs(&assert_sane(&tiff, "offset")),
                without(&["Camera make", "Camera model", "Shutter"]),
                "{o:?}"
            );
            // ExifIFD pointer past EOF / on the last byte.
            for ptr in [u32::MAX, (FIXTURE_LEN - 1) as u32] {
                let mut tiff = fixture(o, 6);
                put32(&mut tiff, entry_at(IFD0, E_EXIF_PTR) + 8, o, ptr);
                assert_eq!(
                    pairs(&assert_sane(&tiff, "exif ptr")),
                    without(&["ISO", "Shutter", "Taken"]),
                    "{o:?} ptr {ptr}"
                );
            }
        }
    }

    #[test]
    fn bigtiff_offset_and_count_overflow_is_absent() {
        for o in ORDERS {
            let mut inline6 = [0u8; 8];
            inline6[..2].copy_from_slice(&o.u16(6));
            let entries: [(u16, u16, u64, [u8; 8]); 6] = [
                // offset + len overflows usize.
                (0x010F, 2, 16, o.u64(u64::MAX - 3)),
                (0x0112, 3, 1, inline6),
                // LONG8 ExifIFD pointer that does not fit u32.
                (0x8769, 16, 1, o.u64(1 << 40)),
                // Counts whose byte size overflows usize.
                (0x0110, 2, u64::MAX, o.u64(16)),
                (0x829A, 5, (1 << 61) + 1, o.u64(16)),
                (0x8827, 3, 1 << 63, o.u64(16)),
            ];
            let mut w = Writer::new(o);
            w.buf.extend_from_slice(o.mark());
            w.u16(43);
            w.u16(8);
            w.u16(0);
            w.u64(16);
            w.u64(entries.len() as u64);
            for (tag, ty, count, field) in entries {
                w.big_entry(tag, ty, count, field);
            }
            w.u64(16); // next IFD: itself
            assert_eq!(
                pairs(&assert_sane(&w.buf, "bigtiff")),
                vec![("Orientation", ORIENT_6)],
                "{o:?}"
            );
            assert_eq!(parse_orientation(&w.buf), Some(6), "{o:?}");
        }
    }

    #[test]
    fn orientation_0_9_65535_are_rejected() {
        for o in ORDERS {
            for v in [0u16, 9, 65535] {
                let tiff = fixture(o, v);
                assert_eq!(parse_orientation(&tiff), None, "{o:?} {v}");
                // Rejected tag only: everything else still reports.
                assert_eq!(
                    pairs(&assert_sane(&tiff, "orientation")),
                    without(&["Orientation"]),
                    "{o:?} {v}"
                );
            }
            // 65535 as SSHORT is -1; as LONG it is out of range.
            let mut sshort = fixture(o, 65535);
            put16(&mut sshort, entry_at(IFD0, E_ORIENT) + 2, o, 8);
            assert_eq!(parse_orientation(&sshort), None, "{o:?} sshort");
            let mut long = fixture(o, 0);
            put16(&mut long, entry_at(IFD0, E_ORIENT) + 2, o, 4);
            put32(&mut long, entry_at(IFD0, E_ORIENT) + 8, o, 65535);
            assert_eq!(parse_orientation(&long), None, "{o:?} long");
            // The valid bounds still parse.
            assert_eq!(parse_orientation(&fixture(o, 1)), Some(1), "{o:?}");
            assert_eq!(parse_orientation(&fixture(o, 8)), Some(8), "{o:?}");
        }
    }
}
