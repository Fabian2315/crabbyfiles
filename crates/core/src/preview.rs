//! Preview + metadata extraction (std only, parsers written from spec).
//!
//! - EXIF in JPEG APP1/TIFF: make, model, datetime, GPS coordinates.
//! - ID3v2 (2.3/2.4) and FLAC/Vorbis-comment audio tags.
//! - PDF info dictionary basics (title/author/producer/dates, page count).
//! - Text preview with UTF-8 / UTF-16 encoding detection.
//! - Hex preview.
//! - Preview-handler dispatch ([`preview_document`]): image/PDF/audio/
//!   video metadata, archive + Office/EPUB container listings, CSV/TSV
//!   tables, JSON/XML structure, Markdown, fonts, email, calendar/
//!   contact cards, shortcuts, executables, SQLite databases, PEM
//!   certificates/keys (private-key material is never shown),
//!   torrents, text, and binary hex.
//!
//! All parsers are defensive: truncated or hostile input yields `None` /
//! partial fields, never a panic.

use std::fs;
use std::path::Path;

/// Extracted metadata as ordered label/value pairs for a details pane.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Metadata {
    pub kind: &'static str,
    pub fields: Vec<(String, String)>,
}

impl Metadata {
    fn new(kind: &'static str) -> Self {
        Self {
            kind,
            fields: Vec::new(),
        }
    }
    fn push(&mut self, label: &str, value: impl Into<String>) {
        let value = value.into();
        let value = value.trim().trim_matches('\0').trim().to_string();
        if !value.is_empty() {
            self.fields.push((label.to_string(), value));
        }
    }
    pub fn get(&self, label: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(l, _)| l == label)
            .map(|(_, v)| v.as_str())
    }
}

/// Read up to `max` bytes from the start of a file.
fn read_head(path: &Path, max: usize) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut f = fs::File::open(path).ok()?;
    let mut buf = vec![0u8; max];
    let n = f.read(&mut buf).ok()?;
    buf.truncate(n);
    Some(buf)
}

/// Best-effort metadata for a file, dispatched on magic bytes.
pub fn metadata_for(path: &Path) -> Option<Metadata> {
    let head = read_head(path, 4 * 1024 * 1024)?;
    metadata_from_bytes(&head)
}

/// Best-effort metadata from the leading bytes of a file.
pub fn metadata_from_bytes(data: &[u8]) -> Option<Metadata> {
    if data.starts_with(&[0xFF, 0xD8]) {
        return Some(parse_exif(data).unwrap_or_else(|| Metadata::new("JPEG image")));
    }
    if data.starts_with(b"ID3") || data.get(0..2) == Some(&[0xFF, 0xFB][..]) {
        if let Some(m) = parse_id3v2(data) {
            return Some(m);
        }
    }
    if data.starts_with(b"fLaC") {
        return parse_flac(data);
    }
    if data.starts_with(b"%PDF-") {
        return Some(parse_pdf(data));
    }
    if let Some(m) = image_metadata(data) {
        // JPEG already returned above with EXIF; this covers PNG/GIF/
        // BMP/WebP/Netpbm dimensions for the details pane.
        return Some(m);
    }
    if let Some(m) = wav_metadata(data) {
        return Some(m);
    }
    if let Some(m) = mp4_metadata(data) {
        return Some(m);
    }
    if let Some(m) = font_metadata(data) {
        return Some(m);
    }
    if let Some(m) = sqlite_metadata(data) {
        return Some(m);
    }
    if let Some(m) = executable_metadata(data) {
        return Some(m);
    }
    None
}

// ---------------------------------------------------------------------------
// EXIF (JPEG APP1 -> TIFF)
// ---------------------------------------------------------------------------

struct Tiff<'a> {
    data: &'a [u8],
    le: bool,
}

impl<'a> Tiff<'a> {
    fn u16(&self, off: usize) -> Option<u16> {
        let b = self.data.get(off..off + 2)?;
        Some(if self.le {
            u16::from_le_bytes([b[0], b[1]])
        } else {
            u16::from_be_bytes([b[0], b[1]])
        })
    }
    fn u32(&self, off: usize) -> Option<u32> {
        let b = self.data.get(off..off + 4)?;
        Some(if self.le {
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        } else {
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        })
    }
    fn i32(&self, off: usize) -> Option<i32> {
        self.u32(off).map(|v| v as i32)
    }
    /// Raw value bytes for an IFD entry (inline when <= 4 bytes).
    fn value_bytes(&self, entry: usize, ty: u16, count: u32) -> Option<&'a [u8]> {
        let unit: usize = match ty {
            1 | 2 | 6 | 7 => 1,
            3 | 8 => 2,
            4 | 9 | 11 => 4,
            5 | 10 | 12 => 8,
            _ => return None,
        };
        let total = unit.checked_mul(count as usize)?;
        if total <= 4 {
            self.data.get(entry + 8..entry + 8 + total)
        } else {
            let off = self.u32(entry + 8)? as usize;
            self.data.get(off..off + total)
        }
    }
    fn ascii(&self, entry: usize, ty: u16, count: u32) -> Option<String> {
        if ty != 2 {
            return None;
        }
        let bytes = self.value_bytes(entry, ty, count)?;
        Some(
            String::from_utf8_lossy(bytes)
                .trim_matches('\0')
                .trim()
                .to_string(),
        )
    }
    fn long(&self, entry: usize, ty: u16, count: u32) -> Option<u32> {
        if count < 1 {
            return None;
        }
        match ty {
            3 => self.u16(entry + 8).map(|v| v as u32),
            4 => self.u32(entry + 8),
            _ => None,
        }
    }
    fn rationals(&self, entry: usize, ty: u16, count: u32) -> Option<Vec<f64>> {
        let bytes = self.value_bytes(entry, ty, count)?;
        let sub = Tiff {
            data: bytes,
            le: self.le,
        };
        let mut out = Vec::new();
        for i in 0..count as usize {
            let v = match ty {
                5 => {
                    let (n, d) = (sub.u32(i * 8)?, sub.u32(i * 8 + 4)?);
                    if d == 0 {
                        0.0
                    } else {
                        n as f64 / d as f64
                    }
                }
                10 => {
                    let (n, d) = (sub.i32(i * 8)?, sub.i32(i * 8 + 4)?);
                    if d == 0 {
                        0.0
                    } else {
                        n as f64 / d as f64
                    }
                }
                _ => return None,
            };
            out.push(v);
        }
        Some(out)
    }
    /// Iterate `(tag, type, count, entry_offset)` in an IFD.
    fn ifd_entries(&self, ifd: usize) -> Vec<(u16, u16, u32, usize)> {
        let mut out = Vec::new();
        if let Some(n) = self.u16(ifd) {
            for i in 0..n as usize {
                let e = ifd + 2 + i * 12;
                if let (Some(tag), Some(ty), Some(count)) =
                    (self.u16(e), self.u16(e + 2), self.u32(e + 4))
                {
                    out.push((tag, ty, count, e));
                }
            }
        }
        out
    }
}

fn dms_to_decimal(parts: &[f64], reference: &str) -> Option<f64> {
    if parts.len() < 3 {
        return None;
    }
    let mut v = parts[0] + parts[1] / 60.0 + parts[2] / 3600.0;
    if reference.starts_with('S') || reference.starts_with('W') {
        v = -v;
    }
    Some(v)
}

/// Parse EXIF from JPEG bytes. `None` when no EXIF segment exists.
pub fn parse_exif(jpeg: &[u8]) -> Option<Metadata> {
    if !jpeg.starts_with(&[0xFF, 0xD8]) {
        return None;
    }
    let mut pos = 2usize;
    let tiff_data: &[u8] = loop {
        // Find next marker.
        if jpeg.get(pos) != Some(&0xFF) {
            return None;
        }
        let marker = *jpeg.get(pos + 1)?;
        if marker == 0xDA || marker == 0xD9 {
            return None; // start of scan / end of image
        }
        let len = u16::from_be_bytes([*jpeg.get(pos + 2)?, *jpeg.get(pos + 3)?]) as usize;
        if len < 2 {
            return None;
        }
        let segment = jpeg.get(pos + 4..pos + 2 + len)?;
        if marker == 0xE1 && segment.starts_with(b"Exif\0\0") {
            break &segment[6..];
        }
        pos += 2 + len;
    };
    let le = match tiff_data.get(0..2)? {
        b"II" => true,
        b"MM" => false,
        _ => return None,
    };
    let t = Tiff {
        data: tiff_data,
        le,
    };
    if t.u16(2)? != 42 {
        return None;
    }
    let ifd0 = t.u32(4)? as usize;
    let mut meta = Metadata::new("JPEG image");
    let mut exif_ifd = None;
    let mut gps_ifd = None;
    for (tag, ty, count, e) in t.ifd_entries(ifd0) {
        match tag {
            0x010F => {
                if let Some(v) = t.ascii(e, ty, count) {
                    meta.push("Camera make", v)
                }
            }
            0x0110 => {
                if let Some(v) = t.ascii(e, ty, count) {
                    meta.push("Camera model", v)
                }
            }
            0x0132 => {
                if let Some(v) = t.ascii(e, ty, count) {
                    meta.push("Modified", v)
                }
            }
            0x8769 => exif_ifd = t.long(e, ty, count).map(|v| v as usize),
            0x8825 => gps_ifd = t.long(e, ty, count).map(|v| v as usize),
            _ => {}
        }
    }
    if let Some(ifd) = exif_ifd {
        for (tag, ty, count, e) in t.ifd_entries(ifd) {
            match tag {
                0x9003 => {
                    if let Some(v) = t.ascii(e, ty, count) {
                        meta.push("Taken", v)
                    }
                }
                0xA002 => {
                    if let Some(v) = t.long(e, ty, count) {
                        meta.push("Width", v.to_string())
                    }
                }
                0xA003 => {
                    if let Some(v) = t.long(e, ty, count) {
                        meta.push("Height", v.to_string())
                    }
                }
                0x8827 => {
                    if let Some(v) = t.long(e, ty, count) {
                        meta.push("ISO", v.to_string())
                    }
                }
                _ => {}
            }
        }
    }
    if let Some(ifd) = gps_ifd {
        let (mut lat_ref, mut lon_ref) = (String::new(), String::new());
        let (mut lat, mut lon) = (None, None);
        for (tag, ty, count, e) in t.ifd_entries(ifd) {
            match tag {
                1 => lat_ref = t.ascii(e, ty, count).unwrap_or_default(),
                2 => lat = t.rationals(e, ty, count),
                3 => lon_ref = t.ascii(e, ty, count).unwrap_or_default(),
                4 => lon = t.rationals(e, ty, count),
                _ => {}
            }
        }
        if let (Some(lat), Some(lon)) = (lat, lon) {
            if let (Some(la), Some(lo)) = (
                dms_to_decimal(&lat, &lat_ref),
                dms_to_decimal(&lon, &lon_ref),
            ) {
                meta.push("GPS", format!("{la:.6}, {lo:.6}"));
            }
        }
    }
    Some(meta)
}

// ---------------------------------------------------------------------------
// ID3v2 + FLAC/Vorbis
// ---------------------------------------------------------------------------

fn decode_id3_text(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let (enc, body) = (bytes[0], &bytes[1..]);
    let text = match enc {
        1 => {
            // UTF-16 with BOM.
            let le = body.starts_with(&[0xFF, 0xFE]);
            let body = if body.len() >= 2 { &body[2..] } else { body };
            decode_utf16(body, le)
        }
        2 => decode_utf16(body, false),
        3 => String::from_utf8_lossy(body).into_owned(),
        _ => body.iter().map(|&b| b as char).collect(),
    };
    text.split('\0').next().unwrap_or("").trim().to_string()
}

fn decode_utf16(bytes: &[u8], le: bool) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| {
            if le {
                u16::from_le_bytes([c[0], c[1]])
            } else {
                u16::from_be_bytes([c[0], c[1]])
            }
        })
        .collect();
    String::from_utf16_lossy(&units)
}

/// Parse ID3v2.3 / ID3v2.4 tags.
pub fn parse_id3v2(data: &[u8]) -> Option<Metadata> {
    if !data.starts_with(b"ID3") || data.len() < 10 {
        return None;
    }
    let major = data[3];
    if major != 3 && major != 4 {
        return None;
    }
    let tag_size = ((data[6] as usize & 0x7F) << 21)
        | ((data[7] as usize & 0x7F) << 14)
        | ((data[8] as usize & 0x7F) << 7)
        | (data[9] as usize & 0x7F);
    let end = (10 + tag_size).min(data.len());
    let mut meta = Metadata::new("Audio");
    let mut pos = 10usize;
    while pos + 10 <= end {
        let id = &data[pos..pos + 4];
        if id[0] == 0 {
            break; // padding
        }
        let size = if major == 4 {
            ((data[pos + 4] as usize & 0x7F) << 21)
                | ((data[pos + 5] as usize & 0x7F) << 14)
                | ((data[pos + 6] as usize & 0x7F) << 7)
                | (data[pos + 7] as usize & 0x7F)
        } else {
            u32::from_be_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]])
                as usize
        };
        let body = match data.get(pos + 10..pos + 10 + size) {
            Some(b) => b,
            None => break,
        };
        let label = match id {
            b"TIT2" => Some("Title"),
            b"TPE1" => Some("Artist"),
            b"TALB" => Some("Album"),
            b"TYER" | b"TDRC" => Some("Year"),
            b"TRCK" => Some("Track"),
            b"TCON" => Some("Genre"),
            b"TCOM" => Some("Composer"),
            _ => None,
        };
        if let Some(label) = label {
            meta.push(label, decode_id3_text(body));
        }
        pos += 10 + size;
    }
    Some(meta)
}

/// Parse FLAC metadata blocks, returning Vorbis-comment fields.
pub fn parse_flac(data: &[u8]) -> Option<Metadata> {
    if !data.starts_with(b"fLaC") {
        return None;
    }
    let mut meta = Metadata::new("FLAC audio");
    let mut pos = 4usize;
    loop {
        let header = *data.get(pos)?;
        let last = header & 0x80 != 0;
        let block_type = header & 0x7F;
        let len = ((data.get(pos + 1).copied()? as usize) << 16)
            | ((data.get(pos + 2).copied()? as usize) << 8)
            | (data.get(pos + 3).copied()? as usize);
        let body = data.get(pos + 4..pos + 4 + len)?;
        if block_type == 0 && body.len() >= 18 {
            // STREAMINFO: sample rate 20 bits, channels 3, bps 5, total 36.
            let rate =
                ((body[10] as u32) << 12) | ((body[11] as u32) << 4) | ((body[12] as u32) >> 4);
            let channels = ((body[12] >> 1) & 0x7) + 1;
            if rate > 0 {
                meta.push("Sample rate", format!("{rate} Hz"));
                meta.push("Channels", channels.to_string());
            }
        }
        if block_type == 4 {
            parse_vorbis_comment(body, &mut meta);
        }
        pos += 4 + len;
        if last {
            break;
        }
    }
    Some(meta)
}

fn parse_vorbis_comment(body: &[u8], meta: &mut Metadata) {
    let le32 = |b: &[u8], off: usize| -> Option<usize> {
        let s = b.get(off..off + 4)?;
        Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as usize)
    };
    let Some(vendor_len) = le32(body, 0) else {
        return;
    };
    let mut pos = 4 + vendor_len;
    let Some(count) = le32(body, pos) else { return };
    pos += 4;
    for _ in 0..count {
        let Some(len) = le32(body, pos) else { return };
        pos += 4;
        let Some(entry) = body.get(pos..pos + len) else {
            return;
        };
        pos += len;
        let entry = String::from_utf8_lossy(entry);
        if let Some((key, value)) = entry.split_once('=') {
            let label = match key.to_ascii_uppercase().as_str() {
                "TITLE" => "Title",
                "ARTIST" => "Artist",
                "ALBUM" => "Album",
                "DATE" => "Year",
                "TRACKNUMBER" => "Track",
                "GENRE" => "Genre",
                "COMPOSER" => "Composer",
                _ => continue,
            };
            meta.push(label, value.to_string());
        }
    }
}

// ---------------------------------------------------------------------------
// PDF info dictionary
// ---------------------------------------------------------------------------

/// Parse PDF basics: version, info-dict strings, approximate page count.
/// Works on the leading bytes; the info dict usually sits in the trailer at
/// the end, so callers may pass the whole file for small PDFs.
pub fn parse_pdf(data: &[u8]) -> Metadata {
    let mut meta = Metadata::new("PDF document");
    if let Some(line_end) = data.iter().position(|&b| b == b'\n') {
        let header = String::from_utf8_lossy(&data[..line_end.min(32)]);
        if let Some(v) = header.trim().strip_prefix("%PDF-") {
            meta.push("PDF version", v.to_string());
        }
    }
    for (key, label) in [
        ("/Title", "Title"),
        ("/Author", "Author"),
        ("/Creator", "Creator"),
        ("/Producer", "Producer"),
        ("/CreationDate", "Created"),
        ("/ModDate", "Modified"),
    ] {
        if let Some(v) = pdf_string_value(data, key) {
            meta.push(label, v);
        }
    }
    let pages = count_occurrences(data, b"/Type /Page") + count_occurrences(data, b"/Type/Page")
        - count_occurrences(data, b"/Type /Pages")
        - count_occurrences(data, b"/Type/Pages");
    if pages > 0 {
        meta.push("Pages", pages.to_string());
    }
    meta
}

fn count_occurrences(haystack: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || haystack.len() < needle.len() {
        return 0;
    }
    haystack
        .windows(needle.len())
        .filter(|w| *w == needle)
        .count()
}

fn pdf_string_value(data: &[u8], key: &str) -> Option<String> {
    // Last occurrence wins: incremental updates append a revised
    // info dictionary, and the newest revision is authoritative.
    let key = key.as_bytes();
    let mut from = 0;
    let mut found: Option<String> = None;
    while let Some(rel) = find_subslice(&data[from..], key) {
        let mut i = from + rel + key.len();
        // Key must not continue as a longer name (e.g. /TitleX).
        if data
            .get(i)
            .map(|b| b.is_ascii_alphanumeric())
            .unwrap_or(false)
        {
            from = i;
            continue;
        }
        while data
            .get(i)
            .map(|b| b.is_ascii_whitespace())
            .unwrap_or(false)
        {
            i += 1;
        }
        match data.get(i) {
            Some(b'(') => {
                // Literal string with escapes and balanced parens.
                let mut depth = 1i32;
                let mut out = Vec::new();
                i += 1;
                while i < data.len() && depth > 0 {
                    match data[i] {
                        b'\\' => {
                            i += 1;
                            match data.get(i) {
                                Some(b'n') => out.push(b'\n'),
                                Some(b'r') => out.push(b'\r'),
                                Some(b't') => out.push(b'\t'),
                                Some(&c) => out.push(c),
                                None => break,
                            }
                        }
                        b'(' => {
                            depth += 1;
                            out.push(b'(');
                        }
                        b')' => {
                            depth -= 1;
                            if depth > 0 {
                                out.push(b')');
                            }
                        }
                        c => out.push(c),
                    }
                    i += 1;
                }
                found = Some(decode_pdf_text(&out));
                from = i;
            }
            Some(b'<') if data.get(i + 1) != Some(&b'<') => {
                let start = i + 1;
                let Some(end) = data[start..].iter().position(|&b| b == b'>') else {
                    break;
                };
                let end = end + start;
                let hex: Vec<u8> = data[start..end]
                    .iter()
                    .copied()
                    .filter(|b| !b.is_ascii_whitespace())
                    .collect();
                let mut bytes = Vec::new();
                let mut valid = true;
                for pair in hex.chunks(2) {
                    let Ok(s) = std::str::from_utf8(pair) else {
                        valid = false;
                        break;
                    };
                    let padded;
                    let s = if s.len() == 1 {
                        padded = format!("{s}0");
                        &padded
                    } else {
                        s
                    };
                    match u8::from_str_radix(s, 16) {
                        Ok(b) => bytes.push(b),
                        Err(_) => {
                            valid = false;
                            break;
                        }
                    }
                }
                if valid {
                    found = Some(decode_pdf_text(&bytes));
                }
                from = end + 1;
            }
            _ => {
                from = i;
                continue;
            }
        }
    }
    found
}

fn decode_pdf_text(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFE, 0xFF]) {
        decode_utf16(&bytes[2..], false)
    } else if bytes.starts_with(&[0xFF, 0xFE]) {
        decode_utf16(&bytes[2..], true)
    } else {
        // PDFDocEncoding ≈ Latin-1 for the common range.
        bytes.iter().map(|&b| b as char).collect()
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

// ---------------------------------------------------------------------------
// Text + hex preview
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextEncoding {
    Utf8,
    Utf16Le,
    Utf16Be,
    Latin1,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TextPreview {
    pub encoding: TextEncoding,
    pub lines: Vec<String>,
    /// True when the file has more lines than returned.
    pub truncated: bool,
}

/// Detect encoding: BOM first, then NUL-byte pattern, then UTF-8 validity.
pub fn detect_encoding(data: &[u8]) -> TextEncoding {
    if data.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return TextEncoding::Utf8;
    }
    if data.starts_with(&[0xFF, 0xFE]) {
        return TextEncoding::Utf16Le;
    }
    if data.starts_with(&[0xFE, 0xFF]) {
        return TextEncoding::Utf16Be;
    }
    let sample = &data[..data.len().min(1024)];
    let even_nuls = sample.iter().step_by(2).filter(|&&b| b == 0).count();
    let odd_nuls = sample
        .iter()
        .skip(1)
        .step_by(2)
        .filter(|&&b| b == 0)
        .count();
    let pairs = (sample.len() / 2).max(1);
    if odd_nuls * 4 > pairs && even_nuls == 0 {
        return TextEncoding::Utf16Le;
    }
    if even_nuls * 4 > pairs && odd_nuls == 0 {
        return TextEncoding::Utf16Be;
    }
    if std::str::from_utf8(sample).is_ok() || data.len() > sample.len() && is_mostly_utf8(sample) {
        TextEncoding::Utf8
    } else {
        TextEncoding::Latin1
    }
}

fn is_mostly_utf8(sample: &[u8]) -> bool {
    // A truncated multi-byte sequence at the sample edge shouldn't flip us.
    match std::str::from_utf8(sample) {
        Ok(_) => true,
        Err(e) => e.valid_up_to() + 4 >= sample.len(),
    }
}

pub fn decode_text(data: &[u8], encoding: TextEncoding) -> String {
    match encoding {
        TextEncoding::Utf8 => {
            let data = data.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(data);
            String::from_utf8_lossy(data).into_owned()
        }
        TextEncoding::Utf16Le => {
            decode_utf16(data.strip_prefix(&[0xFF, 0xFE]).unwrap_or(data), true)
        }
        TextEncoding::Utf16Be => {
            decode_utf16(data.strip_prefix(&[0xFE, 0xFF]).unwrap_or(data), false)
        }
        TextEncoding::Latin1 => data.iter().map(|&b| b as char).collect(),
    }
}

/// First `max_lines` lines of a text file's leading bytes.
pub fn preview_text(data: &[u8], max_lines: usize) -> TextPreview {
    let encoding = detect_encoding(data);
    let text = decode_text(data, encoding);
    let mut lines: Vec<String> = text
        .lines()
        .take(max_lines)
        .map(|l| l.to_string())
        .collect();
    let truncated = text.lines().count() > max_lines;
    if lines.is_empty() && !text.is_empty() {
        lines.push(text);
    }
    TextPreview {
        encoding,
        lines,
        truncated,
    }
}

pub fn preview_text_file(path: &Path, max_lines: usize) -> Option<TextPreview> {
    let data = read_head(path, 256 * 1024)?;
    Some(preview_text(&data, max_lines))
}

/// Classic hex dump: offset, 16 hex bytes, ASCII gutter. `max_bytes` caps output.
pub fn preview_hex(data: &[u8], max_bytes: usize) -> String {
    let data = &data[..data.len().min(max_bytes)];
    let mut out = String::new();
    for (i, chunk) in data.chunks(16).enumerate() {
        out.push_str(&format!("{:08x}  ", i * 16));
        for j in 0..16 {
            if j == 8 {
                out.push(' ');
            }
            match chunk.get(j) {
                Some(b) => out.push_str(&format!("{b:02x} ")),
                None => out.push_str("   "),
            }
        }
        out.push_str(" |");
        for &b in chunk {
            out.push(if (0x20..0x7F).contains(&b) {
                b as char
            } else {
                '.'
            });
        }
        out.push_str("|\n");
    }
    out
}

// ---------------------------------------------------------------------------
// Preview handlers: one dispatch table for the preview pane, quick look,
// properties details, and any future shell preview surface.
//
// Dispatch is magic-first, extension-second: a renamed file still gets the
// handler its bytes deserve, and an unknown binary never falls into the
// text handler just because it is called `.txt`. Every handler is bounded
// (input caps in `preview_document_file`, line caps here) and defensive:
// hostile/truncated input yields partial fields, never a panic, and never
// executes, decompresses beyond the archive listers' own caps, or follows
// external references (Office/EPUB XML is read as inert text).
// ---------------------------------------------------------------------------

/// Which preview handler claimed a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreviewHandlerKind {
    Image,
    Pdf,
    Audio,
    Video,
    Archive,
    /// ZIP-container documents: OOXML (docx/xlsx/pptx) and EPUB.
    Office,
    /// CSV/TSV tabular text.
    Table,
    /// JSON / XML / HTML structured text.
    Structured,
    Markdown,
    Text,
    Binary,
    Font,
    Email,
    /// iCalendar (.ics) events/tasks.
    Calendar,
    /// vCard (.vcf) contacts.
    Contact,
    /// .url / .desktop / .lnk shortcut files.
    Shortcut,
    /// ELF / PE / Mach-O / Java class executables (never executed).
    Executable,
    /// SQLite database header summary (never opened as a DB).
    Database,
    /// PEM certificate/key blocks (private material redacted).
    Certificate,
    /// BitTorrent metainfo (bencode, bounded parse).
    Torrent,
}

impl PreviewHandlerKind {
    pub fn id(self) -> &'static str {
        match self {
            PreviewHandlerKind::Image => "image",
            PreviewHandlerKind::Pdf => "pdf",
            PreviewHandlerKind::Audio => "audio",
            PreviewHandlerKind::Video => "video",
            PreviewHandlerKind::Archive => "archive",
            PreviewHandlerKind::Office => "office",
            PreviewHandlerKind::Table => "table",
            PreviewHandlerKind::Structured => "structured",
            PreviewHandlerKind::Markdown => "markdown",
            PreviewHandlerKind::Text => "text",
            PreviewHandlerKind::Binary => "binary",
            PreviewHandlerKind::Font => "font",
            PreviewHandlerKind::Email => "email",
            PreviewHandlerKind::Calendar => "calendar",
            PreviewHandlerKind::Contact => "contact",
            PreviewHandlerKind::Shortcut => "shortcut",
            PreviewHandlerKind::Executable => "executable",
            PreviewHandlerKind::Database => "database",
            PreviewHandlerKind::Certificate => "certificate",
            PreviewHandlerKind::Torrent => "torrent",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            PreviewHandlerKind::Image => "Image",
            PreviewHandlerKind::Pdf => "PDF document",
            PreviewHandlerKind::Audio => "Audio",
            PreviewHandlerKind::Video => "Video",
            PreviewHandlerKind::Archive => "Archive",
            PreviewHandlerKind::Office => "Office document",
            PreviewHandlerKind::Table => "Table",
            PreviewHandlerKind::Structured => "Structured text",
            PreviewHandlerKind::Markdown => "Markdown",
            PreviewHandlerKind::Text => "Text",
            PreviewHandlerKind::Binary => "Binary data",
            PreviewHandlerKind::Font => "Font",
            PreviewHandlerKind::Email => "Email message",
            PreviewHandlerKind::Calendar => "Calendar",
            PreviewHandlerKind::Contact => "Contact card",
            PreviewHandlerKind::Shortcut => "Shortcut",
            PreviewHandlerKind::Executable => "Executable",
            PreviewHandlerKind::Database => "Database",
            PreviewHandlerKind::Certificate => "Certificate / key",
            PreviewHandlerKind::Torrent => "Torrent",
        }
    }
}

/// A handler's output: display lines plus ordered metadata fields.
#[derive(Debug, Clone, PartialEq)]
pub struct PreviewDocument {
    pub handler: PreviewHandlerKind,
    pub lines: Vec<String>,
    pub fields: Vec<(String, String)>,
    /// True when more content exists than `lines` shows.
    pub truncated: bool,
}

impl PreviewDocument {
    fn new(handler: PreviewHandlerKind) -> Self {
        Self {
            handler,
            lines: Vec::new(),
            fields: Vec::new(),
            truncated: false,
        }
    }
    fn field(&mut self, label: &str, value: impl Into<String>) {
        let value = value.into();
        let value = value.trim().trim_matches('\0').trim().to_string();
        if !value.is_empty() && !self.fields.iter().any(|(l, _)| l == label) {
            self.fields.push((label.to_string(), value));
        }
    }
    fn absorb(&mut self, meta: Metadata) {
        for (label, value) in meta.fields {
            self.field(&label, value);
        }
    }
    fn set_lines(&mut self, lines: Vec<String>, max_lines: usize) {
        self.truncated = lines.len() > max_lines;
        self.lines = lines.into_iter().take(max_lines).collect();
    }
}

fn extension_of(name: &str) -> String {
    name.rsplit_once('.')
        .filter(|(stem, ext)| !stem.is_empty() && !ext.is_empty())
        .map(|(_, ext)| ext.to_ascii_lowercase())
        .unwrap_or_default()
}

fn is_zip(data: &[u8]) -> bool {
    data.starts_with(b"PK\x03\x04")
        || data.starts_with(b"PK\x05\x06")
        || data.starts_with(b"PK\x07\x08")
}

fn looks_like_text(data: &[u8]) -> bool {
    if data.is_empty() {
        return true;
    }
    let sample = &data[..data.len().min(4096)];
    if sample.contains(&0) {
        // UTF-16 text is full of NULs; let the encoding detector judge,
        // then verify the decoded text is plausible (a binary blob can
        // trip the NUL-pattern heuristic, e.g. [0,1,2,3,0,9]).
        let encoding = detect_encoding(sample);
        if !matches!(encoding, TextEncoding::Utf16Le | TextEncoding::Utf16Be) {
            return false;
        }
        let decoded = decode_text(sample, encoding);
        let total = decoded.chars().count().max(1);
        let control = decoded
            .chars()
            .filter(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
            .count();
        return control * 32 <= total;
    }
    let control = sample
        .iter()
        .filter(|&&b| b < 0x09 || (0x0E..0x20).contains(&b) && b != 0x1B)
        .count();
    control * 32 <= sample.len()
}

/// Pick the preview handler for `name` + leading `data` (magic first).
pub fn preview_handler_for(name: &str, data: &[u8]) -> PreviewHandlerKind {
    use PreviewHandlerKind as H;
    let ext = extension_of(name);
    // Magic bytes win over the name.
    if data.starts_with(&[0xFF, 0xD8])
        || data.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10])
        || data.starts_with(b"GIF87a")
        || data.starts_with(b"GIF89a")
        || data.starts_with(b"BM")
        || (data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP")
        || (data.len() >= 2 && data[0] == b'P' && (b'1'..=b'6').contains(&data[1]))
    {
        return H::Image;
    }
    if data.starts_with(b"%PDF-") {
        return H::Pdf;
    }
    if data.starts_with(b"II*\0")
        || data.starts_with(b"MM\0*")
        || data.starts_with(&[0, 0, 1, 0])
        || data.starts_with(&[0, 0, 2, 0])
    {
        return H::Image;
    }
    if data.starts_with(b"ID3")
        || data.starts_with(b"fLaC")
        || (data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WAVE")
        || (data.starts_with(b"OggS") && ext != "ogv")
    {
        return H::Audio;
    }
    if data.starts_with(b"OggS") || data.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        // Ogg video, or Matroska/WebM EBML.
        return if ext == "mka" { H::Audio } else { H::Video };
    }
    if data.len() >= 12 && &data[4..8] == b"ftyp" {
        // ISO-BMFF brand decides: AVIF/HEIC are images and M4A/M4B
        // are audio, not video (the old blanket Video was wrong).
        return match &data[8..12] {
            b"avif" | b"avis" | b"heic" | b"heix" | b"hevc" | b"mif1" | b"msf1" | b"heim"
            | b"heis" => H::Image,
            b"M4A " | b"M4B " | b"M4P " | b"F4A " => H::Audio,
            _ => H::Video,
        };
    }
    if is_font_magic(data) {
        return H::Font;
    }
    if data.starts_with(b"SQLite format 3\0") {
        return H::Database;
    }
    if is_executable_magic(data) {
        return H::Executable;
    }
    if data.starts_with(b"-----BEGIN ") {
        return H::Certificate;
    }
    if data.starts_with(&[0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00]) {
        return H::Shortcut;
    }
    {
        let head = &data[..data.len().min(4096)];
        let head_text = String::from_utf8_lossy(head);
        let trimmed = head_text.trim_start_matches('\u{feff}').trim_start();
        if trimmed.starts_with("BEGIN:VCALENDAR") {
            return H::Calendar;
        }
        if trimmed.starts_with("BEGIN:VCARD") {
            return H::Contact;
        }
        if trimmed.starts_with("[InternetShortcut]") || trimmed.starts_with("[Desktop Entry]") {
            return H::Shortcut;
        }
    }
    if is_zip(data) {
        return match ext.as_str() {
            "docx" | "xlsx" | "pptx" | "odt" | "ods" | "odp" | "epub" => H::Office,
            _ => H::Archive,
        };
    }
    if crate::archive::detect_format(data).is_some()
        || crate::cab::is_cab(data)
        || crate::lz4::is_lz4(data)
        || crate::rpm::is_rpm(data)
        || crate::deb::is_deb(data)
    {
        return H::Archive;
    }
    // Extension dispatch, but only when the bytes do not contradict it:
    // a binary blob named .csv is binary, not a table.
    let textual = looks_like_text(data);
    match ext.as_str() {
        "csv" | "tsv" if textual => return H::Table,
        "svg" if textual => return H::Image,
        "json" | "jsonl" | "xml" | "html" | "htm" if textual => return H::Structured,
        "eml" | "mbox" if textual => return H::Email,
        "msg" => return H::Email,
        "ics" | "ical" if textual => return H::Calendar,
        "vcf" if textual => return H::Contact,
        "url" | "desktop" if textual => return H::Shortcut,
        "lnk" => return H::Shortcut,
        "torrent" => return H::Torrent,
        "pem" | "crt" | "cer" | "key" if textual => return H::Certificate,
        "md" | "markdown" if textual => return H::Markdown,
        "mp3" | "wav" | "flac" | "ogg" | "m4a" | "aac" | "opus" => return H::Audio,
        "mp4" | "mkv" | "avi" | "mov" | "webm" | "wmv" | "m4v" => return H::Video,
        "png" | "jpg" | "jpeg" | "gif" | "bmp" | "webp" | "ppm" | "pgm" | "pnm" | "tif"
        | "tiff" | "avif" | "heic" | "ico" => return H::Image,
        "zip" | "7z" | "rar" | "tar" | "gz" | "bz2" | "xz" | "zst" | "iso" | "cab" | "lz4"
        | "deb" | "cpio" | "ar" | "rpm" => return H::Archive,
        "docx" | "xlsx" | "pptx" | "odt" | "ods" | "odp" | "epub" => return H::Office,
        _ => {}
    }
    if textual {
        H::Text
    } else {
        H::Binary
    }
}

/// Run the handler for `name` over `data` (already size-capped by the
/// caller for archives; see `preview_document_file`).
pub fn preview_document(name: &str, data: &[u8], max_lines: usize) -> PreviewDocument {
    use PreviewHandlerKind as H;
    let max_lines = max_lines.max(1);
    let handler = preview_handler_for(name, data);
    let mut doc = PreviewDocument::new(handler);
    match handler {
        H::Image => {
            if extension_of(name) == "svg" && looks_like_text(data) {
                svg_preview(data, max_lines, &mut doc);
            }
            if let Some(meta) = image_metadata(data) {
                doc.field("Format", meta.kind);
                doc.absorb(meta);
            }
            if let Some(meta) = metadata_from_bytes(data) {
                doc.absorb(meta);
            }
        }
        H::Pdf => doc.absorb(parse_pdf(data)),
        H::Audio => {
            if let Some(meta) = metadata_from_bytes(data).or_else(|| wav_metadata(data)) {
                doc.absorb(meta);
            }
            if let Some(meta) = ogg_metadata(data) {
                doc.absorb(meta);
            }
        }
        H::Video => {
            if let Some(meta) = mp4_metadata(data) {
                doc.absorb(meta);
            }
            if let Some(meta) = ebml_metadata(data) {
                doc.absorb(meta);
            }
            if let Some(meta) = ogg_metadata(data) {
                doc.absorb(meta);
            }
        }
        H::Archive => archive_preview(data, max_lines, &mut doc),
        H::Office => office_preview(name, data, max_lines, &mut doc),
        H::Table => table_preview(name, data, max_lines, &mut doc),
        H::Structured => structured_preview(name, data, max_lines, &mut doc),
        H::Markdown => {
            let tp = preview_text(data, max_lines.saturating_mul(4));
            let headings: Vec<String> = tp
                .lines
                .iter()
                .filter(|l| l.trim_start().starts_with('#'))
                .cloned()
                .collect();
            if !headings.is_empty() {
                doc.field("Headings", headings.len().to_string());
            }
            doc.set_lines(tp.lines, max_lines);
            doc.truncated |= tp.truncated;
        }
        H::Text => {
            let tp = preview_text(data, max_lines);
            doc.field(
                "Encoding",
                match tp.encoding {
                    TextEncoding::Utf8 => "UTF-8",
                    TextEncoding::Utf16Le => "UTF-16 LE",
                    TextEncoding::Utf16Be => "UTF-16 BE",
                    TextEncoding::Latin1 => "Latin-1",
                },
            );
            doc.set_lines(
                tp.lines
                    .into_iter()
                    .map(|l| l.replace('\t', "    "))
                    .collect(),
                max_lines,
            );
            doc.truncated = tp.truncated;
        }
        H::Font => {
            if let Some(meta) = font_metadata(data) {
                doc.absorb(meta);
            }
        }
        H::Email => email_preview(name, data, max_lines, &mut doc),
        H::Calendar => calendar_preview(data, max_lines, &mut doc),
        H::Contact => contact_preview(data, max_lines, &mut doc),
        H::Shortcut => shortcut_preview(name, data, &mut doc),
        H::Executable => {
            if let Some(meta) = executable_metadata(data) {
                doc.absorb(meta);
            }
        }
        H::Database => {
            if let Some(meta) = sqlite_metadata(data) {
                doc.absorb(meta);
            }
        }
        H::Certificate => certificate_preview(data, max_lines, &mut doc),
        H::Torrent => torrent_preview(data, max_lines, &mut doc),
        H::Binary => {
            let dump = preview_hex(data, max_lines.saturating_mul(16));
            doc.truncated = data.len() > max_lines.saturating_mul(16);
            doc.lines = dump.lines().map(str::to_string).collect();
        }
    }
    doc
}

/// Preview a file from disk with per-handler read caps: text/structured
/// 256 KiB, metadata 4 MiB, archives/office 64 MiB (their listers need
/// the container; anything larger gets an honest size note, not a
/// whole-file read into the UI worker).
pub fn preview_document_file(path: &Path, max_lines: usize) -> Option<PreviewDocument> {
    let name = path.file_name()?.to_string_lossy().into_owned();
    let size = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let head = read_head(path, 8192)?;
    let handler = preview_handler_for(&name, &head);
    // .msg is a compound file: directory/FAT sectors can sit past
    // the 256 KiB text cap, so it gets a container-sized cap.
    let cap: usize = if extension_of(&name) == "msg" {
        16 * 1024 * 1024
    } else {
        match handler {
            PreviewHandlerKind::Archive | PreviewHandlerKind::Office => 64 * 1024 * 1024,
            PreviewHandlerKind::Table
            | PreviewHandlerKind::Structured
            | PreviewHandlerKind::Markdown
            | PreviewHandlerKind::Text
            | PreviewHandlerKind::Binary
            | PreviewHandlerKind::Email
            | PreviewHandlerKind::Calendar
            | PreviewHandlerKind::Contact
            | PreviewHandlerKind::Shortcut
            | PreviewHandlerKind::Certificate
            | PreviewHandlerKind::Torrent => 256 * 1024,
            _ => 4 * 1024 * 1024,
        }
    };
    if matches!(
        handler,
        PreviewHandlerKind::Archive | PreviewHandlerKind::Office
    ) && size > cap as u64
    {
        let mut doc = PreviewDocument::new(handler);
        doc.lines = vec![format!(
            "Archive is {} bytes; listing is capped at {} bytes.",
            size, cap
        )];
        doc.truncated = true;
        return Some(doc);
    }
    let data = read_head(path, cap)?;
    let mut doc = preview_document(&name, &data, max_lines);
    if size > data.len() as u64
        && matches!(
            handler,
            PreviewHandlerKind::Table
                | PreviewHandlerKind::Structured
                | PreviewHandlerKind::Markdown
                | PreviewHandlerKind::Text
                | PreviewHandlerKind::Binary
                | PreviewHandlerKind::Email
                | PreviewHandlerKind::Calendar
                | PreviewHandlerKind::Contact
                | PreviewHandlerKind::Shortcut
                | PreviewHandlerKind::Certificate
                | PreviewHandlerKind::Torrent
        )
    {
        doc.truncated = true;
    }
    Some(doc)
}

fn archive_preview(data: &[u8], max_lines: usize, doc: &mut PreviewDocument) {
    // Package metadata first when the archive is a package:
    // name/version/architecture are what a user previewing a
    // .deb/.rpm actually wants, ahead of the payload listing.
    if crate::deb::is_deb(data) {
        if let Ok(info) = crate::deb::deb_info(data) {
            doc.field("Package", info.file_stem());
            if let Some(maintainer) = &info.maintainer {
                doc.field("Maintainer", maintainer.clone());
            }
            if let Some(description) = &info.description {
                doc.field("Description", description.clone());
            }
        }
    } else if crate::rpm::is_rpm(data) {
        if let Ok(info) = crate::rpm::rpm_info(data) {
            doc.field("Package", info.nevra());
            if let Some(summary) = &info.summary {
                doc.field("Summary", summary.clone());
            }
        }
    }
    match crate::archive::list_archive(data) {
        Ok(entries) => {
            let total: u64 = entries
                .iter()
                .fold(0u64, |acc, e| acc.saturating_add(e.size));
            doc.field("Entries", entries.len().to_string());
            doc.field("Uncompressed size", format!("{total} bytes"));
            let lines = entries
                .iter()
                .map(|e| {
                    if e.is_dir {
                        format!("{}/", e.name.trim_end_matches('/'))
                    } else {
                        format!("{}  ({} bytes)", e.name, e.size)
                    }
                })
                .collect();
            doc.set_lines(lines, max_lines);
        }
        Err(e) => {
            doc.lines = vec![format!("Cannot list archive: {e}")];
        }
    }
}

/// Extract inert text between `<prefix:tag ...>` and `</prefix:tag>`
/// (namespace-agnostic local-name match), XML-unescaped.
fn xml_tag_text(xml: &str, local: &str) -> Option<String> {
    let bytes = xml.as_bytes();
    let mut search = 0usize;
    while let Some(rel) = xml[search..].find('<') {
        let lt = search + rel;
        let rest = &xml[lt + 1..];
        if rest.starts_with('/') || rest.starts_with('?') || rest.starts_with('!') {
            search = lt + 1;
            continue;
        }
        let name_end = rest
            .find(|c: char| c.is_whitespace() || c == '>' || c == '/')
            .unwrap_or(rest.len());
        let tag = &rest[..name_end];
        if tag.rsplit(':').next().unwrap_or(tag) != local {
            search = lt + 1;
            continue;
        }
        let gt = rest.find('>')?;
        if rest[..gt].trim_end().ends_with('/') {
            return None; // self-closing: present but empty
        }
        let inner_start = lt + 1 + gt + 1;
        // Find the matching close tag by local name.
        let mut pos = inner_start;
        while let Some(rel) = xml[pos..].find("</") {
            let close = pos + rel;
            let crest = &xml[close + 2..];
            let cend = crest
                .find(|c: char| c.is_whitespace() || c == '>')
                .unwrap_or(crest.len());
            let ctag = &crest[..cend];
            if ctag.rsplit(':').next().unwrap_or(ctag) == local {
                let inner = &xml[inner_start..close];
                // Strip any nested markup, keep text.
                let mut text = String::new();
                let mut in_tag = false;
                for ch in inner.chars() {
                    match ch {
                        '<' => in_tag = true,
                        '>' => in_tag = false,
                        _ if !in_tag => text.push(ch),
                        _ => {}
                    }
                }
                let _ = bytes;
                return Some(crate::net::xml_unescape(text.trim()));
            }
            pos = close + 2;
        }
        return None;
    }
    None
}

fn office_preview(name: &str, data: &[u8], max_lines: usize, doc: &mut PreviewDocument) {
    let ext = extension_of(name);
    doc.field(
        "Doc type",
        match ext.as_str() {
            "docx" => "Word document",
            "xlsx" => "Excel workbook",
            "pptx" => "PowerPoint presentation",
            "odt" => "OpenDocument text",
            "ods" => "OpenDocument spreadsheet",
            "odp" => "OpenDocument presentation",
            "epub" => "EPUB book",
            _ => "Office document",
        },
    );
    let Ok(entries) = crate::archive::list_zip(data) else {
        doc.lines = vec!["Cannot list document container.".to_string()];
        return;
    };
    doc.field("Entries", entries.len().to_string());
    // Core properties (OOXML docProps, ODF meta.xml, EPUB OPF) are inert
    // XML: read title/creator/etc. as text, never resolve references.
    let read_entry = |want: &dyn Fn(&str) -> bool| -> Option<String> {
        let entry = entries.iter().find(|e| want(&e.name))?;
        if entry.uncompressed_size > 1024 * 1024 {
            return None;
        }
        let bytes = crate::archive::read_zip_entry(data, entry).ok()?;
        Some(String::from_utf8_lossy(&bytes).into_owned())
    };
    if let Some(core) = read_entry(&|n| n == "docProps/core.xml" || n == "meta.xml") {
        for (tag, label) in [
            ("title", "Title"),
            ("creator", "Author"),
            ("lastModifiedBy", "Last modified by"),
            ("subject", "Subject"),
            ("keywords", "Keywords"),
            ("created", "Created"),
            ("modified", "Modified"),
            ("date", "Date"),
            ("language", "Language"),
        ] {
            if let Some(v) = xml_tag_text(&core, tag) {
                doc.field(label, v);
            }
        }
    }
    if let Some(app) = read_entry(&|n| n == "docProps/app.xml") {
        for (tag, label) in [
            ("Pages", "Pages"),
            ("Words", "Words"),
            ("Paragraphs", "Paragraphs"),
            ("Slides", "Slides"),
            ("Company", "Company"),
            ("Application", "Application"),
        ] {
            if let Some(v) = xml_tag_text(&app, tag) {
                doc.field(label, v);
            }
        }
    }
    if ext == "epub" {
        if let Some(opf) = read_entry(&|n| n.to_ascii_lowercase().ends_with(".opf")) {
            for (tag, label) in [
                ("title", "Title"),
                ("creator", "Author"),
                ("language", "Language"),
                ("publisher", "Publisher"),
                ("date", "Date"),
                ("description", "Description"),
            ] {
                if let Some(v) = xml_tag_text(&opf, tag) {
                    doc.field(label, v);
                }
            }
        }
    }
    // Sheet / slide / chapter inventory as the visible lines.
    let inventory: Vec<String> = entries
        .iter()
        .filter(|e| {
            let n = e.name.to_ascii_lowercase();
            (n.starts_with("xl/worksheets/sheet")
                || n.starts_with("ppt/slides/slide")
                || n.ends_with(".xhtml")
                || n.ends_with(".html"))
                && !e.is_dir
        })
        .map(|e| e.name.clone())
        .collect();
    if inventory.is_empty() {
        let lines = entries
            .iter()
            .map(|e| format!("{}  ({} bytes)", e.name, e.uncompressed_size))
            .collect();
        doc.set_lines(lines, max_lines);
    } else {
        doc.set_lines(inventory, max_lines);
    }
}

/// Split one CSV/TSV record honoring double-quoted fields (`""` = quote).
fn split_delimited(line: &str, delim: char) -> Vec<String> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut chars = line.chars().peekable();
    let mut quoted = false;
    while let Some(c) = chars.next() {
        if quoted {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    cur.push('"');
                    chars.next();
                } else {
                    quoted = false;
                }
            } else {
                cur.push(c);
            }
        } else if c == '"' && cur.is_empty() {
            quoted = true;
        } else if c == delim {
            fields.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    fields.push(cur);
    fields
}

fn table_preview(name: &str, data: &[u8], max_lines: usize, doc: &mut PreviewDocument) {
    let delim = if extension_of(name) == "tsv" {
        '\t'
    } else {
        ','
    };
    let tp = preview_text(data, max_lines.saturating_add(1));
    let rows: Vec<Vec<String>> = tp
        .lines
        .iter()
        .filter(|l| !l.trim().is_empty())
        .map(|l| split_delimited(l, delim))
        .collect();
    if let Some(header) = rows.first() {
        doc.field("Columns", header.len().to_string());
        doc.field("Header", header.join(", "));
    }
    doc.field("Rows shown", rows.len().saturating_sub(1).to_string());
    let lines = rows.iter().map(|r| r.join("  |  ")).collect();
    doc.set_lines(lines, max_lines);
    doc.truncated |= tp.truncated;
}

fn structured_preview(name: &str, data: &[u8], max_lines: usize, doc: &mut PreviewDocument) {
    let ext = extension_of(name);
    let text = decode_text(data, detect_encoding(data));
    let lines: Vec<String> = if ext == "json" || ext == "jsonl" {
        pretty_json(&text)
    } else {
        pretty_xml(&text)
    };
    doc.field(
        "Format",
        match ext.as_str() {
            "json" => "JSON",
            "jsonl" => "JSON Lines",
            "xml" => "XML",
            "svg" => "SVG",
            _ => "HTML",
        },
    );
    doc.set_lines(lines, max_lines);
}

/// Indent JSON by structure (string-aware); invalid JSON degrades to
/// plain lines rather than an error — this is a preview, not a parser.
fn pretty_json(text: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut cur = String::new();
    let mut indent = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    let push = |lines: &mut Vec<String>, cur: &mut String, indent: usize| {
        let trimmed = cur.trim();
        if !trimmed.is_empty() {
            lines.push(format!("{}{}", "  ".repeat(indent), trimmed));
        }
        cur.clear();
    };
    for c in text.chars() {
        if in_string {
            cur.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
            continue;
        }
        match c {
            '"' => {
                in_string = true;
                cur.push(c);
            }
            '{' | '[' => {
                cur.push(c);
                push(&mut lines, &mut cur, indent);
                indent += 1;
            }
            '}' | ']' => {
                push(&mut lines, &mut cur, indent);
                indent = indent.saturating_sub(1);
                cur.push(c);
            }
            ',' => {
                cur.push(c);
                push(&mut lines, &mut cur, indent);
            }
            ':' => {
                cur.push_str(": ");
            }
            ' ' | '\t' if cur.ends_with(": ") => {}
            '\n' => push(&mut lines, &mut cur, indent),
            _ => cur.push(c),
        }
        if lines.len() > 4096 {
            break;
        }
    }
    push(&mut lines, &mut cur, indent);
    if lines.is_empty() {
        text.lines().map(str::to_string).collect()
    } else {
        lines
    }
}

/// One tag per line, indented by nesting depth (best-effort).
fn pretty_xml(text: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut depth = 0usize;
    let mut rest = text;
    while !rest.is_empty() && lines.len() <= 4096 {
        if let Some(stripped) = rest.strip_prefix('<') {
            let Some(gt) = stripped.find('>') else { break };
            let tag = &stripped[..gt + 1];
            let closing = tag.starts_with('/');
            let self_closing = tag.trim_end().ends_with("/>");
            if closing {
                depth = depth.saturating_sub(1);
            }
            lines.push(format!("{}<{}", "  ".repeat(depth), tag));
            if !closing && !self_closing && !tag.starts_with('!') && !tag.starts_with('?') {
                depth += 1;
            }
            rest = &stripped[gt + 1..];
        } else {
            let end = rest.find('<').unwrap_or(rest.len());
            let chunk = rest[..end].trim();
            if !chunk.is_empty() {
                lines.push(format!("{}{}", "  ".repeat(depth), chunk));
            }
            rest = &rest[end..];
        }
    }
    if lines.is_empty() {
        text.lines().map(str::to_string).collect()
    } else {
        lines
    }
}

/// Dimensions/format for raster images without decoding pixels.
pub fn image_metadata(data: &[u8]) -> Option<Metadata> {
    let mut meta = Metadata::new("Image");
    let (format, width, height) = if data.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10])
        && data.len() >= 24
        && &data[12..16] == b"IHDR"
    {
        (
            "PNG image",
            u32::from_be_bytes(data[16..20].try_into().ok()?),
            u32::from_be_bytes(data[20..24].try_into().ok()?),
        )
    } else if (data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a")) && data.len() >= 10 {
        (
            "GIF image",
            u16::from_le_bytes(data[6..8].try_into().ok()?) as u32,
            u16::from_le_bytes(data[8..10].try_into().ok()?) as u32,
        )
    } else if data.starts_with(b"BM") && data.len() >= 26 {
        let w = i32::from_le_bytes(data[18..22].try_into().ok()?);
        let h = i32::from_le_bytes(data[22..26].try_into().ok()?);
        ("BMP image", w.unsigned_abs(), h.unsigned_abs())
    } else if data.len() >= 30 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        // VP8X carries canvas size-1 as 24-bit LE at offsets 24/27.
        if &data[12..16] == b"VP8X" {
            let w = 1 + (data[24] as u32 | (data[25] as u32) << 8 | (data[26] as u32) << 16);
            let h = 1 + (data[27] as u32 | (data[28] as u32) << 8 | (data[29] as u32) << 16);
            ("WebP image", w, h)
        } else {
            ("WebP image", 0, 0)
        }
    } else if data.starts_with(&[0xFF, 0xD8]) {
        let (w, h) = jpeg_dimensions(data)?;
        ("JPEG image", w, h)
    } else if (data.starts_with(b"II*\0") || data.starts_with(b"MM\0*")) && data.len() >= 8 {
        // TIFF: first IFD offset, then tag 256/257 (width/height,
        // SHORT or LONG). Defensive: any miss yields 0x0.
        let le = data.starts_with(b"II");
        let u16_at = |at: usize| -> Option<u16> {
            let b: [u8; 2] = data.get(at..at + 2)?.try_into().ok()?;
            Some(if le {
                u16::from_le_bytes(b)
            } else {
                u16::from_be_bytes(b)
            })
        };
        let u32_at = |at: usize| -> Option<u32> {
            let b: [u8; 4] = data.get(at..at + 4)?.try_into().ok()?;
            Some(if le {
                u32::from_le_bytes(b)
            } else {
                u32::from_be_bytes(b)
            })
        };
        let (mut w, mut h) = (0u32, 0u32);
        if let Some(ifd) = u32_at(4).map(|v| v as usize) {
            let count = u16_at(ifd).unwrap_or(0) as usize;
            for i in 0..count.min(512) {
                let entry = ifd + 2 + i * 12;
                let (Some(tag), Some(ty)) = (u16_at(entry), u16_at(entry + 2)) else {
                    break;
                };
                let value = match ty {
                    3 => u16_at(entry + 8).map(|v| v as u32),
                    4 => u32_at(entry + 8),
                    _ => None,
                };
                match (tag, value) {
                    (256, Some(v)) => w = v,
                    (257, Some(v)) => h = v,
                    _ => {}
                }
            }
        }
        ("TIFF image", w, h)
    } else if (data.starts_with(&[0, 0, 1, 0]) || data.starts_with(&[0, 0, 2, 0]))
        && data.len() >= 8
    {
        // ICO/CUR directory: count, then 16-byte entries whose
        // first two bytes are width/height (0 means 256).
        let count = u16::from_le_bytes([data[4], data[5]]);
        let (w, h) = if count > 0 && data.len() >= 8 {
            (
                if data[6] == 0 { 256 } else { data[6] as u32 },
                if data[7] == 0 { 256 } else { data[7] as u32 },
            )
        } else {
            (0, 0)
        };
        let mut meta = Metadata::new(if data[2] == 2 { "Cursor" } else { "Icon" });
        meta.push("Images", count.to_string());
        if w > 0 {
            meta.push("Dimensions", format!("{w} × {h} px"));
        }
        return Some(meta);
    } else if data.len() >= 12 && &data[4..8] == b"ftyp" {
        (
            match &data[8..12] {
                b"avif" | b"avis" => "AVIF image",
                b"heic" | b"heix" | b"hevc" | b"mif1" | b"msf1" => "HEIF image",
                _ => return None,
            },
            0,
            0,
        )
    } else if data.len() >= 2 && data[0] == b'P' && (b'1'..=b'6').contains(&data[1]) {
        let text = String::from_utf8_lossy(&data[..data.len().min(256)]);
        let mut nums = text
            .split_whitespace()
            .skip(1)
            .filter_map(|t| t.parse::<u32>().ok());
        ("Netpbm image", nums.next()?, nums.next()?)
    } else {
        return None;
    };
    meta.kind = format;
    if width > 0 && height > 0 {
        meta.push("Dimensions", format!("{width} × {height} px"));
    }
    Some(meta)
}

fn jpeg_dimensions(data: &[u8]) -> Option<(u32, u32)> {
    let mut pos = 2usize;
    while pos + 4 <= data.len() {
        if data[pos] != 0xFF {
            return None;
        }
        let marker = data[pos + 1];
        if marker == 0xDA || marker == 0xD9 {
            return None;
        }
        let len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        if len < 2 || pos + 2 + len > data.len() {
            return None;
        }
        // SOF0/SOF1/SOF2 carry height/width after precision byte.
        if matches!(marker, 0xC0 | 0xC1 | 0xC2) && len >= 7 {
            let h = u16::from_be_bytes([data[pos + 5], data[pos + 6]]) as u32;
            let w = u16::from_be_bytes([data[pos + 7], data[pos + 8]]) as u32;
            return Some((w, h));
        }
        pos += 2 + len;
    }
    None
}

/// WAV (RIFF) fmt/data chunk summary.
pub fn wav_metadata(data: &[u8]) -> Option<Metadata> {
    if data.len() < 44 || &data[0..4] != b"RIFF" || &data[8..12] != b"WAVE" {
        return None;
    }
    let mut meta = Metadata::new("WAV audio");
    let mut pos = 12usize;
    let mut byte_rate = 0u32;
    while pos + 8 <= data.len() {
        let id = &data[pos..pos + 4];
        let len = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().ok()?) as usize;
        let body = data.get(pos + 8..pos + 8 + len.min(data.len().saturating_sub(pos + 8)))?;
        if id == b"fmt " && body.len() >= 16 {
            let channels = u16::from_le_bytes(body[2..4].try_into().ok()?);
            let rate = u32::from_le_bytes(body[4..8].try_into().ok()?);
            byte_rate = u32::from_le_bytes(body[8..12].try_into().ok()?);
            let bits = u16::from_le_bytes(body[14..16].try_into().ok()?);
            meta.push("Channels", channels.to_string());
            meta.push("Sample rate", format!("{rate} Hz"));
            if bits > 0 {
                meta.push("Bit depth", format!("{bits} bit"));
            }
        }
        if id == b"data" && byte_rate > 0 {
            let secs = len as f64 / byte_rate as f64;
            meta.push("Duration", format!("{secs:.1} s"));
        }
        pos += 8 + len + (len % 2);
    }
    Some(meta)
}

/// MP4/MOV (ISO-BMFF) brand, duration, and track dimensions from boxes.
pub fn mp4_metadata(data: &[u8]) -> Option<Metadata> {
    if data.len() < 12 || &data[4..8] != b"ftyp" {
        return None;
    }
    let mut meta = Metadata::new("Video");
    let brand = String::from_utf8_lossy(&data[8..12]).trim().to_string();
    meta.push("Brand", brand);
    fn boxes(data: &[u8], start: usize, end: usize, depth: usize, meta: &mut Metadata) {
        if depth > 4 {
            return;
        }
        let mut pos = start;
        while pos + 8 <= end.min(data.len()) {
            let size32 = u32::from_be_bytes(match data[pos..pos + 4].try_into() {
                Ok(b) => b,
                Err(_) => return,
            }) as usize;
            let kind = &data[pos + 4..pos + 8];
            let (header, size) = if size32 == 1 && pos + 16 <= data.len() {
                let large = u64::from_be_bytes(match data[pos + 8..pos + 16].try_into() {
                    Ok(b) => b,
                    Err(_) => return,
                });
                (16usize, large as usize)
            } else if size32 == 0 {
                (8usize, end - pos)
            } else {
                (8usize, size32)
            };
            if size < header || pos + size > data.len() && kind != b"mdat" {
                // Truncated final box (common in a head-only read): stop.
                if pos + header > data.len() {
                    return;
                }
            }
            let body_start = pos + header;
            let body_end = (pos + size).min(data.len());
            match kind {
                b"moov" | b"trak" | b"mdia" | b"minf" | b"stbl" => {
                    boxes(data, body_start, body_end, depth + 1, meta)
                }
                b"mvhd" if body_end - body_start >= 20 => {
                    let version = data[body_start];
                    let (timescale, duration) = if version == 1 && body_end - body_start >= 32 {
                        (
                            u32::from_be_bytes(
                                data[body_start + 20..body_start + 24].try_into().unwrap(),
                            ),
                            u64::from_be_bytes(
                                data[body_start + 24..body_start + 32].try_into().unwrap(),
                            ),
                        )
                    } else {
                        (
                            u32::from_be_bytes(
                                data[body_start + 12..body_start + 16].try_into().unwrap(),
                            ),
                            u32::from_be_bytes(
                                data[body_start + 16..body_start + 20].try_into().unwrap(),
                            ) as u64,
                        )
                    };
                    if timescale > 0 {
                        meta.push(
                            "Duration",
                            format!("{:.1} s", duration as f64 / timescale as f64),
                        );
                    }
                }
                b"tkhd" if body_end - body_start >= 8 => {
                    // Width/height are the last 8 bytes, 16.16 fixed point.
                    let w =
                        u32::from_be_bytes(data[body_end - 8..body_end - 4].try_into().unwrap())
                            >> 16;
                    let h =
                        u32::from_be_bytes(data[body_end - 4..body_end].try_into().unwrap()) >> 16;
                    if w > 0 && h > 0 {
                        meta.push("Dimensions", format!("{w} × {h} px"));
                    }
                }
                _ => {}
            }
            if size == 0 {
                return;
            }
            pos += size;
        }
    }
    boxes(data, 0, data.len(), 0, &mut meta);
    Some(meta)
}

// ---------------------------------------------------------------------------
// Font / email / calendar / contact / shortcut / executable / database /
// certificate / torrent / SVG / Ogg / EBML handlers. Same contract as
// the rest of this module: bounded, defensive, inert (nothing is
// executed, opened as a database, or resolved over the network), and
// private-key material is never echoed into a preview.
// ---------------------------------------------------------------------------

fn is_font_magic(data: &[u8]) -> bool {
    data.starts_with(&[0, 1, 0, 0])
        || data.starts_with(b"OTTO")
        || data.starts_with(b"true")
        || data.starts_with(b"typ1")
        || data.starts_with(b"ttcf")
        || data.starts_with(b"wOFF")
        || data.starts_with(b"wOF2")
}

fn be_u16(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(data.get(at..at + 2)?.try_into().ok()?))
}
fn be_u32(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

/// WOFF2 known table tags, in spec index order (flags low 6 bits;
/// 63 means a literal 4-byte tag follows).
const WOFF2_KNOWN_TAGS: [&str; 63] = [
    "cmap", "head", "hhea", "hmtx", "maxp", "name", "OS/2", "post", "cvt ", "fpgm", "glyf", "loca",
    "prep", "CFF ", "VORG", "EBDT", "EBLC", "gasp", "hdmx", "kern", "LTSH", "PCLT", "VDMX", "vhea",
    "vmtx", "BASE", "GDEF", "GPOS", "GSUB", "EBSC", "JSTF", "MATH", "CBDT", "CBLC", "COLR", "CPAL",
    "SVG ", "sbix", "acnt", "avar", "bdat", "bloc", "bsln", "cvar", "fdsc", "feat", "fmtx", "fvar",
    "gvar", "hsty", "just", "lcar", "mort", "morx", "opbd", "prop", "trak", "Zapf", "Silf", "Glat",
    "Gloc", "Feat", "Sill",
];

/// WOFF2 UIntBase128: 1-5 bytes, 7 bits each, no leading zero
/// byte, value must fit u32. Returns (value, bytes consumed).
fn woff2_base128(data: &[u8], at: usize) -> Option<(u32, usize)> {
    let mut value: u64 = 0;
    for i in 0..5 {
        let byte = *data.get(at + i)?;
        if i == 0 && byte == 0x80 {
            return None; // leading zero group is invalid
        }
        value = (value << 7) | u64::from(byte & 0x7f);
        if value > u64::from(u32::MAX) {
            return None;
        }
        if byte & 0x80 == 0 {
            return Some((value as u32, i + 1));
        }
    }
    None // more than 5 bytes
}

/// WOFF/WOFF2 metadata: full header + table directory (tags and
/// original lengths), metadata/private-data presence, and honest
/// truncation notes. Table *data* is zlib- (WOFF) or Brotli-
/// compressed (WOFF2) and is not decompressed here, so no family
/// name is claimed from the compressed `name` table.
fn woff_metadata(data: &[u8], meta: &mut Metadata) {
    let woff2 = data.starts_with(b"wOF2");
    meta.push(
        "Format",
        if woff2 {
            "WOFF2 web font"
        } else {
            "WOFF web font"
        },
    );
    if let Some(flavor) = data.get(4..8) {
        meta.push(
            "Flavor",
            match flavor {
                b"OTTO" => "OpenType/CFF".to_string(),
                [0, 1, 0, 0] => "TrueType".to_string(),
                b"true" => "TrueType (Apple)".to_string(),
                other => String::from_utf8_lossy(other).trim().to_string(),
            },
        );
    }
    let declared_len = be_u32(data, 8).unwrap_or(0) as usize;
    if declared_len > 0 {
        meta.push("File size", format!("{declared_len} bytes"));
        if declared_len > data.len() {
            meta.push(
                "Truncated",
                format!(
                    "header declares {declared_len} bytes, preview has {}",
                    data.len()
                ),
            );
        }
    }
    let num_tables = be_u16(data, 12).unwrap_or(0) as usize;
    meta.push("Tables", num_tables.to_string());
    if let Some(total) = be_u32(data, 16) {
        meta.push("Uncompressed size", format!("{total} bytes"));
    }
    // Header layouts differ after totalSfntSize (offset 16):
    // WOFF:  major/minor at 20, meta/priv at 24..44.
    // WOFF2: totalCompressedSize at 20, major/minor at 24,
    //        meta/priv at 28..48.
    let (version_at, meta_at) = if woff2 { (24, 28) } else { (20, 24) };
    if woff2 {
        if let Some(compressed) = be_u32(data, 20) {
            meta.push("Compressed table data", format!("{compressed} bytes"));
        }
    }
    if let (Some(major), Some(minor)) = (be_u16(data, version_at), be_u16(data, version_at + 2)) {
        if major > 0 || minor > 0 {
            meta.push("Version", format!("{major}.{minor}"));
        }
    }
    let meta_offset = be_u32(data, meta_at).unwrap_or(0);
    let meta_len = be_u32(data, meta_at + 4).unwrap_or(0);
    let meta_orig_len = be_u32(data, meta_at + 8).unwrap_or(0);
    if meta_offset > 0 && meta_len > 0 {
        meta.push(
            "Metadata block",
            format!("{meta_len} bytes compressed, {meta_orig_len} bytes XML"),
        );
    }
    let priv_offset = be_u32(data, meta_at + 12).unwrap_or(0);
    let priv_len = be_u32(data, meta_at + 16).unwrap_or(0);
    if priv_offset > 0 && priv_len > 0 {
        meta.push("Private data", format!("{priv_len} bytes"));
    }
    // Table directory.
    let mut tags: Vec<String> = Vec::new();
    let mut directory_truncated = false;
    if woff2 {
        let mut at = 48usize;
        for _ in 0..num_tables.min(512) {
            let Some(&flags) = data.get(at) else {
                directory_truncated = true;
                break;
            };
            at += 1;
            let tag_index = flags & 0x3f;
            let transform = flags >> 6;
            let tag = if tag_index == 63 {
                let Some(raw) = data.get(at..at + 4) else {
                    directory_truncated = true;
                    break;
                };
                at += 4;
                String::from_utf8_lossy(raw).trim().to_string()
            } else {
                WOFF2_KNOWN_TAGS[tag_index as usize].trim().to_string()
            };
            let Some((orig_len, used)) = woff2_base128(data, at) else {
                directory_truncated = true;
                break;
            };
            at += used;
            // Transformed glyf/loca carry a transformLength;
            // version 3 is the null transform (no length follows).
            if (tag == "glyf" || tag == "loca") && transform != 3 {
                let Some((_transform_len, used)) = woff2_base128(data, at) else {
                    directory_truncated = true;
                    break;
                };
                at += used;
            }
            tags.push(format!("{tag} ({orig_len})"));
        }
    } else {
        // WOFF table directory: 20-byte records after the
        // 44-byte header (tag, offset, compLength, origLength,
        // origChecksum).
        for i in 0..num_tables.min(512) {
            let rec = 44 + i * 20;
            let Some(raw_tag) = data.get(rec..rec + 4) else {
                directory_truncated = true;
                break;
            };
            let tag = String::from_utf8_lossy(raw_tag).trim().to_string();
            let orig_len = be_u32(data, rec + 12).unwrap_or(0);
            tags.push(format!("{tag} ({orig_len})"));
        }
    }
    if !tags.is_empty() {
        meta.push("Table directory", tags.join(", "));
    }
    if directory_truncated || num_tables > 512 {
        meta.push(
            "Directory",
            "truncated or implausible table count; listing is partial".to_string(),
        );
    }
    meta.push(
        "Table data",
        if woff2 {
            "Brotli-compressed; directory read, tables not decompressed".to_string()
        } else {
            "zlib-compressed; directory read, tables not decompressed".to_string()
        },
    );
}

/// Font metadata: sfnt (TTF/OTF/TTC) table directory + `name` table
/// family/full/version, `head` units-per-em, `maxp` glyph count;
/// WOFF/WOFF2 header + table directory (compressed table data is
/// not decompressed, stated as such).
pub fn font_metadata(data: &[u8]) -> Option<Metadata> {
    if !is_font_magic(data) {
        return None;
    }
    let mut meta = Metadata::new("Font");
    if data.starts_with(b"wOFF") || data.starts_with(b"wOF2") {
        woff_metadata(data, &mut meta);
        return Some(meta);
    }
    // TTC: first font offset at byte 12; parse that font.
    let base = if data.starts_with(b"ttcf") {
        meta.push("Format", "TrueType Collection");
        if let Some(n) = be_u32(data, 8) {
            meta.push("Fonts in collection", n.to_string());
        }
        be_u32(data, 12)? as usize
    } else {
        meta.push(
            "Format",
            if data.starts_with(b"OTTO") {
                "OpenType/CFF font"
            } else {
                "TrueType font"
            },
        );
        0
    };
    let num_tables = be_u16(data, base + 4)? as usize;
    if num_tables > 512 {
        return Some(meta);
    }
    meta.push("Tables", num_tables.to_string());
    let table = |tag: &[u8; 4]| -> Option<(usize, usize)> {
        for i in 0..num_tables {
            let rec = base + 12 + i * 16;
            if data.get(rec..rec + 4)? == tag {
                let off = be_u32(data, rec + 8)? as usize;
                let len = be_u32(data, rec + 12)? as usize;
                return Some((off, len));
            }
        }
        None
    };
    if let Some((off, _)) = table(b"head") {
        if let Some(upem) = be_u16(data, off + 18) {
            if upem > 0 {
                meta.push("Units per em", upem.to_string());
            }
        }
    }
    if let Some((off, _)) = table(b"maxp") {
        if let Some(glyphs) = be_u16(data, off + 4) {
            meta.push("Glyphs", glyphs.to_string());
        }
    }
    if let Some((off, len)) = table(b"name") {
        // name table: format, count, stringOffset, then records of
        // (platform, encoding, language, nameID, length, offset).
        let count = be_u16(data, off + 2).unwrap_or(0) as usize;
        let storage = off + be_u16(data, off + 4).unwrap_or(0) as usize;
        let wanted = [
            (1u16, "Family"),
            (2, "Style"),
            (4, "Full name"),
            (5, "Version"),
            (6, "PostScript name"),
        ];
        for (name_id, label) in wanted {
            let mut best: Option<String> = None;
            for i in 0..count.min(1024) {
                let rec = off + 6 + i * 12;
                if rec + 12 > off + len {
                    break;
                }
                let platform = be_u16(data, rec).unwrap_or(0);
                let id = be_u16(data, rec + 6).unwrap_or(0);
                if id != name_id {
                    continue;
                }
                let slen = be_u16(data, rec + 8).unwrap_or(0) as usize;
                let soff = storage + be_u16(data, rec + 10).unwrap_or(0) as usize;
                let Some(raw) = data.get(soff..soff + slen) else {
                    continue;
                };
                let text = if platform == 3 || platform == 0 {
                    // UTF-16BE.
                    let units: Vec<u16> = raw
                        .chunks_exact(2)
                        .map(|c| u16::from_be_bytes([c[0], c[1]]))
                        .collect();
                    String::from_utf16_lossy(&units)
                } else {
                    String::from_utf8_lossy(raw).into_owned()
                };
                let text = text.trim().trim_matches('\0').trim().to_string();
                if !text.is_empty() {
                    // Prefer Windows/Unicode records over Mac ones.
                    if platform == 3 || best.is_none() {
                        best = Some(text);
                    }
                    if platform == 3 {
                        break;
                    }
                }
            }
            if let Some(v) = best {
                meta.push(label, v);
            }
        }
    }
    Some(meta)
}

/// SQLite database header (100 bytes, spec-defined offsets). The
/// file is never opened as a database — header facts only.
pub fn sqlite_metadata(data: &[u8]) -> Option<Metadata> {
    if !data.starts_with(b"SQLite format 3\0") || data.len() < 100 {
        return None;
    }
    let mut meta = Metadata::new("SQLite database");
    let page_size_raw = be_u16(data, 16).unwrap_or(0) as u32;
    let page_size = if page_size_raw == 1 {
        65_536
    } else {
        page_size_raw
    };
    if page_size > 0 {
        meta.push("Page size", format!("{page_size} bytes"));
    }
    meta.push(
        "File format",
        match (data[18], data[19]) {
            (1, 1) => "rollback journal".to_string(),
            (2, 2) => "WAL".to_string(),
            (r, w) => format!("read {r} / write {w}"),
        },
    );
    if let Some(pages) = be_u32(data, 28) {
        if pages > 0 {
            meta.push("Pages", pages.to_string());
            if page_size > 0 {
                meta.push(
                    "Database size",
                    format!("{} bytes", pages as u64 * page_size as u64),
                );
            }
        }
    }
    if let Some(cookie) = be_u32(data, 40) {
        meta.push("Schema cookie", cookie.to_string());
    }
    meta.push(
        "Text encoding",
        match be_u32(data, 56) {
            Some(1) => "UTF-8",
            Some(2) => "UTF-16le",
            Some(3) => "UTF-16be",
            _ => "unknown",
        },
    );
    if let Some(version) = be_u32(data, 96) {
        if version > 0 {
            meta.push(
                "SQLite version",
                format!(
                    "{}.{}.{}",
                    version / 1_000_000,
                    (version / 1_000) % 1_000,
                    version % 1_000
                ),
            );
        }
    }
    Some(meta)
}

fn is_executable_magic(data: &[u8]) -> bool {
    data.starts_with(b"\x7fELF")
        || data.starts_with(b"MZ")
        || data.starts_with(&[0xFE, 0xED, 0xFA, 0xCE])
        || data.starts_with(&[0xCE, 0xFA, 0xED, 0xFE])
        || data.starts_with(&[0xFE, 0xED, 0xFA, 0xCF])
        || data.starts_with(&[0xCF, 0xFA, 0xED, 0xFE])
        || data.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE])
        || data.starts_with(&[0xCA, 0xFE, 0xBA, 0xBF])
}

/// Executable header summary (ELF / PE / Mach-O / Java class).
/// Header facts only — nothing is mapped or run.
pub fn executable_metadata(data: &[u8]) -> Option<Metadata> {
    if data.starts_with(b"\x7fELF") && data.len() >= 20 {
        let mut meta = Metadata::new("ELF executable");
        let class = data[4];
        let le = data[5] != 2;
        meta.push(
            "Class",
            match class {
                1 => "32-bit",
                2 => "64-bit",
                _ => "unknown",
            },
        );
        meta.push("Endianness", if le { "little" } else { "big" });
        let u16_at = |at: usize| -> u16 {
            let b = [data[at], data[at + 1]];
            if le {
                u16::from_le_bytes(b)
            } else {
                u16::from_be_bytes(b)
            }
        };
        meta.push(
            "Type",
            match u16_at(16) {
                1 => "relocatable object",
                2 => "executable",
                3 => "shared object / PIE",
                4 => "core dump",
                _ => "other",
            },
        );
        meta.push(
            "Machine",
            match u16_at(18) {
                3 => "x86",
                40 => "ARM",
                62 => "x86-64",
                183 => "AArch64",
                243 => "RISC-V",
                other => {
                    return {
                        meta.push("Machine", format!("e_machine {other}"));
                        Some(meta)
                    }
                }
            },
        );
        return Some(meta);
    }
    if data.starts_with(b"MZ") && data.len() >= 64 {
        let pe_off = u32::from_le_bytes(data[60..64].try_into().ok()?) as usize;
        let mut meta = Metadata::new("Windows executable");
        if data.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
            meta.push("Format", "DOS MZ executable (no PE header)");
            return Some(meta);
        }
        meta.push("Format", "PE executable");
        let coff = pe_off + 4;
        if let Some(machine) = data.get(coff..coff + 2) {
            let m = u16::from_le_bytes([machine[0], machine[1]]);
            meta.push(
                "Machine",
                match m {
                    0x014c => "x86".to_string(),
                    0x8664 => "x86-64".to_string(),
                    0xAA64 => "ARM64".to_string(),
                    0x01c0 | 0x01c4 => "ARM".to_string(),
                    other => format!("machine {other:#06x}"),
                },
            );
        }
        if let Some(n) = data.get(coff + 2..coff + 4) {
            meta.push("Sections", u16::from_le_bytes([n[0], n[1]]).to_string());
        }
        if let Some(ts) = data.get(coff + 4..coff + 8) {
            let ts = u32::from_le_bytes(ts.try_into().ok()?);
            if ts > 0 {
                meta.push("Link timestamp", ts.to_string());
            }
        }
        // Optional header magic: PE32 vs PE32+, DLL characteristic.
        let opt = coff + 20;
        if let Some(magic) = data.get(opt..opt + 2) {
            meta.push(
                "Optional header",
                match u16::from_le_bytes([magic[0], magic[1]]) {
                    0x20b => "PE32+ (64-bit)",
                    0x10b => "PE32 (32-bit)",
                    _ => "unknown",
                },
            );
        }
        if let Some(ch) = data.get(coff + 18..coff + 20) {
            let ch = u16::from_le_bytes([ch[0], ch[1]]);
            if ch & 0x2000 != 0 {
                meta.push("Kind", "DLL");
            } else if ch & 0x0002 != 0 {
                meta.push("Kind", "executable");
            }
        }
        return Some(meta);
    }
    if data.len() >= 8
        && (data.starts_with(&[0xFE, 0xED, 0xFA, 0xCE])
            || data.starts_with(&[0xCE, 0xFA, 0xED, 0xFE])
            || data.starts_with(&[0xFE, 0xED, 0xFA, 0xCF])
            || data.starts_with(&[0xCF, 0xFA, 0xED, 0xFE]))
    {
        let mut meta = Metadata::new("Mach-O executable");
        let is64 = data[3] == 0xCF || data[0] == 0xCF;
        meta.push("Class", if is64 { "64-bit" } else { "32-bit" });
        let le = data[0] == 0xCE || data[0] == 0xCF;
        let cpu = {
            let b: [u8; 4] = data[4..8].try_into().ok()?;
            if le {
                u32::from_le_bytes(b)
            } else {
                u32::from_be_bytes(b)
            }
        };
        meta.push(
            "CPU",
            match cpu {
                7 => "x86".to_string(),
                0x0100_0007 => "x86-64".to_string(),
                12 => "ARM".to_string(),
                0x0100_000C => "ARM64".to_string(),
                other => format!("cputype {other}"),
            },
        );
        return Some(meta);
    }
    if data.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE]) && data.len() >= 8 {
        // Fat Mach-O or Java class: class files carry minor/major
        // version next; fat binaries carry an architecture count.
        let mut meta = Metadata::new("Executable");
        let major = be_u16(data, 6).unwrap_or(0);
        if (45..=70).contains(&major) {
            meta.push("Format", "Java class file");
            meta.push("Class version", major.to_string());
        } else {
            meta.push("Format", "Mach-O universal (fat) binary");
            if let Some(n) = be_u32(data, 4) {
                meta.push("Architectures", n.to_string());
            }
        }
        return Some(meta);
    }
    None
}

/// Ogg container: OpusHead / Vorbis identification header facts.
pub fn ogg_metadata(data: &[u8]) -> Option<Metadata> {
    if !data.starts_with(b"OggS") {
        return None;
    }
    let mut meta = Metadata::new("Ogg container");
    let head = &data[..data.len().min(8192)];
    if let Some(pos) = find_subslice(head, b"OpusHead") {
        meta.kind = "Opus audio";
        if let Some(ch) = head.get(pos + 9) {
            meta.push("Channels", ch.to_string());
        }
        if let Some(rate) = head.get(pos + 12..pos + 16) {
            let rate = u32::from_le_bytes(rate.try_into().ok()?);
            if rate > 0 {
                meta.push("Input sample rate", format!("{rate} Hz"));
            }
        }
    } else if let Some(pos) = find_subslice(head, b"\x01vorbis") {
        meta.kind = "Vorbis audio";
        if let Some(ch) = head.get(pos + 11) {
            meta.push("Channels", ch.to_string());
        }
        if let Some(rate) = head.get(pos + 12..pos + 16) {
            let rate = u32::from_le_bytes(rate.try_into().ok()?);
            if rate > 0 {
                meta.push("Sample rate", format!("{rate} Hz"));
            }
        }
    } else if find_subslice(head, b"\x80theora").is_some() {
        meta.kind = "Theora video";
    }
    Some(meta)
}

/// Matroska/WebM EBML DocType, read from the EBML header element
/// (bounded scan of the first bytes; no cluster parsing).
pub fn ebml_metadata(data: &[u8]) -> Option<Metadata> {
    if !data.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        return None;
    }
    let mut meta = Metadata::new("Matroska/WebM");
    // DocType element id 0x42 0x82, then a vint size, then ASCII.
    let head = &data[..data.len().min(4096)];
    if let Some(pos) = find_subslice(head, &[0x42, 0x82]) {
        if let Some(&size_byte) = head.get(pos + 2) {
            let len = (size_byte & 0x7F) as usize;
            if let Some(raw) = head.get(pos + 3..pos + 3 + len) {
                let doc = String::from_utf8_lossy(raw).trim().to_string();
                if !doc.is_empty() {
                    meta.push(
                        "DocType",
                        match doc.as_str() {
                            "matroska" => "Matroska".to_string(),
                            "webm" => "WebM".to_string(),
                            other => other.to_string(),
                        },
                    );
                }
            }
        }
    }
    Some(meta)
}

fn svg_preview(data: &[u8], max_lines: usize, doc: &mut PreviewDocument) {
    let text = decode_text(data, detect_encoding(data));
    doc.field("Format", "SVG image");
    let attr = |tag_start: usize, name: &str| -> Option<String> {
        let slice = &text[tag_start..text.len().min(tag_start + 4096)];
        let pat = format!("{name}=");
        let pos = slice.find(&pat)? + pat.len();
        let rest = slice[pos..].trim_start();
        let quote = rest.chars().next()?;
        if quote != '"' && quote != '\'' {
            return None;
        }
        let end = rest[1..].find(quote)?;
        Some(rest[1..1 + end].to_string())
    };
    if let Some(svg_at) = text.find("<svg") {
        if let Some(view_box) = attr(svg_at, "viewBox") {
            doc.field("View box", view_box);
        }
        let (w, h) = (attr(svg_at, "width"), attr(svg_at, "height"));
        if let (Some(w), Some(h)) = (w, h) {
            doc.field("Dimensions", format!("{w} × {h}"));
        }
    }
    if let Some(title) = xml_tag_text(&text, "title") {
        doc.field("Title", title);
    }
    let tp = preview_text(data, max_lines);
    doc.set_lines(tp.lines, max_lines);
    doc.truncated |= tp.truncated;
}

/// Unfold RFC 5322 / iCalendar / vCard folded lines and return
/// (name, value) pairs for the header block (up to the blank line
/// for email; whole document for cards). Names are uppercased,
/// parameters (`;TYPE=...`) stripped from the name.
fn unfolded_fields(text: &str, header_only: bool) -> Vec<(String, String)> {
    let mut logical: Vec<String> = Vec::new();
    for line in text.lines() {
        if header_only && line.is_empty() {
            break;
        }
        if (line.starts_with(' ') || line.starts_with('\t')) && !logical.is_empty() {
            let last = logical.last_mut().unwrap();
            last.push_str(line.trim());
        } else {
            logical.push(line.to_string());
        }
        if logical.len() > 4096 {
            break;
        }
    }
    let mut out = Vec::new();
    for line in logical {
        if let Some((name, value)) = line.split_once(':') {
            let name = name
                .split(';')
                .next()
                .unwrap_or(name)
                .trim()
                .to_ascii_uppercase();
            if !name.is_empty() && name.len() <= 64 {
                out.push((name, value.trim().to_string()));
            }
        }
    }
    out
}

/// Decode RFC 2047 encoded-words (`=?utf-8?B?...?=`, `?Q?`) in a
/// header value; anything malformed is left as-is.
fn decode_encoded_words(value: &str) -> String {
    let mut out = String::new();
    let mut rest = value;
    while let Some(start) = rest.find("=?") {
        out.push_str(&rest[..start]);
        let tail = &rest[start + 2..];
        let Some(end) = tail.find("?=") else {
            out.push_str(&rest[start..]);
            return out;
        };
        let inner = &tail[..end];
        let parts: Vec<&str> = inner.splitn(3, '?').collect();
        let decoded = if parts.len() == 3 {
            match parts[1].to_ascii_uppercase().as_str() {
                "B" => crate::sftp::base64_decode(parts[2])
                    .map(|b| String::from_utf8_lossy(&b).into_owned()),
                "Q" => {
                    let q = parts[2].replace('_', " ");
                    let mut bytes: Vec<u8> = Vec::new();
                    let raw = q.as_bytes();
                    let mut i = 0;
                    while i < raw.len() {
                        if raw[i] == b'='
                            && i + 2 < raw.len()
                            && (raw[i + 1] as char).is_ascii_hexdigit()
                            && (raw[i + 2] as char).is_ascii_hexdigit()
                        {
                            let hi = (raw[i + 1] as char).to_digit(16).unwrap() as u8;
                            let lo = (raw[i + 2] as char).to_digit(16).unwrap() as u8;
                            bytes.push(hi * 16 + lo);
                            i += 3;
                        } else {
                            bytes.push(raw[i]);
                            i += 1;
                        }
                    }
                    Some(String::from_utf8_lossy(&bytes).into_owned())
                }
                _ => None,
            }
        } else {
            None
        };
        match decoded {
            Some(d) => out.push_str(d.trim()),
            None => out.push_str(&rest[start..start + 2 + end + 2]),
        }
        rest = &tail[end + 2..];
        // Whitespace between adjacent encoded-words is dropped.
        if rest.trim_start().starts_with("=?") {
            rest = rest.trim_start();
        }
    }
    out.push_str(rest);
    out
}

// ---------------------------------------------------------------------------
// Outlook .msg: OLE Compound File Binary (CFB) container + MAPI
// property streams. Bounded and inert: FAT/miniFAT chains are
// cycle-checked and capped, attachment payloads are inventoried
// by name/size and never dumped, compressed RTF is named rather
// than decoded.
// ---------------------------------------------------------------------------

const CFB_MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
const CFB_END_OF_CHAIN: u32 = 0xFFFF_FFFE;
const CFB_FREE_SECTOR: u32 = 0xFFFF_FFFF;

#[derive(Debug, Clone)]
struct CfbEntry {
    name: String,
    kind: u8, // 1 storage, 2 stream, 5 root
    left: u32,
    right: u32,
    child: u32,
    start: u32,
    size: u64,
}

struct Cfb<'a> {
    data: &'a [u8],
    sector_size: usize,
    mini_sector_size: usize,
    mini_cutoff: usize,
    fat: Vec<u32>,
    minifat: Vec<u32>,
    entries: Vec<CfbEntry>,
    mini_stream: Vec<u8>,
}

fn le_u16(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(data.get(at..at + 2)?.try_into().ok()?))
}
fn le_u32(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}
fn le_u64(data: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(data.get(at..at + 8)?.try_into().ok()?))
}

impl<'a> Cfb<'a> {
    fn parse(data: &'a [u8]) -> Option<Self> {
        if data.len() < 512 || data[..8] != CFB_MAGIC {
            return None;
        }
        let sector_shift = le_u16(data, 30)?;
        let mini_shift = le_u16(data, 32)?;
        if !(7..=16).contains(&sector_shift) || !(4..=12).contains(&mini_shift) {
            return None;
        }
        let sector_size = 1usize << sector_shift;
        let mini_sector_size = 1usize << mini_shift;
        let mini_cutoff = le_u32(data, 56)? as usize;
        let first_dir = le_u32(data, 48)?;
        let first_minifat = le_u32(data, 60)?;
        let first_difat = le_u32(data, 68)?;
        // DIFAT: 109 FAT sector ids in the header, then a chain.
        let mut fat_sectors: Vec<u32> = Vec::new();
        for i in 0..109 {
            let id = le_u32(data, 76 + i * 4)?;
            if id < 0xFFFF_FFFA {
                fat_sectors.push(id);
            }
        }
        let mut difat = first_difat;
        let mut difat_seen = std::collections::HashSet::new();
        while difat < 0xFFFF_FFFA && difat_seen.insert(difat) && fat_sectors.len() < 65_536 {
            let sector = Self::sector(data, sector_size, difat)?;
            let per_sector = sector_size / 4;
            for i in 0..per_sector.saturating_sub(1) {
                let id = le_u32(sector, i * 4)?;
                if id < 0xFFFF_FFFA {
                    fat_sectors.push(id);
                }
            }
            difat = le_u32(sector, (per_sector - 1) * 4)?;
        }
        let mut fat: Vec<u32> = Vec::new();
        for id in fat_sectors.iter().take(65_536) {
            let sector = Self::sector(data, sector_size, *id)?;
            for i in 0..sector_size / 4 {
                fat.push(le_u32(sector, i * 4)?);
            }
            if fat.len() > 16_777_216 {
                break;
            }
        }
        let mut cfb = Self {
            data,
            sector_size,
            mini_sector_size,
            mini_cutoff: if mini_cutoff == 0 { 4096 } else { mini_cutoff },
            fat,
            minifat: Vec::new(),
            entries: Vec::new(),
            mini_stream: Vec::new(),
        };
        // Directory chain: 128-byte entries.
        let dir_bytes = cfb.read_chain(first_dir, 8 * 1024 * 1024)?;
        for chunk in dir_bytes.chunks_exact(128).take(8192) {
            let name_len = le_u16(chunk, 64).unwrap_or(0) as usize;
            let name = if name_len >= 2 && name_len <= 64 {
                let units: Vec<u16> = chunk[..name_len - 2]
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                String::from_utf16_lossy(&units)
            } else {
                String::new()
            };
            cfb.entries.push(CfbEntry {
                name,
                kind: chunk[66],
                left: le_u32(chunk, 68).unwrap_or(CFB_FREE_SECTOR),
                right: le_u32(chunk, 72).unwrap_or(CFB_FREE_SECTOR),
                child: le_u32(chunk, 76).unwrap_or(CFB_FREE_SECTOR),
                start: le_u32(chunk, 116).unwrap_or(CFB_END_OF_CHAIN),
                size: le_u64(chunk, 120).unwrap_or(0),
            });
        }
        if cfb.entries.is_empty() {
            return None;
        }
        // MiniFAT chain.
        if first_minifat < 0xFFFF_FFFA {
            let bytes = cfb
                .read_chain(first_minifat, 8 * 1024 * 1024)
                .unwrap_or_default();
            cfb.minifat = bytes
                .chunks_exact(4)
                .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
                .collect();
        }
        // Root entry's stream is the mini stream container.
        if let Some(root) = cfb.entries.iter().find(|e| e.kind == 5).cloned() {
            let cap = (root.size as usize).min(32 * 1024 * 1024);
            let mut bytes = cfb.read_chain(root.start, cap).unwrap_or_default();
            bytes.truncate(root.size as usize);
            cfb.mini_stream = bytes;
        }
        Some(cfb)
    }

    fn sector(data: &[u8], sector_size: usize, id: u32) -> Option<&[u8]> {
        let offset = (id as usize).checked_add(1)?.checked_mul(sector_size)?;
        data.get(offset..offset + sector_size)
    }

    /// Follow a FAT chain, capped and cycle-checked.
    fn read_chain(&self, start: u32, cap: usize) -> Option<Vec<u8>> {
        let mut out: Vec<u8> = Vec::new();
        let mut id = start;
        let mut seen = std::collections::HashSet::new();
        while id < 0xFFFF_FFFA && seen.insert(id) {
            let sector = Self::sector(self.data, self.sector_size, id)?;
            let take = (cap - out.len()).min(self.sector_size);
            out.extend_from_slice(&sector[..take]);
            if out.len() >= cap {
                break;
            }
            id = *self.fat.get(id as usize)?;
        }
        Some(out)
    }

    /// Read one stream (mini stream below the cutoff, regular FAT
    /// chain at/above it), capped at `cap` bytes.
    fn read_stream(&self, entry: &CfbEntry, cap: usize) -> Vec<u8> {
        let want = (entry.size as usize).min(cap);
        if want == 0 {
            return Vec::new();
        }
        if (entry.size as usize) < self.mini_cutoff && entry.kind == 2 {
            let mut out: Vec<u8> = Vec::new();
            let mut id = entry.start;
            let mut seen = std::collections::HashSet::new();
            while id < 0xFFFF_FFFA && seen.insert(id) && out.len() < want {
                let offset = id as usize * self.mini_sector_size;
                let Some(sector) = self.mini_stream.get(offset..offset + self.mini_sector_size)
                else {
                    break;
                };
                let take = (want - out.len()).min(self.mini_sector_size);
                out.extend_from_slice(&sector[..take]);
                let Some(&next) = self.minifat.get(id as usize) else {
                    break;
                };
                id = next;
            }
            out.truncate(want);
            out
        } else {
            let mut out = self.read_chain(entry.start, want).unwrap_or_default();
            out.truncate(want);
            out
        }
    }

    /// Directory tree as (path, entry) pairs. Sibling pointers
    /// form a red-black tree; walk it iteratively with a visited
    /// set so a hostile file cannot loop or blow the stack.
    fn walk(&self) -> Vec<(Vec<String>, CfbEntry)> {
        let mut out: Vec<(Vec<String>, CfbEntry)> = Vec::new();
        let Some(root_idx) = self.entries.iter().position(|e| e.kind == 5) else {
            return out;
        };
        let mut visited = std::collections::HashSet::new();
        // Stack of (entry index, parent path).
        let mut stack: Vec<(u32, Vec<String>)> = vec![(self.entries[root_idx].child, Vec::new())];
        while let Some((idx, parent)) = stack.pop() {
            if idx as usize >= self.entries.len() || !visited.insert(idx) || out.len() >= 4096 {
                continue;
            }
            let entry = self.entries[idx as usize].clone();
            if entry.kind == 0 {
                continue;
            }
            let mut path = parent.clone();
            path.push(entry.name.clone());
            if entry.child < 0xFFFF_FFFA && path.len() < 16 {
                stack.push((entry.child, path.clone()));
            }
            if entry.left < 0xFFFF_FFFA {
                stack.push((entry.left, parent.clone()));
            }
            if entry.right < 0xFFFF_FFFA {
                stack.push((entry.right, parent));
            }
            out.push((path, entry));
        }
        out
    }
}

/// Decode a MAPI string stream by its property type suffix
/// (`001F` UTF-16LE, `001E` ANSI); control characters are
/// neutralized so a crafted subject cannot spoof preview lines.
fn msg_string(bytes: &[u8], prop_type: u16) -> String {
    let text = if prop_type == 0x001F {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    };
    let cleaned: String = text
        .chars()
        .map(|c| {
            if c.is_control() && !matches!(c, '\n' | '\t') {
                ' '
            } else {
                c
            }
        })
        .collect();
    cleaned.trim().trim_matches('\0').trim().to_string()
}

/// FILETIME (100ns ticks since 1601) as `YYYY-MM-DD HH:MM UTC`.
fn filetime_label(ticks: u64) -> Option<String> {
    // Seconds between 1601-01-01 and 1970-01-01.
    const EPOCH_DELTA: u64 = 11_644_473_600;
    let secs = ticks / 10_000_000;
    if secs < EPOCH_DELTA {
        return None;
    }
    let unix = secs - EPOCH_DELTA;
    let days = (unix / 86_400) as i64;
    let (hour, minute) = ((unix % 86_400) / 3600, (unix % 3600) / 60);
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    Some(format!(
        "{year:04}-{month:02}-{day:02} {hour:02}:{minute:02} UTC"
    ))
}

/// Outlook `.msg` preview from the CFB container. Returns false
/// when the bytes are not a compound file at all.
fn msg_preview(data: &[u8], max_lines: usize, doc: &mut PreviewDocument) -> bool {
    let Some(cfb) = Cfb::parse(data) else {
        return false;
    };
    doc.field("Format", "Outlook MSG message");
    let entries = cfb.walk();
    // Property lookup: (parent storage prefix, prop id) -> text.
    let prop_text = |parent: Option<&str>, want: u16, cap: usize| -> Option<String> {
        for (path, entry) in &entries {
            if entry.kind != 2 {
                continue;
            }
            let parent_ok = match parent {
                None => path.len() == 1,
                Some(prefix) => path.len() == 2 && path[0].starts_with(prefix),
            };
            if !parent_ok {
                continue;
            }
            let Some(suffix) = entry.name.strip_prefix("__substg1.0_") else {
                continue;
            };
            if suffix.len() != 8 {
                continue;
            }
            let Ok(prop) = u16::from_str_radix(&suffix[..4], 16) else {
                continue;
            };
            let prop_type = u16::from_str_radix(&suffix[4..], 16).unwrap_or(0);
            if prop == want {
                let text = msg_string(&cfb.read_stream(entry, cap), prop_type);
                if !text.is_empty() {
                    // Header fields stay short; the body cap is
                    // the caller's byte cap, not 1024 chars.
                    return Some(text.chars().take(cap.max(1024)).collect());
                }
            }
        }
        None
    };
    if let Some(class) = prop_text(None, 0x001A, 4096) {
        doc.field("Message class", class);
    }
    if let Some(subject) = prop_text(None, 0x0037, 8192) {
        doc.field("Subject", subject);
    }
    let sender_name = prop_text(None, 0x0C1A, 4096);
    let sender_email = prop_text(None, 0x0C1F, 4096);
    match (sender_name, sender_email) {
        (Some(name), Some(email)) if name != email => {
            doc.field("From", format!("{name} <{email}>"))
        }
        (Some(name), _) => doc.field("From", name),
        (None, Some(email)) => doc.field("From", email),
        (None, None) => {}
    }
    for (prop, label) in [(0x0E04, "To"), (0x0E03, "Cc"), (0x0E02, "Bcc")] {
        if let Some(value) = prop_text(None, prop, 8192) {
            doc.field(label, value);
        }
    }
    // Recipients: one storage each (__recip_version1.0_#...).
    let mut recipients: Vec<String> = Vec::new();
    let mut recip_storages: Vec<String> = entries
        .iter()
        .filter(|(path, e)| {
            path.len() == 1 && e.kind == 1 && path[0].starts_with("__recip_version1.0_")
        })
        .map(|(path, _)| path[0].clone())
        .collect();
    recip_storages.sort();
    for storage in recip_storages.iter().take(64) {
        let name = prop_text(Some(storage), 0x3001, 4096);
        let email = prop_text(Some(storage), 0x39FE, 4096)
            .or_else(|| prop_text(Some(storage), 0x3003, 4096));
        match (name, email) {
            (Some(n), Some(e)) if n != e => recipients.push(format!("{n} <{e}>")),
            (Some(n), _) => recipients.push(n),
            (None, Some(e)) => recipients.push(e),
            (None, None) => {}
        }
    }
    if !recipients.is_empty() {
        doc.field("Recipients", recipients.join("; "));
    }
    // Fixed-size properties: delivery/submit FILETIMEs live in
    // __properties_version1.0 after a 32-byte top-level header.
    for (path, entry) in &entries {
        if path.len() == 1 && entry.name == "__properties_version1.0" {
            let bytes = cfb.read_stream(entry, 256 * 1024);
            for record in bytes.get(32..).unwrap_or(&[]).chunks_exact(16) {
                let a = le_u16(record, 0).unwrap_or(0);
                let b = le_u16(record, 2).unwrap_or(0);
                let (prop, prop_type) = if b == 0x0040 { (a, b) } else { (b, a) };
                if prop_type != 0x0040 {
                    continue;
                }
                let label = match prop {
                    0x0E06 => "Delivered",
                    0x0039 => "Submitted",
                    _ => continue,
                };
                if let Some(ticks) = le_u64(record, 8) {
                    if let Some(when) = filetime_label(ticks) {
                        doc.field(label, when);
                    }
                }
            }
        }
    }
    // Attachments: inventoried, never dumped.
    let mut attachments: Vec<String> = Vec::new();
    let mut attach_storages: Vec<String> = entries
        .iter()
        .filter(|(path, e)| {
            path.len() == 1 && e.kind == 1 && path[0].starts_with("__attach_version1.0_")
        })
        .map(|(path, _)| path[0].clone())
        .collect();
    attach_storages.sort();
    for storage in attach_storages.iter().take(64) {
        let filename = prop_text(Some(storage), 0x3707, 4096)
            .or_else(|| prop_text(Some(storage), 0x3704, 4096))
            .unwrap_or_else(|| "attachment".to_string());
        let size = entries
            .iter()
            .find(|(path, e)| {
                path.len() == 2 && &path[0] == storage && e.name.starts_with("__substg1.0_3701")
            })
            .map(|(_, e)| e.size);
        match size {
            Some(bytes) => attachments.push(format!("{filename} ({bytes} bytes)")),
            None => attachments.push(filename),
        }
    }
    if !attachments.is_empty() {
        doc.field("Attachments", attachments.len().to_string());
    }
    // Body: plain text stream first, HTML stripped second,
    // compressed RTF named honestly instead of decoded.
    let mut lines: Vec<String> = Vec::new();
    if let Some(body) = prop_text(None, 0x1000, 1024 * 1024) {
        lines = body.lines().map(str::to_string).collect();
    } else if let Some(html) = prop_text(None, 0x1013, 1024 * 1024) {
        let mut text = String::new();
        let mut in_tag = false;
        for c in html.chars() {
            match c {
                '<' => in_tag = true,
                '>' => {
                    in_tag = false;
                    text.push(' ');
                }
                _ if !in_tag => text.push(c),
                _ => {}
            }
        }
        lines = text
            .split_whitespace()
            .collect::<Vec<_>>()
            .chunks(12)
            .map(|chunk| chunk.join(" "))
            .collect();
        if !lines.is_empty() {
            doc.field("Body", "HTML part (tags stripped)");
        }
    }
    if lines.is_empty() {
        let has_rtf = entries
            .iter()
            .any(|(path, e)| path.len() == 1 && e.name.starts_with("__substg1.0_1009"));
        if has_rtf {
            lines.push(
                "Body is compressed RTF and is not decoded in preview; open it in a mail app."
                    .to_string(),
            );
        }
    }
    if lines.is_empty() && !attachments.is_empty() {
        lines = attachments
            .iter()
            .map(|a| format!("Attachment: {a}"))
            .collect();
    }
    doc.set_lines(lines, max_lines);
    true
}

fn email_preview(name: &str, data: &[u8], max_lines: usize, doc: &mut PreviewDocument) {
    if extension_of(name) == "msg" || data.starts_with(&CFB_MAGIC) {
        if msg_preview(data, max_lines, doc) {
            return;
        }
        if extension_of(name) == "msg" {
            doc.field("Format", "Outlook MSG message");
            doc.lines = vec![
                "This .msg file is not a readable OLE compound file; open it in a mail app."
                    .to_string(),
            ];
            return;
        }
    }
    let text = decode_text(data, detect_encoding(data));
    // mbox: count messages, preview the first.
    let message_count = text.lines().filter(|l| l.starts_with("From ")).count();
    if message_count > 1 {
        doc.field("Messages", message_count.to_string());
    }
    let fields = unfolded_fields(&text, true);
    let get = |want: &str| {
        fields
            .iter()
            .find(|(n, _)| n == want)
            .map(|(_, v)| decode_encoded_words(v))
    };
    for (want, label) in [
        ("SUBJECT", "Subject"),
        ("FROM", "From"),
        ("TO", "To"),
        ("CC", "Cc"),
        ("DATE", "Date"),
    ] {
        if let Some(v) = get(want) {
            doc.field(label, v);
        }
    }
    // Attachment filenames anywhere in the message (bounded scan).
    let mut attachments: Vec<String> = Vec::new();
    for line in text.lines().take(20_000) {
        let lower = line.to_ascii_lowercase();
        if let Some(pos) = lower.find("filename=") {
            let raw = line[pos + "filename=".len()..].trim().trim_matches('"');
            let raw = raw
                .split(';')
                .next()
                .unwrap_or(raw)
                .trim()
                .trim_matches('"');
            if !raw.is_empty() && attachments.len() < 64 {
                attachments.push(decode_encoded_words(raw));
            }
        }
    }
    if !attachments.is_empty() {
        doc.field("Attachments", attachments.len().to_string());
    }
    // Body: after the first blank line, skipping MIME boundaries
    // and part headers, until the next boundary. Plain text only;
    // base64/quoted-printable bodies are named, not decoded into
    // the pane (attachment payloads must not flood the preview).
    let mut lines: Vec<String> = Vec::new();
    let mut in_body = false;
    // MIME part state: after a boundary, part headers decide
    // whether the part body is shown (text/plain, or untyped
    // non-attachment) or skipped (attachments, HTML, base64).
    let mut in_part_headers = false;
    let mut part_is_text = true;
    let mut part_headers = String::new();
    for line in text.lines() {
        if !in_body {
            if line.is_empty() {
                in_body = true;
            }
            continue;
        }
        if line.starts_with("--") && line.len() > 2 {
            in_part_headers = true;
            part_headers.clear();
            continue;
        }
        if in_part_headers {
            if line.is_empty() {
                in_part_headers = false;
                let lower = part_headers.to_ascii_lowercase();
                part_is_text = !lower.contains("content-disposition: attachment")
                    && (lower.contains("content-type: text/plain")
                        || !lower.contains("content-type:"));
            } else {
                part_headers.push_str(line);
                part_headers.push('\n');
            }
            continue;
        }
        if part_is_text {
            lines.push(line.to_string());
        }
        if lines.len() > max_lines.saturating_mul(4) {
            break;
        }
    }
    if lines.is_empty() {
        lines = attachments
            .iter()
            .map(|a| format!("Attachment: {a}"))
            .collect();
    }
    doc.set_lines(lines, max_lines);
}

fn calendar_preview(data: &[u8], max_lines: usize, doc: &mut PreviewDocument) {
    let text = decode_text(data, detect_encoding(data));
    let fields = unfolded_fields(&text, false);
    let vevents = text.matches("BEGIN:VEVENT").count();
    let vtodos = text.matches("BEGIN:VTODO").count();
    if vevents > 0 {
        doc.field("Events", vevents.to_string());
    }
    if vtodos > 0 {
        doc.field("Tasks", vtodos.to_string());
    }
    let mut lines: Vec<String> = Vec::new();
    let mut current: Vec<String> = Vec::new();
    for (name, value) in &fields {
        match name.as_str() {
            "SUMMARY" => current.push(value.clone()),
            "DTSTART" => current.push(format!("Starts: {value}")),
            "DTEND" => current.push(format!("Ends: {value}")),
            "LOCATION" => current.push(format!("Location: {value}")),
            "ORGANIZER" => current.push(format!(
                "Organizer: {}",
                value.trim_start_matches("mailto:")
            )),
            "END" if value == "VEVENT" || value == "VTODO" => {
                if !current.is_empty() {
                    lines.push(current.join(" · "));
                    current.clear();
                }
            }
            _ => {}
        }
    }
    if !current.is_empty() {
        lines.push(current.join(" · "));
    }
    doc.set_lines(lines, max_lines);
}

fn contact_preview(data: &[u8], max_lines: usize, doc: &mut PreviewDocument) {
    let text = decode_text(data, detect_encoding(data));
    let cards = text.matches("BEGIN:VCARD").count();
    if cards > 1 {
        doc.field("Contacts", cards.to_string());
    }
    let fields = unfolded_fields(&text, false);
    let mut lines: Vec<String> = Vec::new();
    for (name, value) in &fields {
        match name.as_str() {
            "FN" => {
                doc.field("Name", value.clone());
                lines.push(value.clone());
            }
            "ORG" => doc.field("Organization", value.replace(';', " · ")),
            "TITLE" => doc.field("Title", value.clone()),
            "EMAIL" => lines.push(format!("Email: {value}")),
            "TEL" => lines.push(format!("Phone: {value}")),
            "ADR" => {
                let parts: Vec<&str> = value.split(';').filter(|p| !p.is_empty()).collect();
                if !parts.is_empty() {
                    lines.push(format!("Address: {}", parts.join(", ")));
                }
            }
            "URL" => lines.push(format!("URL: {value}")),
            _ => {}
        }
    }
    doc.set_lines(lines, max_lines);
}

fn shortcut_preview(name: &str, data: &[u8], doc: &mut PreviewDocument) {
    let ext = extension_of(name);
    let parsed = match ext.as_str() {
        "lnk" => crate::links::parse_lnk_shortcut(data).ok(),
        "url" => {
            let text = decode_text(data, detect_encoding(data));
            crate::links::parse_url_shortcut(&text)
                .ok()
                .map(|target| crate::links::ShortcutFile {
                    name: String::new(),
                    target,
                    working_directory: None,
                    arguments: None,
                    icon: None,
                    comment: None,
                })
        }
        _ => {
            let text = decode_text(data, detect_encoding(data));
            if text.contains("[InternetShortcut]") {
                crate::links::parse_url_shortcut(&text).ok().map(|target| {
                    crate::links::ShortcutFile {
                        name: String::new(),
                        target,
                        working_directory: None,
                        arguments: None,
                        icon: None,
                        comment: None,
                    }
                })
            } else {
                crate::links::parse_desktop_link(&text).ok()
            }
        }
    };
    doc.field(
        "Format",
        match ext.as_str() {
            "lnk" => "Windows shortcut (.lnk)",
            "url" => "Internet shortcut (.url)",
            _ => "Desktop entry (.desktop)",
        },
    );
    match parsed {
        Some(link) => {
            if !link.name.is_empty() {
                doc.field("Name", link.name);
            }
            doc.field("Target", link.target.clone());
            if let Some(v) = link.arguments {
                doc.field("Arguments", v);
            }
            if let Some(v) = link.working_directory {
                doc.field("Working directory", v);
            }
            if let Some(v) = link.icon {
                doc.field("Icon", v);
            }
            if let Some(v) = link.comment {
                doc.field("Comment", v);
            }
            doc.lines = vec![format!("→ {}", link.target)];
        }
        None => {
            doc.lines = vec!["Shortcut target could not be read.".to_string()];
        }
    }
}

fn certificate_preview(data: &[u8], max_lines: usize, doc: &mut PreviewDocument) {
    let text = decode_text(data, detect_encoding(data));
    let mut lines: Vec<String> = Vec::new();
    let mut rest = text.as_str();
    let mut blocks = 0usize;
    while let Some(start) = rest.find("-----BEGIN ") {
        let tail = &rest[start + "-----BEGIN ".len()..];
        let Some(end) = tail.find("-----") else { break };
        let kind = tail[..end].trim().to_string();
        blocks += 1;
        let is_private = kind.contains("PRIVATE KEY");
        lines.push(if is_private {
            format!("{kind} (private material redacted)")
        } else {
            kind.clone()
        });
        if blocks == 1 {
            doc.field("Block type", kind);
        }
        rest = &tail[end + 5..];
        if blocks >= 64 {
            break;
        }
    }
    if blocks > 1 {
        doc.field("PEM blocks", blocks.to_string());
    }
    if lines.is_empty() {
        lines.push("No PEM block found.".to_string());
    }
    doc.set_lines(lines, max_lines);
}

/// Bounded bencode value for torrent metainfo.
enum Bencode {
    Int(i64),
    Bytes(Vec<u8>),
    List(Vec<Bencode>),
    Dict(Vec<(Vec<u8>, Bencode)>),
}

fn parse_bencode(data: &[u8], pos: &mut usize, depth: usize) -> Option<Bencode> {
    if depth > 32 || *pos >= data.len() {
        return None;
    }
    match data[*pos] {
        b'i' => {
            let end = find_subslice(&data[*pos..], b"e")? + *pos;
            let text = std::str::from_utf8(&data[*pos + 1..end]).ok()?;
            let value: i64 = text.parse().ok()?;
            *pos = end + 1;
            Some(Bencode::Int(value))
        }
        b'l' | b'd' => {
            let is_dict = data[*pos] == b'd';
            *pos += 1;
            let mut items = Vec::new();
            let mut pairs = Vec::new();
            loop {
                if *pos >= data.len() {
                    return None;
                }
                if data[*pos] == b'e' {
                    *pos += 1;
                    break;
                }
                if items.len() + pairs.len() > 100_000 {
                    return None;
                }
                if is_dict {
                    let key = match parse_bencode(data, pos, depth + 1)? {
                        Bencode::Bytes(b) => b,
                        _ => return None,
                    };
                    let value = parse_bencode(data, pos, depth + 1)?;
                    pairs.push((key, value));
                } else {
                    items.push(parse_bencode(data, pos, depth + 1)?);
                }
            }
            Some(if is_dict {
                Bencode::Dict(pairs)
            } else {
                Bencode::List(items)
            })
        }
        b'0'..=b'9' => {
            let colon = find_subslice(&data[*pos..], b":")? + *pos;
            let len: usize = std::str::from_utf8(&data[*pos..colon]).ok()?.parse().ok()?;
            if len > 64 * 1024 * 1024 {
                return None;
            }
            let start = colon + 1;
            let raw = data.get(start..start + len)?;
            *pos = start + len;
            Some(Bencode::Bytes(raw.to_vec()))
        }
        _ => None,
    }
}

fn bencode_get<'a>(dict: &'a [(Vec<u8>, Bencode)], key: &str) -> Option<&'a Bencode> {
    dict.iter()
        .find(|(k, _)| k == key.as_bytes())
        .map(|(_, v)| v)
}
fn bencode_text(value: Option<&Bencode>) -> Option<String> {
    match value {
        Some(Bencode::Bytes(b)) => Some(String::from_utf8_lossy(b).into_owned()),
        _ => None,
    }
}
fn bencode_int(value: Option<&Bencode>) -> Option<i64> {
    match value {
        Some(Bencode::Int(n)) => Some(*n),
        _ => None,
    }
}

fn torrent_preview(data: &[u8], max_lines: usize, doc: &mut PreviewDocument) {
    let mut pos = 0usize;
    let Some(Bencode::Dict(root)) = parse_bencode(data, &mut pos, 0) else {
        doc.lines = vec!["Torrent metainfo could not be parsed.".to_string()];
        return;
    };
    if let Some(announce) = bencode_text(bencode_get(&root, "announce")) {
        doc.field("Tracker", announce);
    }
    if let Some(created) = bencode_text(bencode_get(&root, "created by")) {
        doc.field("Created by", created);
    }
    let Some(Bencode::Dict(info)) = bencode_get(&root, "info") else {
        doc.lines = vec!["Torrent has no info dictionary.".to_string()];
        return;
    };
    if let Some(name) = bencode_text(bencode_get(info, "name")) {
        doc.field("Name", name);
    }
    if let Some(piece) = bencode_int(bencode_get(info, "piece length")) {
        doc.field("Piece size", format!("{piece} bytes"));
    }
    let mut lines: Vec<String> = Vec::new();
    if let Some(length) = bencode_int(bencode_get(info, "length")) {
        doc.field("Size", format!("{length} bytes"));
        doc.field("Files", "1");
        if let Some(name) = bencode_text(bencode_get(info, "name")) {
            lines.push(format!("{name}  ({length} bytes)"));
        }
    } else if let Some(Bencode::List(files)) = bencode_get(info, "files") {
        doc.field("Files", files.len().to_string());
        let mut total: i64 = 0;
        for file in files {
            if let Bencode::Dict(entry) = file {
                let length = bencode_int(bencode_get(entry, "length")).unwrap_or(0);
                total += length;
                let path = match bencode_get(entry, "path") {
                    Some(Bencode::List(parts)) => parts
                        .iter()
                        .filter_map(|p| bencode_text(Some(p)))
                        .collect::<Vec<_>>()
                        .join("/"),
                    _ => String::new(),
                };
                if !path.is_empty() {
                    lines.push(format!("{path}  ({length} bytes)"));
                }
            }
        }
        doc.field("Size", format!("{total} bytes"));
    }
    doc.set_lines(lines, max_lines);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal JPEG with an EXIF APP1 segment (little-endian TIFF).
    fn exif_jpeg() -> Vec<u8> {
        // TIFF layout: header(8) IFD0, then strings, ExifIFD, GPS IFD, rationals.
        let mut tiff: Vec<u8> = Vec::new();
        tiff.extend_from_slice(b"II");
        tiff.extend_from_slice(&42u16.to_le_bytes());
        tiff.extend_from_slice(&8u32.to_le_bytes()); // IFD0 at 8
                                                     // IFD0: 5 entries -> 2 + 5*12 + 4 = 66 bytes; ends at 74.
        let strings_at = 74usize;
        let make = b"Canon\0";
        let model = b"EOS R5\0";
        let dt = b"2026:12:13 00:30:00\0";
        let exif_ifd_at = strings_at + make.len() + model.len() + dt.len();
        // ExifIFD: 2 entries -> 30 bytes.
        let gps_ifd_at = exif_ifd_at + 30;
        // GPS IFD: 4 entries -> 54 bytes; rationals after.
        let lat_at = gps_ifd_at + 54;
        let lon_at = lat_at + 24;
        let entry = |t: &mut Vec<u8>, tag: u16, ty: u16, count: u32, value: [u8; 4]| {
            t.extend_from_slice(&tag.to_le_bytes());
            t.extend_from_slice(&ty.to_le_bytes());
            t.extend_from_slice(&count.to_le_bytes());
            t.extend_from_slice(&value);
        };
        tiff.extend_from_slice(&5u16.to_le_bytes());
        entry(
            &mut tiff,
            0x010F,
            2,
            make.len() as u32,
            (strings_at as u32).to_le_bytes(),
        );
        entry(
            &mut tiff,
            0x0110,
            2,
            model.len() as u32,
            ((strings_at + make.len()) as u32).to_le_bytes(),
        );
        entry(
            &mut tiff,
            0x0132,
            2,
            dt.len() as u32,
            ((strings_at + make.len() + model.len()) as u32).to_le_bytes(),
        );
        entry(&mut tiff, 0x8769, 4, 1, (exif_ifd_at as u32).to_le_bytes());
        entry(&mut tiff, 0x8825, 4, 1, (gps_ifd_at as u32).to_le_bytes());
        tiff.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(tiff.len(), strings_at);
        tiff.extend_from_slice(make);
        tiff.extend_from_slice(model);
        tiff.extend_from_slice(dt);
        assert_eq!(tiff.len(), exif_ifd_at);
        tiff.extend_from_slice(&2u16.to_le_bytes());
        let mut v = [0u8; 4];
        v[..2].copy_from_slice(&6000u16.to_le_bytes());
        entry(&mut tiff, 0xA002, 3, 1, v);
        v[..2].copy_from_slice(&4000u16.to_le_bytes());
        entry(&mut tiff, 0xA003, 3, 1, v);
        tiff.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(tiff.len(), gps_ifd_at);
        tiff.extend_from_slice(&4u16.to_le_bytes());
        entry(&mut tiff, 1, 2, 2, [b'N', 0, 0, 0]);
        entry(&mut tiff, 2, 5, 3, (lat_at as u32).to_le_bytes());
        entry(&mut tiff, 3, 2, 2, [b'W', 0, 0, 0]);
        entry(&mut tiff, 4, 5, 3, (lon_at as u32).to_le_bytes());
        tiff.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(tiff.len(), lat_at);
        for (n, d) in [(41u32, 1u32), (24, 1), (3600, 100)] {
            tiff.extend_from_slice(&n.to_le_bytes());
            tiff.extend_from_slice(&d.to_le_bytes());
        }
        for (n, d) in [(75u32, 1u32), (39, 1), (0, 1)] {
            tiff.extend_from_slice(&n.to_le_bytes());
            tiff.extend_from_slice(&d.to_le_bytes());
        }
        let mut jpeg = vec![0xFF, 0xD8];
        let seg_len = (2 + 6 + tiff.len()) as u16;
        jpeg.extend_from_slice(&[0xFF, 0xE1]);
        jpeg.extend_from_slice(&seg_len.to_be_bytes());
        jpeg.extend_from_slice(b"Exif\0\0");
        jpeg.extend_from_slice(&tiff);
        jpeg.extend_from_slice(&[0xFF, 0xD9]);
        jpeg
    }

    #[test]
    fn exif_make_model_gps() {
        let meta = parse_exif(&exif_jpeg()).expect("exif");
        assert_eq!(meta.get("Camera make"), Some("Canon"));
        assert_eq!(meta.get("Camera model"), Some("EOS R5"));
        assert_eq!(meta.get("Width"), Some("6000"));
        // 41 + 24/60 + 36/3600 = 41.41 ; -(75 + 39/60) = -75.65
        assert_eq!(meta.get("GPS"), Some("41.410000, -75.650000"));
        assert!(parse_exif(b"not a jpeg").is_none());
        assert!(parse_exif(&[0xFF, 0xD8, 0xFF, 0xD9]).is_none());
    }

    #[test]
    fn id3v24_tags() {
        let frame = |id: &[u8; 4], text: &str| {
            let mut f = Vec::new();
            f.extend_from_slice(id);
            let size = text.len() + 1;
            f.extend_from_slice(&[0, 0, 0, size as u8]); // synchsafe (small)
            f.extend_from_slice(&[0, 0]);
            f.push(3); // UTF-8
            f.extend_from_slice(text.as_bytes());
            f
        };
        let mut frames = frame(b"TIT2", "Blue in Green");
        frames.extend(frame(b"TPE1", "Miles Davis"));
        frames.extend(frame(b"TDRC", "1959"));
        let mut data = b"ID3".to_vec();
        data.extend_from_slice(&[4, 0, 0]);
        let n = frames.len();
        data.extend_from_slice(&[0, 0, (n >> 7) as u8 & 0x7F, n as u8 & 0x7F]);
        data.extend_from_slice(&frames);
        let meta = parse_id3v2(&data).expect("id3");
        assert_eq!(meta.get("Title"), Some("Blue in Green"));
        assert_eq!(meta.get("Artist"), Some("Miles Davis"));
        assert_eq!(meta.get("Year"), Some("1959"));
    }

    #[test]
    fn flac_vorbis_comment() {
        let mut comment = Vec::new();
        comment.extend_from_slice(&6u32.to_le_bytes());
        comment.extend_from_slice(b"vendor");
        let entries = ["TITLE=So What", "ARTIST=Miles Davis", "TRACKNUMBER=1"];
        comment.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        for e in entries {
            comment.extend_from_slice(&(e.len() as u32).to_le_bytes());
            comment.extend_from_slice(e.as_bytes());
        }
        let mut data = b"fLaC".to_vec();
        // STREAMINFO block (not last), 34 bytes: 44100 Hz stereo.
        data.push(0x00);
        data.extend_from_slice(&[0, 0, 34]);
        let mut si = [0u8; 34];
        si[10] = (44100u32 >> 12) as u8;
        si[11] = (44100u32 >> 4) as u8;
        si[12] = (((44100u32 & 0xF) << 4) | (1 << 1)) as u8;
        data.extend_from_slice(&si);
        // Vorbis comment block (last).
        data.push(0x84);
        let len = comment.len();
        data.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
        data.extend_from_slice(&comment);
        let meta = parse_flac(&data).expect("flac");
        assert_eq!(meta.get("Title"), Some("So What"));
        assert_eq!(meta.get("Artist"), Some("Miles Davis"));
        assert_eq!(meta.get("Sample rate"), Some("44100 Hz"));
        assert_eq!(meta.get("Channels"), Some("2"));
    }

    #[test]
    fn pdf_info_dict() {
        let pdf = b"%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n\
            2 0 obj << /Type /Page >> endobj\n3 0 obj << /Type /Page >> endobj\n\
            << /Title (Annual \\(Report\\)) /Author <FEFF0042006F0062> /Producer (Crabby) >>\n%%EOF";
        let meta = parse_pdf(pdf);
        assert_eq!(meta.get("PDF version"), Some("1.7"));
        assert_eq!(meta.get("Title"), Some("Annual (Report)"));
        assert_eq!(meta.get("Author"), Some("Bob"));
        assert_eq!(meta.get("Producer"), Some("Crabby"));
        assert_eq!(meta.get("Pages"), Some("2"));
        // Incremental update: appended revised info wins.
        let mut revised = pdf.to_vec();
        revised.extend_from_slice(
            b"\n3 1 obj << /Title (Revised) /Author <FEFF004300610074> >> endobj\n%%EOF",
        );
        let meta = parse_pdf(&revised);
        assert_eq!(meta.get("Title"), Some("Revised"));
        assert_eq!(meta.get("Author"), Some("Cat"));
        assert_eq!(meta.get("Producer"), Some("Crabby"));
    }

    #[test]
    fn text_preview_encodings() {
        let p = preview_text("one\ntwo\nthree\n".as_bytes(), 2);
        assert_eq!(p.encoding, TextEncoding::Utf8);
        assert_eq!(p.lines, vec!["one", "two"]);
        assert!(p.truncated);

        let mut utf16 = vec![0xFF, 0xFE];
        for u in "héllo\nworld".encode_utf16() {
            utf16.extend_from_slice(&u.to_le_bytes());
        }
        let p = preview_text(&utf16, 10);
        assert_eq!(p.encoding, TextEncoding::Utf16Le);
        assert_eq!(p.lines, vec!["héllo", "world"]);

        // BOM-less UTF-16BE detected by NUL pattern.
        let mut be = Vec::new();
        for u in "hello there".encode_utf16() {
            be.extend_from_slice(&u.to_be_bytes());
        }
        assert_eq!(detect_encoding(&be), TextEncoding::Utf16Be);
        assert_eq!(
            detect_encoding(&[0xE9, 0xE8, 0x20, 0xFF]),
            TextEncoding::Latin1
        );
    }

    #[test]
    fn hex_preview_format() {
        let dump = preview_hex(b"Hello, world!\x00\x01\x02\x03extra", 16);
        assert!(dump.starts_with(
            "00000000  48 65 6c 6c 6f 2c 20 77  6f 72 6c 64 21 00 01 02  |Hello, world!...|"
        ));
        assert_eq!(dump.lines().count(), 1);
    }
    #[test]
    fn handler_dispatch_magic_beats_extension() {
        assert_eq!(
            preview_handler_for("photo.txt", &[0xFF, 0xD8, 0xFF, 0xD9]),
            PreviewHandlerKind::Image
        );
        assert_eq!(
            preview_handler_for("data.csv", b"a,b\n1,2\n"),
            PreviewHandlerKind::Table
        );
        // Binary named .csv is binary, not a table.
        assert_eq!(
            preview_handler_for("data.csv", &[0, 1, 2, 3, 0, 9]),
            PreviewHandlerKind::Binary
        );
        assert_eq!(
            preview_handler_for("book.epub", b"PK\x03\x04rest"),
            PreviewHandlerKind::Office
        );
        assert_eq!(
            preview_handler_for("bundle.zip", b"PK\x03\x04rest"),
            PreviewHandlerKind::Archive
        );
    }

    #[test]
    fn table_and_structured_previews() {
        let doc = preview_document("t.csv", b"name,note\n\"a, b\",\"say \"\"hi\"\"\"\n", 10);
        assert_eq!(doc.handler, PreviewHandlerKind::Table);
        assert!(doc.fields.iter().any(|(l, v)| l == "Columns" && v == "2"));
        assert!(doc.lines[1].contains("a, b"), "{:?}", doc.lines);
        assert!(doc.lines[1].contains("say \"hi\""), "{:?}", doc.lines);

        let doc = preview_document("t.json", br#"{"a":[1,2],"b":"x,y"}"#, 20);
        assert_eq!(doc.handler, PreviewHandlerKind::Structured);
        assert!(
            doc.lines.iter().any(|l| l.trim() == "\"b\": \"x,y\""),
            "{:?}",
            doc.lines
        );

        let doc = preview_document("t.xml", b"<root><child>hi</child></root>", 20);
        assert!(
            doc.lines.iter().any(|l| l.trim() == "hi"),
            "{:?}",
            doc.lines
        );
    }

    #[test]
    fn image_wav_mp4_metadata_without_decode() {
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&640u32.to_be_bytes());
        png.extend_from_slice(&480u32.to_be_bytes());
        let doc = preview_document("x.png", &png, 5);
        assert!(doc
            .fields
            .iter()
            .any(|(l, v)| l == "Dimensions" && v == "640 × 480 px"));

        // Minimal WAV: fmt (stereo 44.1k 16-bit) + 1s of data.
        let mut wav = Vec::new();
        wav.extend_from_slice(b"RIFF");
        wav.extend_from_slice(&0u32.to_le_bytes());
        wav.extend_from_slice(b"WAVEfmt ");
        wav.extend_from_slice(&16u32.to_le_bytes());
        wav.extend_from_slice(&1u16.to_le_bytes());
        wav.extend_from_slice(&2u16.to_le_bytes());
        wav.extend_from_slice(&44100u32.to_le_bytes());
        wav.extend_from_slice(&176400u32.to_le_bytes());
        wav.extend_from_slice(&4u16.to_le_bytes());
        wav.extend_from_slice(&16u16.to_le_bytes());
        wav.extend_from_slice(b"data");
        wav.extend_from_slice(&176400u32.to_le_bytes());
        let meta = wav_metadata(&wav).expect("wav");
        assert_eq!(meta.get("Sample rate"), Some("44100 Hz"));
        assert_eq!(meta.get("Duration"), Some("1.0 s"));

        // Minimal MP4: ftyp + moov/mvhd (timescale 600, 3600 = 6s).
        let mut mp4 = Vec::new();
        mp4.extend_from_slice(&16u32.to_be_bytes());
        mp4.extend_from_slice(b"ftypisom");
        mp4.extend_from_slice(&0u32.to_be_bytes());
        let mut mvhd = vec![0u8; 20];
        mvhd[12..16].copy_from_slice(&600u32.to_be_bytes());
        mvhd[16..20].copy_from_slice(&3600u32.to_be_bytes());
        let mut moov_body = Vec::new();
        moov_body.extend_from_slice(&((8 + mvhd.len()) as u32).to_be_bytes());
        moov_body.extend_from_slice(b"mvhd");
        moov_body.extend_from_slice(&mvhd);
        mp4.extend_from_slice(&((8 + moov_body.len()) as u32).to_be_bytes());
        mp4.extend_from_slice(b"moov");
        mp4.extend_from_slice(&moov_body);
        let meta = mp4_metadata(&mp4).expect("mp4");
        assert_eq!(meta.get("Brand"), Some("isom"));
        assert_eq!(meta.get("Duration"), Some("6.0 s"));
    }

    #[test]
    fn office_and_archive_previews() {
        // Build a docx-shaped zip with core properties via our writer.
        let mut writer = crate::archive::ZipWriter::new();
        writer.add_file(
            "docProps/core.xml",
            b"<?xml version=\"1.0\"?><cp:coreProperties><dc:title>Quarterly &amp; Plan</dc:title><dc:creator>Ada</dc:creator></cp:coreProperties>",
            true,
        );
        writer.add_file(
            "docProps/app.xml",
            b"<Properties><Pages>3</Pages><Words>120</Words></Properties>",
            true,
        );
        writer.add_file("word/document.xml", b"<w:document/>", false);
        let zip = writer.finish();
        let doc = preview_document("plan.docx", &zip, 10);
        assert_eq!(doc.handler, PreviewHandlerKind::Office);
        assert!(
            doc.fields
                .iter()
                .any(|(l, v)| l == "Title" && v == "Quarterly & Plan"),
            "{:?}",
            doc.fields
        );
        assert!(doc.fields.iter().any(|(l, v)| l == "Author" && v == "Ada"));
        assert!(doc.fields.iter().any(|(l, v)| l == "Pages" && v == "3"));

        let doc = preview_document("plan.zip", &zip, 2);
        assert_eq!(doc.handler, PreviewHandlerKind::Archive);
        assert!(doc.fields.iter().any(|(l, v)| l == "Entries" && v == "3"));
        assert_eq!(doc.lines.len(), 2);
        assert!(doc.truncated);
    }

    #[test]
    fn cab_and_lz4_previews() {
        let hex = |text: &str| -> Vec<u8> {
            let text: String = text.chars().filter(|c| !c.is_whitespace()).collect();
            (0..text.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
                .collect()
        };
        let cab = hex(include_str!("cab_fixture_stored.hex"));
        // Magic wins over a misleading name; extension also routes.
        assert_eq!(
            preview_handler_for("setup.bin", &cab),
            PreviewHandlerKind::Archive
        );
        assert_eq!(
            preview_handler_for("setup.cab", b"not a cabinet"),
            PreviewHandlerKind::Archive
        );
        let doc = preview_document("setup.cab", &cab, 10);
        assert!(doc.fields.iter().any(|(l, v)| l == "Entries" && v == "2"));
        assert!(doc.lines.iter().any(|l| l.contains("readme.txt")));

        let tar_lz4 = hex(include_str!("lz4_fixture_tar.hex"));
        let doc = preview_document("backup.tar.lz4", &tar_lz4, 10);
        assert_eq!(doc.handler, PreviewHandlerKind::Archive);
        assert!(doc.fields.iter().any(|(l, v)| l == "Entries" && v == "2"));
        assert!(doc.lines.iter().any(|l| l.contains("docs/readme.txt")));
    }

    #[test]
    fn ftyp_brand_dispatch_avif_heic_m4a_not_video() {
        let ftyp = |brand: &[u8; 4]| {
            let mut d = Vec::new();
            d.extend_from_slice(&16u32.to_be_bytes());
            d.extend_from_slice(b"ftyp");
            d.extend_from_slice(brand);
            d
        };
        assert_eq!(
            preview_handler_for("x.mp4", &ftyp(b"avif")),
            PreviewHandlerKind::Image
        );
        assert_eq!(
            preview_handler_for("x.bin", &ftyp(b"heic")),
            PreviewHandlerKind::Image
        );
        assert_eq!(
            preview_handler_for("x.mp4", &ftyp(b"M4A ")),
            PreviewHandlerKind::Audio
        );
        assert_eq!(
            preview_handler_for("x.m4a", &ftyp(b"isom")),
            PreviewHandlerKind::Video
        );
        let doc = preview_document("photo.avif", &ftyp(b"avif"), 5);
        assert!(
            doc.fields
                .iter()
                .any(|(l, v)| l == "Format" && v.contains("AVIF"))
                || doc.fields.iter().any(|(_, v)| v.contains("AVIF"))
        );
    }

    #[test]
    fn font_name_table_and_woff2_header() {
        // Minimal sfnt: 1 table (name) + head/maxp omitted.
        // Build name table with Family (ID 1) + Full (ID 4), platform 3.
        let strings: Vec<u16> = "Crabby Sans".encode_utf16().collect();
        let full: Vec<u16> = "Crabby Sans Bold".encode_utf16().collect();
        let mut name: Vec<u8> = Vec::new();
        name.extend_from_slice(&0u16.to_be_bytes()); // format
        name.extend_from_slice(&2u16.to_be_bytes()); // count
        name.extend_from_slice(&(6 + 24u16).to_be_bytes()); // storage offset
        let rec = |name: &mut Vec<u8>, id: u16, len: usize, off: usize| {
            name.extend_from_slice(&3u16.to_be_bytes());
            name.extend_from_slice(&1u16.to_be_bytes());
            name.extend_from_slice(&0x409u16.to_be_bytes());
            name.extend_from_slice(&id.to_be_bytes());
            name.extend_from_slice(&(len as u16).to_be_bytes());
            name.extend_from_slice(&(off as u16).to_be_bytes());
        };
        rec(&mut name, 1, strings.len() * 2, 0);
        rec(&mut name, 4, full.len() * 2, strings.len() * 2);
        for u in strings.iter().chain(full.iter()) {
            name.extend_from_slice(&u.to_be_bytes());
        }
        let mut font: Vec<u8> = Vec::new();
        font.extend_from_slice(&[0, 1, 0, 0]);
        font.extend_from_slice(&1u16.to_be_bytes()); // numTables
        font.extend_from_slice(&[0; 6]);
        font.extend_from_slice(b"name");
        font.extend_from_slice(&0u32.to_be_bytes()); // checksum
        font.extend_from_slice(&28u32.to_be_bytes()); // offset 12+16
        font.extend_from_slice(&(name.len() as u32).to_be_bytes());
        font.extend_from_slice(&name);
        assert_eq!(
            preview_handler_for("x.bin", &font),
            PreviewHandlerKind::Font
        );
        let meta = font_metadata(&font).unwrap();
        assert_eq!(meta.get("Family"), Some("Crabby Sans"));
        assert_eq!(meta.get("Full name"), Some("Crabby Sans Bold"));

        let mut woff2 = b"wOF2".to_vec();
        woff2.extend_from_slice(b"OTTO");
        woff2.extend_from_slice(&1000u32.to_be_bytes());
        woff2.extend_from_slice(&12u16.to_be_bytes());
        woff2.extend_from_slice(&0u16.to_be_bytes());
        woff2.extend_from_slice(&5000u32.to_be_bytes());
        let meta = font_metadata(&woff2).unwrap();
        assert_eq!(meta.get("Format"), Some("WOFF2 web font"));
        assert_eq!(meta.get("Tables"), Some("12"));
    }

    #[test]
    fn email_headers_encoded_words_attachments_body() {
        let eml = "From: Ada <ada@example.com>\r\n\
                   To: bob@example.com\r\n\
                   Subject: =?utf-8?Q?Quarterly_report_=E2=80=94_final?=\r\n\
                   Date: Fri, 18 Dec 2026 10:00:00 -0500\r\n\
                   Content-Type: multipart/mixed; boundary=\"BB\"\r\n\
                   \r\n\
                   --BB\r\n\
                   Content-Type: text/plain\r\n\
                   \r\n\
                   Hello Bob,\r\n\
                   see attached.\r\n\
                   --BB\r\n\
                   Content-Disposition: attachment; filename=\"report.pdf\"\r\n\
                   \r\n\
                   JVBERi0=\r\n\
                   --BB--\r\n";
        let doc = preview_document("mail.eml", eml.as_bytes(), 10);
        assert_eq!(doc.handler, PreviewHandlerKind::Email);
        assert!(doc
            .fields
            .iter()
            .any(|(l, v)| l == "Subject" && v.contains("Quarterly report")));
        assert!(doc
            .fields
            .iter()
            .any(|(l, v)| l == "Attachments" && v == "1"));
        assert!(doc.lines.iter().any(|l| l.contains("Hello Bob")));
        assert!(!doc.lines.iter().any(|l| l.contains("JVBERi0")));
    }

    #[test]
    fn calendar_contact_shortcut_previews() {
        let ics = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nSUMMARY:Design review\r\n\
                   DTSTART:20261219T150000Z\r\nLOCATION:Room 4\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let doc = preview_document("x.txt", ics.as_bytes(), 10);
        assert_eq!(doc.handler, PreviewHandlerKind::Calendar);
        assert!(doc.lines[0].contains("Design review"));
        assert!(doc.lines[0].contains("Room 4"));

        let vcf = "BEGIN:VCARD\nVERSION:3.0\nFN:Ada Lovelace\nORG:Analytical Engines\n\
                   EMAIL:ada@example.com\nTEL:+1-555-0100\nEND:VCARD\n";
        let doc = preview_document("ada.vcf", vcf.as_bytes(), 10);
        assert_eq!(doc.handler, PreviewHandlerKind::Contact);
        assert!(doc
            .fields
            .iter()
            .any(|(l, v)| l == "Name" && v == "Ada Lovelace"));

        let url = "[InternetShortcut]\nURL=https://example.com/docs\n";
        let doc = preview_document("docs.url", url.as_bytes(), 10);
        assert_eq!(doc.handler, PreviewHandlerKind::Shortcut);
        assert!(doc
            .fields
            .iter()
            .any(|(l, v)| l == "Target" && v == "https://example.com/docs"));

        let desktop =
            "[Desktop Entry]\nType=Application\nName=Crabby\nExec=crabbyfiles %U\nIcon=crabby\n";
        let doc = preview_document("crabby.desktop", desktop.as_bytes(), 10);
        assert_eq!(doc.handler, PreviewHandlerKind::Shortcut);
    }

    #[test]
    fn executable_and_sqlite_headers() {
        let mut elf = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0];
        elf.extend_from_slice(&[0; 8]);
        elf.extend_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        elf.extend_from_slice(&62u16.to_le_bytes()); // x86-64
        let doc = preview_document("prog.bin", &elf, 5);
        assert_eq!(doc.handler, PreviewHandlerKind::Executable);
        assert!(doc
            .fields
            .iter()
            .any(|(l, v)| l == "Machine" && v == "x86-64"));

        let mut pe = vec![0u8; 128];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[60..64].copy_from_slice(&64u32.to_le_bytes());
        pe[64..68].copy_from_slice(b"PE\0\0");
        pe[68..70].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[70..72].copy_from_slice(&3u16.to_le_bytes());
        pe[88..90].copy_from_slice(&0x20bu16.to_le_bytes());
        let meta = executable_metadata(&pe).unwrap();
        assert_eq!(meta.get("Machine"), Some("x86-64"));
        assert_eq!(meta.get("Sections"), Some("3"));

        let mut db = vec![0u8; 100];
        db[..16].copy_from_slice(b"SQLite format 3\0");
        db[16..18].copy_from_slice(&4096u16.to_be_bytes());
        db[18] = 2;
        db[19] = 2;
        db[28..32].copy_from_slice(&10u32.to_be_bytes());
        db[56..60].copy_from_slice(&1u32.to_be_bytes());
        db[96..100].copy_from_slice(&3_045_001u32.to_be_bytes());
        let doc = preview_document("data.bin", &db, 5);
        assert_eq!(doc.handler, PreviewHandlerKind::Database);
        assert!(doc
            .fields
            .iter()
            .any(|(l, v)| l == "File format" && v == "WAL"));
        assert!(doc
            .fields
            .iter()
            .any(|(l, v)| l == "SQLite version" && v == "3.45.1"));
    }

    #[test]
    fn pem_private_key_never_echoed() {
        let pem =
            "-----BEGIN PRIVATE KEY-----\nSECRETKEYMATERIAL0123456789\n-----END PRIVATE KEY-----\n\
                   -----BEGIN CERTIFICATE-----\nMIIBcert\n-----END CERTIFICATE-----\n";
        let doc = preview_document("key.pem", pem.as_bytes(), 10);
        assert_eq!(doc.handler, PreviewHandlerKind::Certificate);
        let all = format!("{:?}", doc);
        assert!(
            !all.contains("SECRETKEYMATERIAL"),
            "private material leaked: {all}"
        );
        assert!(doc.lines.iter().any(|l| l.contains("redacted")));
        assert!(doc
            .fields
            .iter()
            .any(|(l, v)| l == "PEM blocks" && v == "2"));
    }

    #[test]
    fn torrent_metainfo_files() {
        let torrent = b"d8:announce18:http://tracker/ann4:infod5:filesld6:lengthi100e4:pathl5:a.txteed6:lengthi200e4:pathl3:sub5:b.txteee4:name4:demo12:piece lengthi16384eee";
        let doc = preview_document("demo.torrent", torrent, 10);
        assert_eq!(doc.handler, PreviewHandlerKind::Torrent);
        assert!(doc.fields.iter().any(|(l, v)| l == "Name" && v == "demo"));
        assert!(doc.fields.iter().any(|(l, v)| l == "Files" && v == "2"));
        assert!(doc
            .fields
            .iter()
            .any(|(l, v)| l == "Size" && v == "300 bytes"));
        assert!(doc.lines.iter().any(|l| l.contains("sub/b.txt")));
        // Hostile bencode does not panic.
        let _ = preview_document("x.torrent", b"d999999999:x", 5);
        let _ = preview_document("x.torrent", b"llllllllllllllllllllllllllllllllllll", 5);
    }

    #[test]
    fn svg_ogg_ebml_tiff_ico() {
        let svg = "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"640\" height=\"480\" viewBox=\"0 0 640 480\"><title>Logo</title></svg>";
        let doc = preview_document("logo.svg", svg.as_bytes(), 5);
        assert_eq!(doc.handler, PreviewHandlerKind::Image);
        assert!(doc.fields.iter().any(|(l, v)| l == "Title" && v == "Logo"));
        assert!(doc
            .fields
            .iter()
            .any(|(l, v)| l == "Dimensions" && v.contains("640")));

        let mut ogg = b"OggS".to_vec();
        ogg.extend_from_slice(&[0; 23]);
        ogg.extend_from_slice(b"OpusHead");
        ogg.push(1);
        ogg.push(2); // channels at +9
        ogg.extend_from_slice(&[0, 0]);
        ogg.extend_from_slice(&48000u32.to_le_bytes());
        let doc = preview_document("song.opus", &ogg, 5);
        assert_eq!(doc.handler, PreviewHandlerKind::Audio);
        assert!(doc.fields.iter().any(|(l, v)| l == "Channels" && v == "2"));

        let mut mkv = vec![0x1A, 0x45, 0xDF, 0xA3];
        mkv.extend_from_slice(&[0x42, 0x82, 0x84]);
        mkv.extend_from_slice(b"webm");
        let doc = preview_document("clip.mkv", &mkv, 5);
        assert_eq!(doc.handler, PreviewHandlerKind::Video);
        assert!(doc
            .fields
            .iter()
            .any(|(l, v)| l == "DocType" && v == "WebM"));

        // TIFF little-endian, width/height LONG tags.
        let mut tiff: Vec<u8> = Vec::new();
        tiff.extend_from_slice(b"II*\0");
        tiff.extend_from_slice(&8u32.to_le_bytes());
        tiff.extend_from_slice(&2u16.to_le_bytes());
        for (tag, value) in [(256u16, 1920u32), (257, 1080)] {
            tiff.extend_from_slice(&tag.to_le_bytes());
            tiff.extend_from_slice(&4u16.to_le_bytes());
            tiff.extend_from_slice(&1u32.to_le_bytes());
            tiff.extend_from_slice(&value.to_le_bytes());
        }
        tiff.extend_from_slice(&0u32.to_le_bytes());
        let meta = image_metadata(&tiff).unwrap();
        assert_eq!(meta.get("Dimensions"), Some("1920 × 1080 px"));

        let ico = [0, 0, 1, 0, 2, 0, 32, 32, 0, 0, 0, 0, 0, 0, 0, 0];
        let meta = image_metadata(&ico).unwrap();
        assert_eq!(meta.get("Images"), Some("2"));
        assert_eq!(meta.get("Dimensions"), Some("32 × 32 px"));
    }

    #[test]
    #[test]
    fn woff2_table_directory_and_woff1_records() {
        // WOFF2: cmap (known tag), glyf (transformed, carries a
        // transformLength), and a custom literal tag.
        let mut woff2 = vec![0u8; 48];
        woff2[0..4].copy_from_slice(b"wOF2");
        woff2[4..8].copy_from_slice(&[0, 1, 0, 0]);
        woff2[12..14].copy_from_slice(&3u16.to_be_bytes());
        woff2[16..20].copy_from_slice(&9000u32.to_be_bytes());
        woff2[20..24].copy_from_slice(&1234u32.to_be_bytes());
        woff2[24..26].copy_from_slice(&1u16.to_be_bytes());
        woff2[26..28].copy_from_slice(&2u16.to_be_bytes());
        woff2.push(0); // cmap, transform 0
        woff2.push(100); // origLength base128
        woff2.push(10); // glyf
        woff2.extend_from_slice(&[0xA7, 0x08]); // origLength 5000
        woff2.extend_from_slice(&[0x9F, 0x20]); // transformLength 4000
        woff2.push(63); // custom tag follows
        woff2.extend_from_slice(b"zzzz");
        woff2.push(7);
        let total = woff2.len() as u32;
        woff2[8..12].copy_from_slice(&total.to_be_bytes());
        let meta = font_metadata(&woff2).unwrap();
        assert_eq!(meta.get("Format"), Some("WOFF2 web font"));
        assert_eq!(meta.get("Flavor"), Some("TrueType"));
        assert_eq!(meta.get("Version"), Some("1.2"));
        assert_eq!(meta.get("Compressed table data"), Some("1234 bytes"));
        let directory = meta.get("Table directory").unwrap();
        assert!(directory.contains("cmap (100)"), "{directory}");
        assert!(directory.contains("glyf (5000)"), "{directory}");
        assert!(directory.contains("zzzz (7)"), "{directory}");
        assert!(meta.get("Table data").unwrap().contains("Brotli"));
        // Truncated directory is named, not invented.
        let meta = font_metadata(&woff2[..50]).unwrap();
        assert!(meta.get("Directory").is_some() || meta.get("Truncated").is_some());

        // WOFF1: 44-byte header + 20-byte table records.
        let mut woff = vec![0u8; 44];
        woff[0..4].copy_from_slice(b"wOFF");
        woff[4..8].copy_from_slice(b"OTTO");
        woff[12..14].copy_from_slice(&2u16.to_be_bytes());
        woff[16..20].copy_from_slice(&4000u32.to_be_bytes());
        for (tag, orig) in [(b"name", 300u32), (b"head", 54u32)] {
            woff.extend_from_slice(tag);
            woff.extend_from_slice(&0u32.to_be_bytes()); // offset
            woff.extend_from_slice(&100u32.to_be_bytes()); // compLength
            woff.extend_from_slice(&orig.to_be_bytes());
            woff.extend_from_slice(&0u32.to_be_bytes()); // checksum
        }
        let total = woff.len() as u32;
        woff[8..12].copy_from_slice(&total.to_be_bytes());
        let meta = font_metadata(&woff).unwrap();
        assert_eq!(meta.get("Format"), Some("WOFF web font"));
        assert!(meta.get("Table directory").unwrap().contains("name (300)"));
        assert!(meta.get("Table data").unwrap().contains("zlib"));
    }

    /// Build a minimal but real CFB compound file holding MSG
    /// property streams (mini-stream for small props, a regular
    /// FAT chain for the >4KiB body).
    fn build_msg_fixture() -> Vec<u8> {
        fn utf16(text: &str) -> Vec<u8> {
            text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
        }
        // (name, kind, content, children indices into this list)
        struct Node {
            name: &'static str,
            kind: u8,
            content: Vec<u8>,
            #[allow(dead_code)] // documented tree shape; pointers built explicitly
            children: Vec<usize>,
        }
        let body = format!("Hello Bob\n{}", "line of body text\n".repeat(300));
        let delivered_unix: u64 = 1_767_225_600 + 351 * 86_400 + 15 * 3600;
        let mut properties = vec![0u8; 32];
        properties.extend_from_slice(&0x0040u16.to_le_bytes()); // type FILETIME
        properties.extend_from_slice(&0x0E06u16.to_le_bytes()); // delivery time
        properties.extend_from_slice(&0u32.to_le_bytes()); // flags
        properties
            .extend_from_slice(&((delivered_unix + 11_644_473_600) * 10_000_000).to_le_bytes());
        let nodes = vec![
            Node {
                name: "Root Entry",
                kind: 5,
                content: Vec::new(),
                children: vec![1, 2, 3, 4, 5, 6, 9],
            },
            Node {
                name: "__substg1.0_0037001F",
                kind: 2,
                content: utf16("Quarterly report"),
                children: vec![],
            },
            Node {
                name: "__substg1.0_0C1A001F",
                kind: 2,
                content: utf16("Ada"),
                children: vec![],
            },
            Node {
                name: "__substg1.0_0C1F001F",
                kind: 2,
                content: utf16("ada@example.com"),
                children: vec![],
            },
            Node {
                name: "__substg1.0_0E04001F",
                kind: 2,
                content: utf16("Bob"),
                children: vec![],
            },
            Node {
                name: "__substg1.0_1000001F",
                kind: 2,
                content: utf16(&body),
                children: vec![],
            },
            Node {
                name: "__properties_version1.0",
                kind: 2,
                content: properties,
                children: vec![],
            },
            Node {
                name: "__recip_version1.0_#00000000",
                kind: 1,
                content: Vec::new(),
                children: vec![8],
            },
            Node {
                name: "__substg1.0_3001001F",
                kind: 2,
                content: utf16("Bob"),
                children: vec![],
            },
            Node {
                name: "__attach_version1.0_#00000000",
                kind: 1,
                content: Vec::new(),
                children: vec![10, 11],
            },
            Node {
                name: "__substg1.0_3707001F",
                kind: 2,
                content: utf16("report.pdf"),
                children: vec![],
            },
            Node {
                name: "__substg1.0_37010102",
                kind: 2,
                content: vec![1, 2, 3, 4, 5],
                children: vec![],
            },
        ];
        // Note: recipient storage (7) is reached via root's child
        // chain through node 6's right sibling below.
        const SECTOR: usize = 512;
        // Mini-stream allocation for small streams.
        let mut mini_stream: Vec<u8> = Vec::new();
        let mut minifat: Vec<u32> = Vec::new();
        let mut starts: Vec<u32> = vec![0xFFFF_FFFE; nodes.len()];
        for (i, node) in nodes.iter().enumerate() {
            if node.kind == 2 && !node.content.is_empty() && node.content.len() < 4096 {
                let first = minifat.len() as u32;
                starts[i] = first;
                let count = node.content.len().div_ceil(64);
                for k in 0..count {
                    minifat.push(if k + 1 < count {
                        first + k as u32 + 1
                    } else {
                        0xFFFF_FFFE
                    });
                    let chunk = &node.content[k * 64..((k + 1) * 64).min(node.content.len())];
                    mini_stream.extend_from_slice(chunk);
                    mini_stream.resize(mini_stream.len() + (64 - chunk.len()), 0);
                }
            }
        }
        // Regular sectors: mini stream, body, minifat, directory, FAT.
        let body_sectors = nodes[5].content.len().div_ceil(SECTOR);
        let mini_sectors = mini_stream.len().div_ceil(SECTOR).max(1);
        let dir_sectors = (nodes.len() * 128).div_ceil(SECTOR);
        let minifat_sector = (mini_sectors + body_sectors) as u32;
        let dir_start = minifat_sector + 1;
        let fat_sector = dir_start + dir_sectors as u32;
        let total_sectors = fat_sector + 1;
        starts[0] = 0; // root mini stream at sector 0
        starts[5] = mini_sectors as u32; // body chain
        let mut fat = vec![0xFFFF_FFFFu32; SECTOR / 4];
        let chain = |fat: &mut Vec<u32>, start: u32, count: usize| {
            for k in 0..count {
                fat[start as usize + k] = if k + 1 < count {
                    start + k as u32 + 1
                } else {
                    0xFFFF_FFFE
                };
            }
        };
        chain(&mut fat, 0, mini_sectors);
        chain(&mut fat, mini_sectors as u32, body_sectors);
        fat[minifat_sector as usize] = 0xFFFF_FFFE;
        chain(&mut fat, dir_start, dir_sectors);
        fat[fat_sector as usize] = 0xFFFF_FFFD;
        // Directory entries with sibling/child pointers.
        let mut right: Vec<u32> = vec![0xFFFF_FFFF; nodes.len()];
        let mut child: Vec<u32> = vec![0xFFFF_FFFF; nodes.len()];
        // Root children: 1..=6 then recipient 7 then attachment 9.
        let root_children = [1usize, 2, 3, 4, 5, 6, 7, 9];
        child[0] = 1;
        for pair in root_children.windows(2) {
            right[pair[0]] = pair[1] as u32;
        }
        child[7] = 8;
        child[9] = 10;
        right[10] = 11;
        let mut directory: Vec<u8> = Vec::new();
        for (i, node) in nodes.iter().enumerate() {
            let mut entry = vec![0u8; 128];
            let name_units: Vec<u16> = node.name.encode_utf16().collect();
            for (k, unit) in name_units.iter().enumerate() {
                entry[k * 2..k * 2 + 2].copy_from_slice(&unit.to_le_bytes());
            }
            entry[64..66].copy_from_slice(&((name_units.len() * 2 + 2) as u16).to_le_bytes());
            entry[66] = node.kind;
            entry[68..72].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // left
            entry[72..76].copy_from_slice(&right[i].to_le_bytes());
            entry[76..80].copy_from_slice(&child[i].to_le_bytes());
            entry[116..120].copy_from_slice(&starts[i].to_le_bytes());
            let size = if i == 0 {
                mini_stream.len() as u64
            } else {
                node.content.len() as u64
            };
            entry[120..128].copy_from_slice(&size.to_le_bytes());
            directory.extend_from_slice(&entry);
        }
        directory.resize(dir_sectors * SECTOR, 0);
        // Assemble header + sectors.
        let mut out = vec![0u8; 512];
        out[0..8].copy_from_slice(&CFB_MAGIC);
        out[24..26].copy_from_slice(&0x003Eu16.to_le_bytes()); // minor
        out[26..28].copy_from_slice(&3u16.to_le_bytes()); // major v3
        out[28..30].copy_from_slice(&0xFFFEu16.to_le_bytes()); // byte order
        out[30..32].copy_from_slice(&9u16.to_le_bytes()); // sector shift
        out[32..34].copy_from_slice(&6u16.to_le_bytes()); // mini shift
        out[44..48].copy_from_slice(&1u32.to_le_bytes()); // num FAT
        out[48..52].copy_from_slice(&dir_start.to_le_bytes());
        out[56..60].copy_from_slice(&4096u32.to_le_bytes()); // mini cutoff
        out[60..64].copy_from_slice(&minifat_sector.to_le_bytes());
        out[64..68].copy_from_slice(&1u32.to_le_bytes()); // num minifat
        out[68..72].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes()); // first DIFAT
        for i in 0..109 {
            out[76 + i * 4..80 + i * 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        }
        out[76..80].copy_from_slice(&fat_sector.to_le_bytes());
        let mut sectors = vec![0u8; total_sectors as usize * SECTOR];
        sectors[..mini_stream.len()].copy_from_slice(&mini_stream);
        let body_at = mini_sectors * SECTOR;
        sectors[body_at..body_at + nodes[5].content.len()].copy_from_slice(&nodes[5].content);
        let minifat_at = minifat_sector as usize * SECTOR;
        for (i, value) in minifat.iter().enumerate() {
            sectors[minifat_at + i * 4..minifat_at + i * 4 + 4]
                .copy_from_slice(&value.to_le_bytes());
        }
        let dir_at = dir_start as usize * SECTOR;
        sectors[dir_at..dir_at + directory.len()].copy_from_slice(&directory);
        let fat_at = fat_sector as usize * SECTOR;
        for (i, value) in fat.iter().enumerate() {
            sectors[fat_at + i * 4..fat_at + i * 4 + 4].copy_from_slice(&value.to_le_bytes());
        }
        out.extend_from_slice(&sectors);
        out
    }

    #[test]
    fn outlook_msg_cfb_subject_sender_recipients_attachments_body() {
        let data = build_msg_fixture();
        assert_eq!(
            preview_handler_for("mail.msg", &data),
            PreviewHandlerKind::Email
        );
        let doc = preview_document("mail.msg", &data, 10);
        let field = |label: &str| {
            doc.fields
                .iter()
                .find(|(l, _)| l == label)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(field("Subject"), Some("Quarterly report"));
        assert_eq!(field("From"), Some("Ada <ada@example.com>"));
        assert_eq!(field("To"), Some("Bob"));
        assert_eq!(field("Recipients"), Some("Bob"));
        assert_eq!(field("Attachments"), Some("1"));
        assert!(
            field("Delivered").is_some_and(|v| v.starts_with("2026-12-18 15:00")),
            "{:?}",
            doc.fields
        );
        assert!(
            doc.lines.iter().any(|l| l.contains("Hello Bob")),
            "{:?}",
            doc.lines
        );
        // Attachment payload bytes are never dumped.
        assert!(!format!("{doc:?}").contains("\\u{1}\\u{2}"));
        // Not a compound file: honest note, no panic.
        let doc = preview_document("mail.msg", b"not a msg", 5);
        assert!(doc.lines[0].contains("not a readable OLE"));
        let doc = preview_document("mail.msg", &CFB_MAGIC, 5);
        assert!(doc.lines[0].contains("not a readable OLE"));
    }

    #[test]
    fn hostile_inputs_do_not_panic() {
        for data in [
            &b""[..],
            b"\x00\xff",
            b"PK\x03\x04",
            b"<root",
            b"{\"a\":",
            b"RIFF",
        ] {
            for name in [
                "x.docx",
                "x.csv",
                "x.json",
                "x.mp4",
                "x.wav",
                "x.png",
                "x.ttf",
                "x.eml",
                "x.ics",
                "x.vcf",
                "x.lnk",
                "x.torrent",
                "x.pem",
                "x.db",
                "x.svg",
                "x.mkv",
            ] {
                let _ = preview_document(name, data, 5);
            }
        }
    }
}
