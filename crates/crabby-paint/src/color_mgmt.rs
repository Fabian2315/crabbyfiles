//! Colour management + image metadata planning: bounded ICC
//! profile header/tag-table parsing, rendering intents,
//! naive-CMYK soft-proof simulation with gamut reporting, and
//! bounded JPEG-segment / EXIF-TIFF metadata summaries
//! (`codecs` already inspects PNG metadata; EXIF payloads
//! were presence-only there).
//!
//! Everything parses untrusted bytes defensively: checked
//! offsets, capped counts, no unwraps on input data. Pure
//! Rust, no new dependencies.
//!
//! Honest limits: ICC parsing is a *summary* (header + tag
//! table), not a transform engine — no LUT evaluation; the
//! soft proof is a naive sRGB<->CMYK round trip with total-ink
//! limiting, useful for spotting oversaturated colours, not a
//! press-accurate proof; EXIF reads IFD0's common tags only.

use crate::canvas::{blend_over, clamp_or, Canvas};

/// Largest ICC profile accepted for parsing.
pub const MAX_ICC_BYTES: usize = 16 * 1024 * 1024;
/// Most ICC tags listed.
pub const MAX_ICC_TAGS: usize = 256;
/// Largest metadata blob (JPEG/EXIF) scanned.
pub const MAX_METADATA_BYTES: usize = 64 * 1024 * 1024;
/// Most JPEG segments listed.
pub const MAX_METADATA_ITEMS: usize = 1_024;
/// Most EXIF IFD entries scanned.
pub const MAX_EXIF_ENTRIES: usize = 512;
/// Longest metadata string kept (chars).
pub const MAX_METADATA_STRING_CHARS: usize = 256;
/// Most pixels one soft-proof/gamut pass processes. A
/// consistent canvas can be 8192x8192 (67M px); sibling
/// modules cap canvas passes at 16.7M px.
pub const MAX_COLOR_MGMT_PIXELS: usize = 16_777_216;

fn canvas_ok(canvas: &Canvas) -> bool {
    crate::imaging::is_consistent_canvas(canvas) && canvas.pixels.len() <= MAX_COLOR_MGMT_PIXELS
}

/// ICC rendering intent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenderingIntent {
    Perceptual,
    RelativeColorimetric,
    Saturation,
    AbsoluteColorimetric,
}

impl RenderingIntent {
    pub fn label(self) -> &'static str {
        match self {
            RenderingIntent::Perceptual => "perceptual",
            RenderingIntent::RelativeColorimetric => "relative-colorimetric",
            RenderingIntent::Saturation => "saturation",
            RenderingIntent::AbsoluteColorimetric => "absolute-colorimetric",
        }
    }

    pub fn from_label(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "perceptual" => Some(RenderingIntent::Perceptual),
            "relative" | "relative-colorimetric" => Some(RenderingIntent::RelativeColorimetric),
            "saturation" => Some(RenderingIntent::Saturation),
            "absolute" | "absolute-colorimetric" => Some(RenderingIntent::AbsoluteColorimetric),
            _ => None,
        }
    }

    /// ICC header intent code (0..=3).
    pub fn code(self) -> u32 {
        match self {
            RenderingIntent::Perceptual => 0,
            RenderingIntent::RelativeColorimetric => 1,
            RenderingIntent::Saturation => 2,
            RenderingIntent::AbsoluteColorimetric => 3,
        }
    }

    pub fn from_code(code: u32) -> Option<Self> {
        match code {
            0 => Some(RenderingIntent::Perceptual),
            1 => Some(RenderingIntent::RelativeColorimetric),
            2 => Some(RenderingIntent::Saturation),
            3 => Some(RenderingIntent::AbsoluteColorimetric),
            _ => None,
        }
    }
}

fn be_u32(bytes: &[u8], at: usize) -> Option<u32> {
    let b = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn signature(bytes: &[u8], at: usize) -> Option<String> {
    let b = bytes.get(at..at.checked_add(4)?)?;
    Some(
        b.iter()
            .map(|&c| {
                if (0x20..=0x7e).contains(&c) {
                    c as char
                } else {
                    '?'
                }
            })
            .collect(),
    )
}

/// One ICC tag-table entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IccTag {
    pub signature: String,
    pub offset: u32,
    pub size: u32,
}

/// Summary of an ICC profile: header fields + tag table.
#[derive(Clone, Debug, PartialEq)]
pub struct IccSummary {
    /// Declared profile size from the header.
    pub declared_size: u32,
    /// Actual byte length handed to the parser.
    pub actual_size: usize,
    pub version_major: u8,
    pub version_minor: u8,
    /// e.g. "mntr" (monitor), "prtr" (printer), "scnr".
    pub device_class: String,
    /// e.g. "RGB ", "CMYK", "GRAY".
    pub color_space: String,
    /// Profile connection space, usually "XYZ " or "Lab ".
    pub pcs: String,
    pub creator: String,
    pub rendering_intent: Option<RenderingIntent>,
    pub tags: Vec<IccTag>,
}

impl IccSummary {
    pub fn has_tag(&self, signature: &str) -> bool {
        self.tags.iter().any(|t| t.signature == signature)
    }

    /// True when the profile claims to be an RGB display
    /// profile — the common case for an embedded PNG/JPEG ICC.
    pub fn is_rgb_display(&self) -> bool {
        self.device_class == "mntr" && self.color_space.trim() == "RGB"
    }
}

/// Parse an ICC profile summary. Requires the 128-byte header
/// and the `acsp` signature at offset 36; the tag table (when
/// present) must fit inside the buffer and every tag's data
/// range must too. Truncated/hostile tables are errors, never
/// panics.
pub fn parse_icc(bytes: &[u8]) -> Result<IccSummary, String> {
    if bytes.len() > MAX_ICC_BYTES {
        return Err("ICC profile too large".into());
    }
    if bytes.len() < 128 {
        return Err("ICC profile shorter than its 128-byte header".into());
    }
    if signature(bytes, 36).as_deref() != Some("acsp") {
        return Err("missing ICC 'acsp' signature".into());
    }
    let declared_size = be_u32(bytes, 0).ok_or("truncated ICC header")?;
    // The size field is the profile length: a mismatch
    // means truncation or trailing junk, and a profile
    // without even a tag-count word is not a profile.
    if declared_size as usize != bytes.len() || bytes.len() < 132 {
        return Err("ICC declared size does not match the profile length".into());
    }
    let version = be_u32(bytes, 8).ok_or("truncated ICC header")?;
    let intent_code = be_u32(bytes, 64).ok_or("truncated ICC header")?;
    // An out-of-range intent mapped to None was
    // indistinguishable from absent, and non-printable
    // signatures collapsed distinct values onto "????"
    // (proof round 11).
    if intent_code > 3 {
        return Err("ICC rendering intent code is outside 0..=3".into());
    }
    let printable_sig = |at: usize| {
        bytes
            .get(at..at + 4)
            .is_some_and(|b| b.iter().all(|c| (0x20..=0x7e).contains(c)))
    };
    if !printable_sig(12) || !printable_sig(16) || !printable_sig(20) {
        return Err("ICC header signature is not printable ASCII".into());
    }
    if !printable_sig(80) && bytes.get(80..84) != Some(&[0, 0, 0, 0]) {
        return Err("ICC creator signature is not printable ASCII".into());
    }
    // Header semantics (proof24): a nonsense version,
    // unknown class/space/PCS signatures, or a nonzero
    // reserved tail is not a profile a transform could
    // use, however printable its bytes are.
    let version_major = bytes[8];
    if !matches!(version_major, 2 | 4 | 5) || bytes[10] != 0 || bytes[11] != 0 {
        return Err("ICC version is not a known ICC version".into());
    }
    const DEVICE_CLASSES: [&[u8; 4]; 7] = [
        b"mntr", b"prtr", b"scnr", b"link", b"spac", b"abst", b"nmcl",
    ];
    const COLOR_SPACES: [&[u8; 4]; 25] = [
        b"RGB ", b"CMYK", b"GRAY", b"XYZ ", b"Lab ", b"Luv ", b"YCbr", b"Yxy ", b"HSV ", b"HLS ",
        b"CMY ", b"2CLR", b"3CLR", b"4CLR", b"5CLR", b"6CLR", b"7CLR", b"8CLR", b"9CLR", b"ACLR",
        b"BCLR", b"CCLR", b"DCLR", b"ECLR", b"FCLR",
    ];
    if !DEVICE_CLASSES.contains(&&bytes[12..16].try_into().unwrap())
        || !COLOR_SPACES.contains(&&bytes[16..20].try_into().unwrap())
        || !matches!(&bytes[20..24], b"XYZ " | b"Lab ")
    {
        return Err("ICC device class/colour space/PCS signature is unknown".into());
    }
    if bytes[100..128].iter().any(|&b| b != 0) {
        return Err("ICC reserved header bytes are not zero".into());
    }

    let mut tags = Vec::new();
    if bytes.len() >= 132 {
        let count = be_u32(bytes, 128).ok_or("truncated ICC tag table")? as usize;
        if count == 0 {
            // A profile with no tags defines no transform
            // (proof24).
            return Err("ICC profile has no tags".into());
        }
        if count > MAX_ICC_TAGS {
            return Err(format!("ICC tag count {count} over cap {MAX_ICC_TAGS}"));
        }
        let table_end = 132usize
            .checked_add(count.checked_mul(12).ok_or("ICC tag table overflow")?)
            .ok_or("ICC tag table overflow")?;
        if table_end > bytes.len() {
            return Err("ICC tag table runs past the profile".into());
        }
        for i in 0..count {
            let at = 132 + i * 12;
            if !printable_sig(at) {
                return Err("ICC tag signature is not printable ASCII".into());
            }
            let sig = signature(bytes, at).ok_or("truncated ICC tag")?;
            // Duplicate signatures: readers disagree on
            // which entry wins (proof round 11).
            if tags.iter().any(|t: &IccTag| t.signature == sig) {
                return Err(format!("duplicate ICC tag {sig:?}"));
            }
            let offset = be_u32(bytes, at + 4).ok_or("truncated ICC tag")?;
            let size = be_u32(bytes, at + 8).ok_or("truncated ICC tag")?;
            let end = (offset as u64)
                .checked_add(size as u64)
                .ok_or("ICC tag overflow")?;
            if end > bytes.len() as u64 {
                return Err(format!("ICC tag {sig:?} data runs past the profile"));
            }
            // Tag data lives after the tag table; pointing
            // into the header/table (or nowhere, size 0 with
            // a wild offset) is corrupt, not a shared tag.
            if size == 0 || (offset as usize) < table_end {
                return Err(format!("ICC tag {sig:?} points into the header/table"));
            }
            if offset % 4 != 0 {
                return Err(format!("ICC tag {sig:?} offset is not 4-byte aligned"));
            }
            tags.push(IccTag {
                signature: sig,
                offset,
                size,
            });
        }
    }

    Ok(IccSummary {
        declared_size,
        actual_size: bytes.len(),
        version_major: (version >> 24) as u8,
        version_minor: ((version >> 20) & 0x0f) as u8,
        device_class: signature(bytes, 12).unwrap_or_default(),
        color_space: signature(bytes, 16).unwrap_or_default(),
        pcs: signature(bytes, 20).unwrap_or_default(),
        // The all-zero creator is absent, not "????".
        creator: if bytes.get(80..84) == Some(&[0, 0, 0, 0]) {
            String::new()
        } else {
            signature(bytes, 80).unwrap_or_default()
        },
        rendering_intent: RenderingIntent::from_code(intent_code),
        tags,
    })
}

/// Naive sRGB -> CMYK (each 0..=1). Black maps to K=1.
fn naive_cmyk(color: u32) -> (f32, f32, f32, f32) {
    let r = ((color >> 16) & 0xff) as f32 / 255.0;
    let g = ((color >> 8) & 0xff) as f32 / 255.0;
    let b = (color & 0xff) as f32 / 255.0;
    let k = 1.0 - r.max(g).max(b);
    if k >= 1.0 {
        return (0.0, 0.0, 0.0, 1.0);
    }
    let d = 1.0 - k;
    ((1.0 - r - k) / d, (1.0 - g - k) / d, (1.0 - b - k) / d, k)
}

/// Naive CMYK -> sRGB ARGB with the given alpha byte.
fn naive_srgb(c: f32, m: f32, y: f32, k: f32, alpha: u32) -> u32 {
    let chan = |v: f32| -> u32 {
        let v = clamp_or(v, 0.0, 1.0, 0.0);
        let k = clamp_or(k, 0.0, 1.0, 0.0);
        ((1.0 - v) * (1.0 - k) * 255.0).round() as u32
    };
    ((alpha & 0xff) << 24) | (chan(c) << 16) | (chan(m) << 8) | chan(y)
}

/// Total ink coverage 0..=4 for a colour's naive CMYK.
/// A fully transparent pixel lays down no ink: its stored
/// RGB is invisible and must not report an ink load.
pub fn naive_total_ink(color: u32) -> f32 {
    if color >> 24 == 0 {
        return 0.0;
    }
    let (c, m, y, k) = naive_cmyk(color);
    c + m + y + k
}

fn valid_ink_limit(ink_limit: f32) -> bool {
    (1.0..=4.0).contains(&ink_limit)
}

/// Simulate one pixel through a CMYK soft proof: convert,
/// scale CMY down proportionally when total ink exceeds
/// `ink_limit` (1..=4; outside it the pixel is returned
/// unchanged rather than proofed at a clamped/defaulted
/// limit, proof24), convert back. Intent adjusts
/// the simulation slightly: Saturation boosts saturation
/// before conversion, Perceptual compresses towards mid-grey
/// by 5%, colorimetric intents pass through. Alpha preserved;
/// fully transparent pixels canonicalise to transparent
/// black (their stored RGB is not a colour to proof).
pub fn soft_proof_pixel(color: u32, intent: RenderingIntent, ink_limit: f32) -> u32 {
    let alpha = (color >> 24) & 0xff;
    if alpha == 0 {
        return 0;
    }
    if !valid_ink_limit(ink_limit) {
        return color;
    }
    let limit = ink_limit;
    let prepared = match intent {
        RenderingIntent::Saturation => {
            // Push each channel away from the mean by 10%.
            let (r, g, b) = (
                ((color >> 16) & 0xff) as f32,
                ((color >> 8) & 0xff) as f32,
                (color & 0xff) as f32,
            );
            let mean = (r + g + b) / 3.0;
            let push = |v: f32| (mean + (v - mean) * 1.1).clamp(0.0, 255.0).round() as u32;
            (alpha << 24) | (push(r) << 16) | (push(g) << 8) | push(b)
        }
        RenderingIntent::Perceptual => {
            let grey = 0xff80_8080;
            crate::canvas::lerp_color(color, grey, 0.05)
        }
        _ => color,
    };
    let (mut c, mut m, mut y, k) = naive_cmyk(prepared);
    let ink = c + m + y + k;
    if ink > limit {
        let cmy = c + m + y;
        if cmy > 0.0 {
            let scale = ((limit - k).max(0.0)) / cmy;
            c *= scale;
            m *= scale;
            y *= scale;
        }
    }
    naive_srgb(c, m, y, k, alpha)
}

/// Apply [`soft_proof_pixel`] to every pixel; returns how
/// many changed. Inconsistent canvases are left alone.
pub fn apply_soft_proof(canvas: &mut Canvas, intent: RenderingIntent, ink_limit: f32) -> usize {
    if !canvas_ok(canvas) || !valid_ink_limit(ink_limit) {
        return 0;
    }
    let mut changed = 0;
    for px in &mut canvas.pixels {
        let proofed = soft_proof_pixel(*px, intent, ink_limit);
        if proofed != *px {
            *px = proofed;
            changed += 1;
        }
    }
    changed
}

/// Gamut summary for a canvas under an ink limit.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GamutReport {
    pub total_pixels: u64,
    /// Pixels whose naive total ink exceeds the limit (and
    /// which are at least half opaque).
    pub out_of_gamut: u64,
    pub max_ink: f32,
    pub ink_limit: f32,
}

impl GamutReport {
    pub fn out_fraction(&self) -> f32 {
        if self.total_pixels == 0 {
            0.0
        } else {
            // Fields are pub: a forged report cannot claim
            // a fraction past 1.
            (self.out_of_gamut as f64 / self.total_pixels as f64).min(1.0) as f32
        }
    }
}

pub fn gamut_report(canvas: &Canvas, ink_limit: f32) -> GamutReport {
    let mut report = GamutReport {
        total_pixels: 0,
        out_of_gamut: 0,
        max_ink: 0.0,
        ink_limit,
    };
    if !canvas_ok(canvas) || !valid_ink_limit(ink_limit) {
        // Zeroed refusal, like an inconsistent canvas; the
        // limit reported is the one asked for, not a
        // clamped substitute (proof24).
        return report;
    }
    let limit = ink_limit;
    for &px in &canvas.pixels {
        report.total_pixels += 1;
        if (px >> 24) & 0xff < 128 {
            continue;
        }
        let ink = naive_total_ink(px);
        report.max_ink = report.max_ink.max(ink);
        if ink > limit {
            report.out_of_gamut += 1;
        }
    }
    report
}

/// A same-size mask canvas: opaque magenta where the source
/// is out of gamut, transparent elsewhere (the classic gamut
/// warning overlay). `None` for an inconsistent canvas.
pub fn gamut_warning_mask(canvas: &Canvas, ink_limit: f32) -> Option<Canvas> {
    // Full consistency, not just buffer length: Canvas::new
    // clamps dimensions, so a 10000x1 hand-built canvas
    // would otherwise yield a silently truncated 8192x1 mask.
    if !canvas_ok(canvas) || !valid_ink_limit(ink_limit) {
        return None;
    }
    let limit = ink_limit;
    let mut mask = Canvas::new(canvas.width, canvas.height, 0);
    for (dst, &src) in mask.pixels.iter_mut().zip(&canvas.pixels) {
        if (src >> 24) & 0xff >= 128 && naive_total_ink(src) > limit {
            *dst = 0xffff_00ff;
        }
    }
    Some(mask)
}

/// Composite the gamut warning over a copy of the canvas
/// (50% magenta), leaving the original untouched.
pub fn gamut_warning_overlay(canvas: &Canvas, ink_limit: f32) -> Option<Canvas> {
    let mask = gamut_warning_mask(canvas, ink_limit)?;
    let mut out = canvas.clone();
    for (dst, &m) in out.pixels.iter_mut().zip(&mask.pixels) {
        if m != 0 {
            *dst = blend_over(*dst, 0x80ff_00ff);
        }
    }
    Some(out)
}

// ----------------------------------------------------------------
// Metadata: PNG chunks, JPEG segments, EXIF
// ----------------------------------------------------------------

/// One JPEG marker segment (APPn/COM carry metadata).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JpegSegment {
    /// Marker byte after 0xFF, e.g. 0xE1 for APP1 (EXIF/XMP).
    pub marker: u8,
    /// Segment length including its 2 length bytes (0 for
    /// standalone markers like RSTn/SOI/EOI).
    pub length: u16,
}

impl JpegSegment {
    pub fn label(&self) -> String {
        match self.marker {
            0xD8 => "SOI".into(),
            0xD9 => "EOI".into(),
            0xDA => "SOS".into(),
            0xDB => "DQT".into(),
            0xC4 => "DHT".into(),
            0xFE => "COM".into(),
            0xE0..=0xEF => format!("APP{}", self.marker - 0xE0),
            0xC8 => "JPG".into(),
            0xCC => "DAC".into(),
            0xC0..=0xCF => format!("SOF{}", self.marker - 0xC0),
            other => format!("FF{other:02X}"),
        }
    }

    pub fn is_metadata(&self) -> bool {
        (0xE0..=0xEF).contains(&self.marker) || self.marker == 0xFE
    }
}

/// List JPEG segments up to SOS (scan data is not walked).
/// Bounded and checked against truncation.
pub fn list_jpeg_segments(bytes: &[u8]) -> Result<Vec<JpegSegment>, String> {
    if bytes.len() > MAX_METADATA_BYTES {
        return Err("JPEG too large to scan".into());
    }
    if bytes.len() < 2 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return Err("not a JPEG (missing SOI)".into());
    }
    let mut segments = vec![JpegSegment {
        marker: 0xD8,
        length: 0,
    }];
    let mut at = 2usize;
    loop {
        if segments.len() >= MAX_METADATA_ITEMS {
            return Err("too many JPEG segments".into());
        }
        // Markers may be preceded by fill 0xFF bytes.
        if bytes.get(at) != Some(&0xFF) {
            return Err(format!("expected JPEG marker at {at}"));
        }
        while bytes.get(at + 1) == Some(&0xFF) {
            at += 1;
        }
        let marker = *bytes.get(at + 1).ok_or("truncated JPEG marker")?;
        if marker == 0x00 || marker == 0xD8 {
            return Err(format!("unexpected JPEG marker FF{marker:02X}"));
        }
        if marker == 0xD9 {
            if at + 2 != bytes.len() {
                return Err("trailing bytes after JPEG EOI".into());
            }
            segments.push(JpegSegment { marker, length: 0 });
            return Ok(segments);
        }
        if (0xD0..=0xD7).contains(&marker) || marker == 0x01 {
            // Restart/TEM markers only occur inside scan
            // data; before SOS they are corrupt (proof24).
            return Err(format!("JPEG restart/TEM marker FF{marker:02X} before SOS"));
        }
        let hi = *bytes.get(at + 2).ok_or("truncated JPEG segment")? as u16;
        let lo = *bytes.get(at + 3).ok_or("truncated JPEG segment")? as u16;
        let length = (hi << 8) | lo;
        if length < 2 {
            return Err("JPEG segment length under 2".into());
        }
        let next = at
            .checked_add(2)
            .and_then(|v| v.checked_add(length as usize))
            .ok_or("JPEG segment overflow")?;
        if next > bytes.len() {
            return Err(format!("JPEG segment FF{marker:02X} runs past the file"));
        }
        segments.push(JpegSegment { marker, length });
        at = next;
        if marker == 0xDA {
            // Entropy data follows, but a truncated scan
            // (no EOI) is not a complete JPEG to certify
            // (proof24). Walk it honouring byte stuffing
            // (FF00) and restart markers; require at least
            // one entropy byte and a final EOI.
            let mut i = at;
            let mut entropy = 0usize;
            loop {
                let Some(&b) = bytes.get(i) else {
                    return Err("JPEG scan is truncated (no EOI)".into());
                };
                if b != 0xFF {
                    entropy += 1;
                    i += 1;
                    continue;
                }
                let Some(&m) = bytes.get(i + 1) else {
                    return Err("JPEG scan is truncated (no EOI)".into());
                };
                match m {
                    0x00 => {
                        entropy += 1;
                        i += 2;
                    }
                    0xFF => i += 1, // fill byte
                    0xD0..=0xD7 => i += 2,
                    0xD9 => {
                        if entropy == 0 {
                            return Err("JPEG scan has no entropy data".into());
                        }
                        if i + 2 != bytes.len() {
                            return Err("trailing bytes after JPEG EOI".into());
                        }
                        return Ok(segments);
                    }
                    _ => {
                        return Err(format!("unexpected JPEG marker FF{m:02X} in scan data"));
                    }
                }
            }
        }
    }
}

/// Common EXIF IFD0 fields, when present.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ExifSummary {
    pub make: Option<String>,
    pub model: Option<String>,
    pub software: Option<String>,
    pub datetime: Option<String>,
    pub orientation: Option<u16>,
    pub x_resolution: Option<f32>,
    pub y_resolution: Option<f32>,
    /// Total IFD0 entries seen (including unrecognised tags).
    pub entry_count: usize,
    pub little_endian: bool,
}

/// `YYYY:MM:DD HH:MM:SS` with in-range fields.
fn valid_exif_datetime(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 19
        || b[4] != b':'
        || b[7] != b':'
        || b[10] != b' '
        || b[13] != b':'
        || b[16] != b':'
    {
        return false;
    }
    let num = |at: usize| -> Option<u32> {
        let (hi, lo) = (b[at], b[at + 1]);
        if hi.is_ascii_digit() && lo.is_ascii_digit() {
            Some((hi - b'0') as u32 * 10 + (lo - b'0') as u32)
        } else {
            None
        }
    };
    let year = std::str::from_utf8(&b[..4])
        .ok()
        .and_then(|s| s.parse::<u32>().ok());
    match (year, num(5), num(8), num(11), num(14), num(17)) {
        (Some(year), Some(mo), Some(d), Some(h), Some(mi), Some(sec)) => {
            // A real calendar date (proof24): February 31
            // and year zero never happened. The all-zero
            // "unknown" spelling is handled by the caller.
            let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
            let days_in_month = match mo {
                1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
                4 | 6 | 9 | 11 => 30,
                2 if leap => 29,
                2 => 28,
                _ => 0,
            };
            year >= 1
                && (1..=12).contains(&mo)
                && d >= 1
                && d <= days_in_month
                && h <= 23
                && mi <= 59
                && sec <= 60
        }
        _ => false,
    }
}

/// Parse an EXIF TIFF block (the bytes after `Exif\0\0` in a
/// JPEG APP1, or a raw TIFF header). IFD0 only; every offset
/// and count is checked against the buffer.
pub fn parse_exif_tiff(bytes: &[u8]) -> Result<ExifSummary, String> {
    if bytes.len() > MAX_METADATA_BYTES {
        return Err("EXIF block too large".into());
    }
    if bytes.len() < 8 {
        return Err("EXIF block shorter than a TIFF header".into());
    }
    let little = match &bytes[..2] {
        b"II" => true,
        b"MM" => false,
        _ => return Err("bad TIFF byte-order mark".into()),
    };
    let u16_at = |at: usize| -> Option<u16> {
        let b = bytes.get(at..at.checked_add(2)?)?;
        Some(if little {
            u16::from_le_bytes([b[0], b[1]])
        } else {
            u16::from_be_bytes([b[0], b[1]])
        })
    };
    let u32_at = |at: usize| -> Option<u32> {
        let b = bytes.get(at..at.checked_add(4)?)?;
        Some(if little {
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        } else {
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        })
    };
    if u16_at(2) != Some(42) {
        return Err("bad TIFF magic (expected 42)".into());
    }
    let ifd0 = u32_at(4).ok_or("truncated TIFF header")? as usize;
    let count = u16_at(ifd0).ok_or("IFD0 offset out of range")? as usize;
    if count > MAX_EXIF_ENTRIES {
        return Err(format!("EXIF entry count {count} over cap"));
    }
    let entries_end = ifd0
        .checked_add(2)
        .and_then(|v| v.checked_add(count.checked_mul(12)?))
        .ok_or("EXIF IFD overflow")?;
    if entries_end > bytes.len() {
        return Err("EXIF IFD runs past the block".into());
    }
    // The next-IFD offset word must also be present and,
    // when nonzero, point inside the block (a cycle back
    // to IFD0 is a classic hostile TIFF).
    let next_ifd = u32_at(entries_end).ok_or("EXIF IFD missing next-offset word")? as usize;
    if next_ifd != 0 && (next_ifd >= bytes.len() || next_ifd == ifd0) {
        return Err("EXIF next-IFD offset out of range".into());
    }

    // Value bytes for an entry: inline when they fit in the
    // 4-byte field, else at the pointed-to offset.
    let type_size = |t: u16| -> Option<usize> {
        match t {
            1 | 2 | 6 | 7 => Some(1),
            3 | 8 => Some(2),
            4 | 9 | 11 => Some(4),
            5 | 10 | 12 => Some(8),
            _ => None,
        }
    };
    let value_bytes = |entry_at: usize| -> Option<&[u8]> {
        let ty = u16_at(entry_at + 2)?;
        let n = u32_at(entry_at + 4)? as usize;
        let total = type_size(ty)?.checked_mul(n)?;
        if total <= 4 {
            bytes.get(entry_at + 8..entry_at + 8 + total)
        } else {
            let offset = u32_at(entry_at + 8)? as usize;
            bytes.get(offset..offset.checked_add(total)?)
        }
    };
    let ascii = |entry_at: usize| -> Option<String> {
        let raw = value_bytes(entry_at)?;
        let text: String = raw
            .iter()
            .take_while(|&&b| b != 0)
            .take(MAX_METADATA_STRING_CHARS)
            .map(|&b| {
                if (0x20..=0x7e).contains(&b) {
                    b as char
                } else {
                    '?'
                }
            })
            .collect();
        let trimmed = text.trim().to_string();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        }
    };
    let rational = |entry_at: usize| -> Option<f32> {
        let raw = value_bytes(entry_at)?;
        if raw.len() < 8 {
            return None;
        }
        let read = |b: &[u8]| -> u32 {
            if little {
                u32::from_le_bytes([b[0], b[1], b[2], b[3]])
            } else {
                u32::from_be_bytes([b[0], b[1], b[2], b[3]])
            }
        };
        let (num, den) = (read(&raw[..4]), read(&raw[4..8]));
        if den == 0 {
            None
        } else {
            Some(num as f32 / den as f32)
        }
    };

    let mut summary = ExifSummary {
        entry_count: count,
        little_endian: little,
        ..ExifSummary::default()
    };
    let mut seen_known: Vec<u16> = Vec::new();
    for i in 0..count {
        let at = ifd0 + 2 + i * 12;
        let tag = match u16_at(at) {
            Some(t) => t,
            None => continue,
        };
        // Known tags have fixed types; a Make stored as
        // SHORTs or an Orientation as ASCII is corrupt, and
        // a duplicate known tag must not silently overwrite
        // (or erase) the first value.
        let want_type = match tag {
            0x010F | 0x0110 | 0x0131 | 0x0132 => Some(2u16), // ASCII
            0x0112 => Some(3),                               // SHORT
            0x011A | 0x011B => Some(5),                      // RATIONAL
            _ => None,
        };
        if let Some(want) = want_type {
            if seen_known.contains(&tag) {
                return Err(format!("duplicate EXIF tag {tag:#06x}"));
            }
            seen_known.push(tag);
            if u16_at(at + 2) != Some(want) {
                return Err(format!("EXIF tag {tag:#06x} has the wrong type"));
            }
            // Counts and termination are part of the
            // value (proof round 11): orientation/rational
            // count != 1 was first-wins or absent-looking,
            // a zero denominator read as absent, and ASCII
            // junk after an embedded NUL was discarded.
            let count = u32_at(at + 4).ok_or("truncated EXIF entry")?;
            let raw = value_bytes(at).ok_or("EXIF value runs past the block")?;
            match want {
                2 => {
                    if count == 0 || raw.len() > MAX_METADATA_STRING_CHARS + 1 {
                        return Err(format!("EXIF tag {tag:#06x} ASCII count is invalid"));
                    }
                    if let Some(nul) = raw.iter().position(|&b| b == 0) {
                        if raw[nul + 1..].iter().any(|&b| b != 0) {
                            return Err(format!(
                                "EXIF tag {tag:#06x} has junk after its NUL terminator"
                            ));
                        }
                    }
                }
                3 | 5 => {
                    if count != 1 {
                        return Err(format!("EXIF tag {tag:#06x} count is not 1"));
                    }
                    if want == 5 {
                        let read = |b: &[u8]| {
                            if little {
                                u32::from_le_bytes([b[0], b[1], b[2], b[3]])
                            } else {
                                u32::from_be_bytes([b[0], b[1], b[2], b[3]])
                            }
                        };
                        let (num, den) = (read(&raw[..4]), read(&raw[4..8]));
                        if den == 0 {
                            return Err(format!("EXIF tag {tag:#06x} denominator is zero"));
                        }
                        if num == 0 {
                            return Err(format!(
                                "EXIF tag {tag:#06x} resolution numerator is zero"
                            ));
                        }
                    }
                }
                _ => {}
            }
        }
        match tag {
            0x010F => summary.make = ascii(at),
            0x0110 => summary.model = ascii(at),
            0x0112 => {
                summary.orientation = value_bytes(at).and_then(|raw| {
                    if raw.len() >= 2 {
                        let v = if little {
                            u16::from_le_bytes([raw[0], raw[1]])
                        } else {
                            u16::from_be_bytes([raw[0], raw[1]])
                        };
                        // Orientation is 1..=8; anything else
                        // is not a rotation we can report.
                        (1..=8).contains(&v).then_some(v)
                    } else {
                        None
                    }
                })
            }
            0x011A => summary.x_resolution = rational(at),
            0x011B => summary.y_resolution = rational(at),
            0x0131 => summary.software = ascii(at),
            0x0132 => {
                // A DateTime that is not a date is corrupt,
                // not a string to report verbatim; the
                // all-zero spelling is the honest "unknown"
                // and reads as absent (proof round 11).
                summary.datetime = match ascii(at) {
                    None => None,
                    Some(s) if s == "0000:00:00 00:00:00" => None,
                    Some(s) if valid_exif_datetime(&s) => Some(s),
                    Some(_) => return Err("EXIF DateTime is not a valid date".into()),
                };
            }
            _ => {}
        }
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_icc() -> Vec<u8> {
        let mut b = vec![0u8; 132 + 12 + 16];
        let size = b.len() as u32;
        b[0..4].copy_from_slice(&size.to_be_bytes());
        b[8..12].copy_from_slice(&0x0430_0000u32.to_be_bytes()); // v4.3
        b[12..16].copy_from_slice(b"mntr");
        b[16..20].copy_from_slice(b"RGB ");
        b[20..24].copy_from_slice(b"XYZ ");
        b[36..40].copy_from_slice(b"acsp");
        b[64..68].copy_from_slice(&1u32.to_be_bytes()); // relative
        b[80..84].copy_from_slice(b"CRAB");
        b[128..132].copy_from_slice(&1u32.to_be_bytes());
        b[132..136].copy_from_slice(b"desc");
        b[136..140].copy_from_slice(&144u32.to_be_bytes());
        b[140..144].copy_from_slice(&16u32.to_be_bytes());
        b
    }

    #[test]
    fn icc_summary_parses() {
        let icc = parse_icc(&fake_icc()).unwrap();
        assert_eq!(icc.version_major, 4);
        assert_eq!(icc.version_minor, 3);
        assert!(icc.is_rgb_display());
        assert_eq!(
            icc.rendering_intent,
            Some(RenderingIntent::RelativeColorimetric)
        );
        assert!(icc.has_tag("desc"));
        assert_eq!(icc.creator, "CRAB");
    }

    #[test]
    fn icc_refusals() {
        assert!(parse_icc(&[]).is_err());
        assert!(parse_icc(&[0u8; 200]).is_err()); // no acsp
        let mut bad = fake_icc();
        bad[128..132].copy_from_slice(&9999u32.to_be_bytes());
        assert!(parse_icc(&bad).is_err());
        let mut bad2 = fake_icc();
        bad2[136..140].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(parse_icc(&bad2).is_err());
        // Header-only profile (no tag table) is refused:
        // declared size no longer matches / no tag count.
        let mut head = fake_icc();
        head.truncate(128);
        assert!(parse_icc(&head).is_err());
    }

    #[test]
    fn intent_labels_round_trip() {
        for intent in [
            RenderingIntent::Perceptual,
            RenderingIntent::RelativeColorimetric,
            RenderingIntent::Saturation,
            RenderingIntent::AbsoluteColorimetric,
        ] {
            assert_eq!(RenderingIntent::from_label(intent.label()), Some(intent));
            assert_eq!(RenderingIntent::from_code(intent.code()), Some(intent));
        }
        assert_eq!(RenderingIntent::from_code(9), None);
        assert_eq!(RenderingIntent::from_label("vivid"), None);
    }

    #[test]
    fn cmyk_round_trip_and_ink() {
        assert_eq!(naive_cmyk(0xff00_0000), (0.0, 0.0, 0.0, 1.0));
        assert_eq!(naive_cmyk(0xffff_ffff), (0.0, 0.0, 0.0, 0.0));
        let (c, m, y, k) = naive_cmyk(0xffff_0000); // red
        assert_eq!((c, k), (0.0, 0.0));
        assert!((m - 1.0).abs() < 0.01 && (y - 1.0).abs() < 0.01);
        assert_eq!(naive_srgb(c, m, y, k, 0xff), 0xffff_0000);
        assert!((naive_total_ink(0xffff_0000) - 2.0).abs() < 0.01);
        assert_eq!(naive_total_ink(0xffff_ffff), 0.0);
    }

    #[test]
    fn soft_proof_limits_ink_and_preserves_alpha() {
        // Pure blue-ish saturated colour: high ink.
        let saturated = 0xff00_00ff;
        let proofed = soft_proof_pixel(saturated, RenderingIntent::RelativeColorimetric, 1.0);
        assert!(
            naive_total_ink(proofed) <= 1.05,
            "{}",
            naive_total_ink(proofed)
        );
        assert_eq!(proofed >> 24, 0xff);
        // Fully transparent canonicalises (proof round 8):
        // stored RGB is not a colour to proof.
        assert_eq!(
            soft_proof_pixel(0x0012_3456, RenderingIntent::Perceptual, 2.0),
            0
        );
        // Generous limit: colorimetric proof is identity-ish.
        assert_eq!(
            soft_proof_pixel(0xff80_4020, RenderingIntent::AbsoluteColorimetric, 4.0),
            0xff80_4020
        );
    }

    #[test]
    fn gamut_report_and_mask() {
        let mut c = Canvas::new(4, 1, 0xffff_ffff);
        c.pixels[0] = 0xffff_0000; // ink 2
        c.pixels[1] = 0xff00_00ff; // ink 2
        c.pixels[2] = 0x00ff_0000; // transparent: ignored
        let report = gamut_report(&c, 1.5);
        assert_eq!(report.total_pixels, 4);
        assert_eq!(report.out_of_gamut, 2);
        assert_eq!(report.out_fraction(), 0.5);
        let mask = gamut_warning_mask(&c, 1.5).unwrap();
        assert_eq!(mask.pixels[0], 0xffff_00ff);
        assert_eq!(mask.pixels[3], 0);
        let overlay = gamut_warning_overlay(&c, 1.5).unwrap();
        assert_ne!(overlay.pixels[0], c.pixels[0]);
        assert_eq!(overlay.pixels[3], c.pixels[3]);

        let mut broken = Canvas::new(4, 4, 0);
        broken.pixels.clear();
        assert_eq!(gamut_report(&broken, 3.0).total_pixels, 0);
        assert!(gamut_warning_mask(&broken, 3.0).is_none());
        assert_eq!(
            apply_soft_proof(&mut broken, RenderingIntent::Perceptual, 3.0),
            0
        );
    }

    #[test]
    fn jpeg_segments_listed_until_sos() {
        let mut b = vec![0xFF, 0xD8]; // SOI
        b.extend([0xFF, 0xE0, 0, 16]); // APP0 len 16
        b.extend([0u8; 14]);
        b.extend([0xFF, 0xE1, 0, 8]); // APP1 len 8
        b.extend([0u8; 6]);
        b.extend([0xFF, 0xDA, 0, 12]); // SOS
        b.extend([0u8; 10]);
        b.extend([0x11, 0x22, 0xFF, 0xD9]); // scan data + EOI (unwalked)
        let segs = list_jpeg_segments(&b).unwrap();
        let labels: Vec<String> = segs.iter().map(|s| s.label()).collect();
        assert_eq!(labels, ["SOI", "APP0", "APP1", "SOS"]);
        assert!(segs[1].is_metadata() && segs[2].is_metadata());
        assert!(!segs[3].is_metadata());

        assert!(list_jpeg_segments(b"\x89PNG").is_err());
        assert!(list_jpeg_segments(&[0xFF, 0xD8, 0xFF, 0xE0, 0xFF, 0xFF]).is_err());
        assert!(list_jpeg_segments(&[0xFF, 0xD8, 0x00]).is_err());
    }

    fn fake_exif() -> Vec<u8> {
        // Little-endian TIFF, IFD0 with Make (offset), Model
        // (inline-ish offset), Orientation (inline short),
        // XResolution (rational at offset).
        let mut b = Vec::new();
        b.extend(b"II");
        b.extend(42u16.to_le_bytes());
        b.extend(8u32.to_le_bytes()); // IFD0 at 8
                                      // Entries: count, then 4 entries, then next-IFD 0.
        let entries_at = 8;
        let data_at = entries_at + 2 + 4 * 12 + 4;
        let make = b"Crabby\0";
        let model = b"PaintCam 9\0";
        let make_off = data_at;
        let model_off = make_off + make.len();
        let xres_off = model_off + model.len();
        b.extend(4u16.to_le_bytes());
        let entry = |b: &mut Vec<u8>, tag: u16, ty: u16, count: u32, value: [u8; 4]| {
            b.extend(tag.to_le_bytes());
            b.extend(ty.to_le_bytes());
            b.extend(count.to_le_bytes());
            b.extend(value);
        };
        entry(
            &mut b,
            0x010F,
            2,
            make.len() as u32,
            (make_off as u32).to_le_bytes(),
        );
        entry(
            &mut b,
            0x0110,
            2,
            model.len() as u32,
            (model_off as u32).to_le_bytes(),
        );
        let mut orient = [0u8; 4];
        orient[..2].copy_from_slice(&6u16.to_le_bytes());
        entry(&mut b, 0x0112, 3, 1, orient);
        entry(&mut b, 0x011A, 5, 1, (xres_off as u32).to_le_bytes());
        b.extend(0u32.to_le_bytes()); // next IFD
        b.extend(make);
        b.extend(model);
        b.extend(300u32.to_le_bytes());
        b.extend(1u32.to_le_bytes());
        b
    }

    #[test]
    fn exif_summary_parses() {
        let exif = parse_exif_tiff(&fake_exif()).unwrap();
        assert!(exif.little_endian);
        assert_eq!(exif.entry_count, 4);
        assert_eq!(exif.make.as_deref(), Some("Crabby"));
        assert_eq!(exif.model.as_deref(), Some("PaintCam 9"));
        assert_eq!(exif.orientation, Some(6));
        assert_eq!(exif.x_resolution, Some(300.0));
        assert_eq!(exif.datetime, None);
    }

    #[test]
    fn exif_refusals() {
        assert!(parse_exif_tiff(&[]).is_err());
        assert!(parse_exif_tiff(b"ZZ\x2a\0\0\0\0\0").is_err());
        let mut bad = fake_exif();
        bad[2] = 43; // magic
        assert!(parse_exif_tiff(&bad).is_err());
        let mut bad2 = fake_exif();
        bad2[4..8].copy_from_slice(&u32::MAX.to_le_bytes()); // IFD offset
        assert!(parse_exif_tiff(&bad2).is_err());
        let mut truncated = fake_exif();
        truncated.truncate(20);
        assert!(parse_exif_tiff(&truncated).is_err());
    }
}
