//! Hostile-input / false-ready audit depth for the image
//! viewer (chunk-4).
//!
//! The decoders in [`crate::formats`], [`crate::tiff`],
//! [`crate::anim`], [`crate::exif`], [`crate::metadata`] and
//! [`crate::color`] are tolerant readers: they extract what
//! they can and name what they cannot. Tolerance has a shadow
//! side — a file can be *accepted* while being truncated,
//! internally inconsistent, or carrying metadata the UI then
//! reports as fact ("GPS: 999.0, 0.0", "sRGB, shown as-is" for
//! a wide-gamut profile, a "stripped" JPEG still carrying an
//! appended EXIF block). This module is the strict counterpart:
//!
//! - [`audit_image`] and the per-format `audit_*` functions do
//!   structural validation only — container walks, CRCs,
//!   declared-size vs actual-size, offset/cycle checks,
//!   dimension-vs-body plausibility — and return named
//!   [`Finding`]s. They never decode pixels and never allocate
//!   proportionally to a forged header field, so auditing a
//!   hostile file is cheap and bounded.
//! - [`Rng`], [`mutate`], [`seed_corpus`], [`corpus_sweep`],
//!   [`truncation_sweep`] and [`byte_mutation_sweep`] are the
//!   corpus harness: deterministic seeded mutations of small
//!   *valid* seeds, fed through every untrusted-bytes entry
//!   point, with invariant checks on whatever comes back
//!   (decoded geometry matches its pixel buffer, metadata
//!   fields stay capped, a stripped file re-strips clean).
//!   A panic anywhere fails the calling test; an
//!   `invariant_violations` entry means a parser returned
//!   something self-contradictory instead of an error.
//!
//! Honest limits: the audit is structural, not a decoder. A
//! clean audit does not prove the entropy-coded data decodes
//! (JPEG scan data, PNG IDAT inflate, GIF LZW payloads are
//! walked for framing, not decoded), and a finding does not
//! prove a tolerant decoder will reject the file — several
//! findings (trailing bytes, duplicate tags) are things real
//! writers produce and the viewer deliberately tolerates.
//! Severity says which is which: `Error` = the file contradicts
//! itself or the format; `Warning` = tolerated oddity worth
//! knowing about; `Info` = metadata presence a privacy UI may
//! want to surface.

use std::collections::HashSet;
use std::ops::Range;

/// Cap on findings per audit: a hostile file with a million
/// tiny broken chunks must not produce a million findings.
pub const MAX_FINDINGS: usize = 128;
/// Pixel ceiling used by the audit's plausibility checks,
/// matching the still decoders' spirit (100 Mpx).
pub const AUDIT_MAX_PIXELS: u64 = 100_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Warning,
    Error,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Error => "error",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub severity: Severity,
    /// Stable machine-readable code, e.g. `"png-crc-mismatch"`.
    pub code: &'static str,
    pub message: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuditReport {
    pub format: &'static str,
    pub findings: Vec<Finding>,
    /// Findings dropped past [`MAX_FINDINGS`], by severity
    /// relevance: a cap that silently swallows the errors
    /// generated after 128 info findings reported a frameless
    /// JPEG as "0 error(s)".
    pub suppressed: usize,
    pub suppressed_errors: usize,
    /// Suppressed warnings, likewise: warning_count
    /// stopped at the findings cap while errors counted
    /// past it.
    pub suppressed_warnings: usize,
}

impl AuditReport {
    pub fn new(format: &'static str) -> Self {
        AuditReport {
            format,
            findings: Vec::new(),
            suppressed: 0,
            suppressed_errors: 0,
            suppressed_warnings: 0,
        }
    }

    fn push(&mut self, severity: Severity, code: &'static str, message: String) {
        // Messages interpolate file-controlled text (chunk
        // types, TUPLTYPEs, decoder errors): a chunk type
        // carrying ESC injected terminal escapes into every
        // panel/log that printed the finding.
        let message: String = message
            .chars()
            .filter(|c| {
                !c.is_control()
                    && !matches!(
                        c,
                        '\u{61C}' | '\u{200b}' | '\u{2060}' | '\u{00ad}' | '\u{200E}' | '\u{200F}' | '\u{2028}' | '\u{2029}'
                            | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
                    )
            })
            .take(512)
            .collect();
        if self.findings.len() < MAX_FINDINGS {
            self.findings.push(Finding {
                severity,
                code,
                message,
            });
        } else {
            // Saturating like the readers: forged counters
            // at usize::MAX panicked in debug and wrapped
            // to a clean report in release.
            self.suppressed = self.suppressed.saturating_add(1);
            if severity == Severity::Error {
                self.suppressed_errors = self.suppressed_errors.saturating_add(1);
            }
            if severity == Severity::Warning {
                self.suppressed_warnings = self.suppressed_warnings.saturating_add(1);
            }
        }
    }

    pub fn error(&mut self, code: &'static str, message: impl Into<String>) {
        self.push(Severity::Error, code, message.into());
    }

    pub fn warning(&mut self, code: &'static str, message: impl Into<String>) {
        self.push(Severity::Warning, code, message.into());
    }

    pub fn info(&mut self, code: &'static str, message: impl Into<String>) {
        self.push(Severity::Info, code, message.into());
    }

    pub fn is_clean(&self) -> bool {
        // Forged counters must agree: suppressed errors
        // with suppressed == 0 read as clean while
        // has_errors said otherwise.
        self.findings.is_empty()
            && self.suppressed == 0
            && self.suppressed_errors == 0
            && self.suppressed_warnings == 0
    }

    pub fn has_errors(&self) -> bool {
        self.suppressed_errors > 0 || self.findings.iter().any(|f| f.severity == Severity::Error)
    }

    pub fn error_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == Severity::Error)
            .count()
            .saturating_add(self.suppressed_errors)
    }

    pub fn warning_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == Severity::Warning)
            .count()
            .saturating_add(self.suppressed_warnings)
    }

    pub fn codes(&self) -> Vec<&'static str> {
        self.findings.iter().map(|f| f.code).collect()
    }

    pub fn has_code(&self, code: &str) -> bool {
        self.findings.iter().any(|f| f.code == code)
    }

    /// One-line summary for info panels / agent reports. Says
    /// "no structural findings", never "valid": see module docs.
    pub fn summary(&self) -> String {
        // A forged format string must not inject controls
        // into the panel/agent summary.
        let format: String = self
            .format
            .chars()
            .filter(|c| {
                !c.is_control()
                    && !matches!(
                        c,
                        '\u{61C}' | '\u{200b}' | '\u{2060}' | '\u{00ad}' | '\u{200E}' | '\u{200F}' | '\u{2028}' | '\u{2029}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
                    )
            })
            .take(128)
            .collect();
        let format = if format.trim().is_empty() {
            "Image".to_string()
        } else {
            format
        };
        if self.is_clean() {
            format!("{format}: no structural findings")
        } else {
            let stored_errors = self
                .findings
                .iter()
                .filter(|f| f.severity == Severity::Error)
                .count();
            let stored_warnings = self
                .findings
                .iter()
                .filter(|f| f.severity == Severity::Warning)
                .count();
            let suppressed = self
                .suppressed
                .max(self.suppressed_errors)
                .max(self.suppressed_warnings);
            let extra = if suppressed > 0 {
                format!(" (+{suppressed} suppressed past the findings cap)")
            } else {
                String::new()
            };
            format!(
                "{format}: {} error(s), {} warning(s), {} info{}",
                self.error_count(),
                self.warning_count(),
                self.findings.len() - stored_errors - stored_warnings,
                extra
            )
        }
    }
}

// ------------------------------------------------------- checked math

/// Checked pixel-buffer byte size: `w*h*channels*bytes_per`
/// with every multiplication checked and a hard cap. `None`
/// on zero dimensions, overflow, or exceeding `max_bytes`.
/// This is the arithmetic every decoder preflight should do
/// before `Vec::with_capacity` on attacker-declared geometry.
pub fn checked_pixel_bytes(
    width: u64,
    height: u64,
    channels: u64,
    bytes_per_sample: u64,
    max_bytes: u64,
) -> Option<u64> {
    if width == 0 || height == 0 || channels == 0 || bytes_per_sample == 0 {
        return None;
    }
    let bytes = width
        .checked_mul(height)?
        .checked_mul(channels)?
        .checked_mul(bytes_per_sample)?;
    (bytes <= max_bytes).then_some(bytes)
}

/// Checked row stride in bytes for `width` pixels of
/// `bits_per_pixel`, padded up to `align` bytes (BMP/ICO rows
/// pad to 4). `None` on overflow or a non-power-of-two align.
pub fn checked_stride(width: u64, bits_per_pixel: u64, align: u64) -> Option<u64> {
    if width == 0 || bits_per_pixel == 0 || !align.is_power_of_two() {
        return None;
    }
    let bits = width.checked_mul(bits_per_pixel)?;
    let bytes = bits.checked_add(7)? / 8;
    bytes.checked_add(align - 1).map(|v| v & !(align - 1))
}

/// True when `offset..offset+len` lies inside a buffer of
/// `total` bytes, without overflow.
pub fn range_within(offset: u64, len: u64, total: u64) -> bool {
    offset.checked_add(len).is_some_and(|end| end <= total)
}

fn be_u16(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*data.get(at)?, *data.get(at + 1)?]))
}

fn be_u32(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

fn le_u16(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*data.get(at)?, *data.get(at + 1)?]))
}

fn le_u32(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

/// CRC-32 (PNG polynomial), bitwise. Audit inputs are walked
/// chunk by chunk; the bitwise loop is fast enough for the
/// bounded files the viewer opens and keeps this module
/// dependency-free like the rest of the crate.
pub fn crc32(kind_and_data: &[u8]) -> u32 {
    // Table-driven: the bitwise form made auditing a large
    // IDAT (or a strip/embed CRC pass over one) ~8x the work
    // of the walk itself, a cheap CPU-amplification shape.
    const TABLE: [u32; 256] = {
        let mut table = [0u32; 256];
        let mut i = 0;
        while i < 256 {
            let mut crc = i as u32;
            let mut k = 0;
            while k < 8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
                k += 1;
            }
            table[i] = crc;
            i += 1;
        }
        table
    };
    let mut crc = 0xffff_ffffu32;
    for &byte in kind_and_data {
        crc = TABLE[((crc ^ byte as u32) & 0xff) as usize] ^ (crc >> 8);
    }
    !crc
}

fn check_pixel_claim(report: &mut AuditReport, what: &str, w: u64, h: u64) {
    if w == 0 || h == 0 {
        report.error(
            "zero-dimension",
            format!("{what} declares a zero dimension ({w}x{h})"),
        );
    } else if w.checked_mul(h).is_none_or(|n| n > AUDIT_MAX_PIXELS) {
        report.error(
            "pixel-claim-over-cap",
            format!("{what} claims {w}x{h}, over the {AUDIT_MAX_PIXELS}-pixel audit cap"),
        );
    }
}

// ------------------------------------------------------------- dispatch

/// Audit any supported container by magic bytes. Unknown data
/// gets an `unknown-format` error finding rather than a clean
/// report — absence of evidence is not evidence of validity.
pub fn audit_image(data: &[u8]) -> AuditReport {
    if data.starts_with(&[0xFF, 0xD8]) {
        audit_jpeg(data)
    } else if data.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]) {
        audit_png(data)
    } else if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        audit_webp(data)
    } else if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        audit_gif(data)
    } else if data.starts_with(b"BM") {
        audit_bmp(data)
    } else if crate::tiff::is_tiff(data) {
        audit_tiff(data)
    } else if crate::formats::is_qoi(data) {
        audit_qoi(data)
    } else if crate::formats::is_ico(data) {
        audit_ico(data)
    } else if crate::formats::is_pam(data) {
        audit_pam(data)
    } else if crate::formats::is_pfm(data) {
        audit_pfm(data)
    } else if crate::formats::is_farbfeld(data) {
        audit_farbfeld(data)
    } else if crate::formats::is_pcx(data) {
        audit_pcx(data)
    } else if data.len() >= 3
        && data[0] == b'P'
        && matches!(data[1], b'1'..=b'6')
        && data[2].is_ascii_whitespace()
    {
        audit_pnm(data)
    } else if crate::exif::is_svg(data) {
        audit_svg(data)
    } else if crate::formats::is_tga(data) {
        audit_tga(data)
    } else if data.starts_with(b"<?xpacket") || data.starts_with(b"<x:xmpmeta") {
        audit_xmp_packet(&String::from_utf8_lossy(
            &data[..data.len().min(crate::metadata::MAX_XMP_BYTES)],
        ))
    } else if data.first() == Some(&0x1C) {
        audit_iptc_stream(data)
    } else {
        let mut report = AuditReport::new("unknown");
        report.error(
            "unknown-format",
            "no supported image signature; structural audit not possible",
        );
        report
    }
}

/// Netpbm P1-P6 audit: header tokens (comments allowed),
/// maxval range, exact raster/sample count, sample range
/// and PBM pad bits. These decode in the viewer (PBM via
/// the own decoder) but audited as "unknown-format": a
/// clean photo got an error verdict and a hostile one no
/// structural verdict at all.
pub fn audit_pnm(data: &[u8]) -> AuditReport {
    let kind = data.get(1).copied().unwrap_or(0);
    let format = match kind {
        b'1' | b'4' => "PBM",
        b'2' | b'5' => "PGM",
        _ => "PPM",
    };
    let mut report = AuditReport::new(format);
    if data.len() < 3 || data[0] != b'P' || !matches!(kind, b'1'..=b'6') {
        report.error("pnm-bad-magic", "missing P1-P6 magic");
        return report;
    }
    let mut pos = 2usize;
    let next_token = |pos: &mut usize| -> Option<u64> {
        loop {
            while *pos < data.len() && data[*pos].is_ascii_whitespace() {
                *pos += 1;
            }
            if *pos < data.len() && data[*pos] == b'#' {
                while *pos < data.len() && data[*pos] != b'\n' {
                    *pos += 1;
                }
            } else {
                break;
            }
        }
        let start = *pos;
        while *pos < data.len() && data[*pos].is_ascii_digit() {
            *pos += 1;
        }
        if start == *pos || *pos - start > 10 {
            return None;
        }
        std::str::from_utf8(&data[start..*pos]).ok()?.parse().ok()
    };
    let (Some(w), Some(h)) = (next_token(&mut pos), next_token(&mut pos)) else {
        report.error("pnm-bad-header", "width/height tokens missing or invalid");
        return report;
    };
    check_pixel_claim(&mut report, format, w, h);
    if w == 0 || h == 0 {
        return report;
    }
    let maxval = if matches!(kind, b'1' | b'4') {
        1
    } else {
        let Some(maxval) = next_token(&mut pos) else {
            report.error("pnm-bad-header", "maxval token missing or invalid");
            return report;
        };
        if maxval == 0 || maxval > 65535 {
            report.error("pnm-bad-maxval", format!("maxval {maxval}"));
            return report;
        }
        maxval
    };
    if report.has_errors() {
        return report;
    }
    let channels: u64 = if matches!(kind, b'3' | b'6') { 3 } else { 1 };
    let samples = w * h * channels;
    match kind {
        b'1' | b'4' => {
            if let Err(e) = crate::formats::decode_pbm(data) {
                report.error("pbm-decoder-rejects", e);
            }
        }
        b'5' | b'6' => {
            // Exactly one whitespace separator: a CRLF pair
            // shifts every sample in the render decoder.
            if pos >= data.len() || !data[pos].is_ascii_whitespace() {
                report.error("pnm-missing-separator", "no whitespace before raster");
                return report;
            }
            if data[pos] == b'\r' && data.get(pos + 1) == Some(&b'\n') {
                report.error("pnm-crlf-separator", "CRLF raster separator shifts samples");
                return report;
            }
            let raster = &data[pos + 1..];
            let bytes_per: u64 = if maxval > 255 { 2 } else { 1 };
            if raster.len() as u64 != samples * bytes_per {
                report.error(
                    "pnm-raster-length",
                    format!("{} raster byte(s) for {samples} sample(s)", raster.len()),
                );
                return report;
            }
            let over = if bytes_per == 1 {
                raster.iter().any(|&v| v as u64 > maxval)
            } else {
                raster
                    .chunks_exact(2)
                    .any(|c| u16::from_be_bytes([c[0], c[1]]) as u64 > maxval)
            };
            if over {
                report.error("pnm-sample-over-maxval", "sample exceeds maxval");
            }
        }
        _ => {
            // Plain P2/P3: exact sample count, digits only,
            // each within maxval; trailing tokens are
            // appended payload, not samples.
            let mut count: u64 = 0;
            loop {
                while pos < data.len() && data[pos].is_ascii_whitespace() {
                    pos += 1;
                }
                if pos < data.len() && data[pos] == b'#' {
                    while pos < data.len() && data[pos] != b'\n' {
                        pos += 1;
                    }
                    continue;
                }
                if pos >= data.len() {
                    break;
                }
                let start = pos;
                while pos < data.len() && !data[pos].is_ascii_whitespace() && data[pos] != b'#' {
                    pos += 1;
                }
                let token = &data[start..pos];
                let value = if token.len() <= 10 && token.iter().all(|b| b.is_ascii_digit()) {
                    std::str::from_utf8(token)
                        .ok()
                        .and_then(|t| t.parse::<u64>().ok())
                } else {
                    None
                };
                match value {
                    Some(v) if v <= maxval => count += 1,
                    Some(_) => {
                        report.error("pnm-sample-over-maxval", "sample exceeds maxval");
                        return report;
                    }
                    None => {
                        report.error("pnm-bad-sample", "sample token is not a number");
                        return report;
                    }
                }
                if count > samples {
                    report.error("pnm-trailing-samples", "more samples than geometry");
                    return report;
                }
            }
            if count != samples {
                report.error(
                    "pnm-sample-count",
                    format!("{count} of {samples} sample(s) present"),
                );
            }
        }
    }
    report
}

/// SVG audit: the static-image profile only. Script,
/// event handlers, foreignObject, entities/external DTD
/// and non-local references are active/external content
/// an image audit must name, however the rasterizer
/// skips them. Valid SVG previously audited as
/// "unknown-format".
pub fn audit_svg(data: &[u8]) -> AuditReport {
    let mut report = AuditReport::new("SVG");
    if data.len() > 1024 * 1024 {
        report.error("svg-over-cap", "past the 1 MiB SVG decoder cap");
        return report;
    }
    let text = String::from_utf8_lossy(data).to_ascii_lowercase();
    if text.contains("<!entity") {
        report.error("svg-entity", "active content: ENTITY declaration");
    }
    // Element local names: a namespace prefix
    // (<s:script>) is the same active element the
    // needle search for "<script" missed. SMIL
    // animate/set retargeting href to a non-local
    // value is a reference like any href.
    {
        let bytes = text.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] != b'<' {
                i += 1;
                continue;
            }
            let mut j = i + 1;
            if j < bytes.len() && bytes[j] == b'/' {
                j += 1;
            }
            let name_start = j;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b':' | b'-' | b'_'))
            {
                j += 1;
            }
            let name = &text[name_start..j];
            let local = name.rsplit(':').next().unwrap_or(name);
            match local {
                "script" => report.error("svg-script", "active content: script element"),
                "foreignobject" => report.error(
                    "svg-foreign-object",
                    "active content: foreignObject element",
                ),
                "animate" | "set" => {
                    let tag_end = text[j..].find('>').map(|k| j + k).unwrap_or(text.len());
                    let tag = &text[j..tag_end];
                    if tag.contains("attributename") && tag.contains("href") {
                        for attr in ["values", "to", "from", "by"] {
                            if let Some(at) = tag.find(attr) {
                                let after = tag[at + attr.len()..].trim_start();
                                if let Some(after) = after.strip_prefix('=') {
                                    let value =
                                        after.trim_start().trim_start_matches(['"', '\'']).trim();
                                    if !value.is_empty()
                                        && !value.starts_with('#')
                                        && !value.starts_with("data:image/")
                                    {
                                        report.error(
                                            "svg-external-reference",
                                            "SMIL href animation is not a local fragment",
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
            i = j.max(i + 1);
        }
    }
    if text.contains("@import") {
        report.error(
            "svg-external-reference",
            "@import is an external stylesheet reference",
        );
    }
    // Canvas pixel claim, like every raster audit: every
    // svg element's width/height (root or nested, any
    // namespace prefix) is declared geometry. The old
    // first-"<svg" search was decoyed by a comment and
    // missed prefixed/nested roots and exponent lengths.
    {
        // Comments are not elements.
        let mut scrubbed = String::with_capacity(text.len());
        let mut rest = text.as_str();
        loop {
            match rest.find("<!--") {
                Some(at) => {
                    scrubbed.push_str(&rest[..at]);
                    match rest[at + 4..].find("-->") {
                        Some(end) => rest = &rest[at + 4 + end + 3..],
                        None => break,
                    }
                }
                None => {
                    scrubbed.push_str(rest);
                    break;
                }
            }
        }
        let dim = |tag: &str, attr: &str| -> Option<f64> {
            // Attribute name at a word boundary.
            let mut search = tag;
            loop {
                let pos = search.find(attr)?;
                let before_ok = pos == 0
                    || !search.as_bytes()[pos - 1].is_ascii_alphanumeric()
                        && search.as_bytes()[pos - 1] != b'-';
                let after = &search[pos + attr.len()..];
                if before_ok {
                    if let Some(after) = after.trim_start().strip_prefix('=') {
                        let value = after.trim_start().trim_start_matches(['"', '\'']);
                        let num: String = value
                            .chars()
                            .take_while(|c| {
                                c.is_ascii_digit() || matches!(c, '.' | 'e' | '+' | '-')
                            })
                            .collect();
                        let unit = &value[num.len()..];
                        if unit.starts_with('%') {
                            return None; // relative: no claim
                        }
                        let factor = if unit.starts_with("in") {
                            96.0
                        } else if unit.starts_with("cm") {
                            37.8
                        } else if unit.starts_with("mm") {
                            3.78
                        } else if unit.starts_with("pt") {
                            96.0 / 72.0
                        } else if unit.starts_with("pc") {
                            16.0
                        } else if unit.starts_with("em") {
                            16.0
                        } else {
                            1.0
                        };
                        return num.parse::<f64>().ok().map(|v| v * factor);
                    }
                }
                search = &search[pos + attr.len()..];
            }
        };
        let bytes = scrubbed.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] != b'<' {
                i += 1;
                continue;
            }
            let mut j = i + 1;
            if j < bytes.len() && bytes[j] == b'/' {
                i = j;
                continue;
            }
            let name_start = j;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b':' | b'-' | b'_'))
            {
                j += 1;
            }
            let name = &scrubbed[name_start..j];
            let local = name.rsplit(':').next().unwrap_or(name);
            if local == "svg" {
                let tag_end = scrubbed[j..]
                    .find('>')
                    .map(|k| j + k)
                    .unwrap_or(scrubbed.len());
                let tag = &scrubbed[j..tag_end];
                let (w, h) = (dim(tag, "width"), dim(tag, "height"));
                let claim = match (w, h) {
                    (Some(w), Some(h)) => Some(w * h),
                    (Some(w), None) | (None, Some(w)) => Some(w),
                    _ => None,
                };
                if claim.is_some_and(|n| !n.is_finite() || n > AUDIT_MAX_PIXELS as f64) {
                    report.error(
                        "pixel-claim-over-cap",
                        format!(
                            "SVG canvas claims {w:?}x{h:?}, over the {AUDIT_MAX_PIXELS}-pixel audit cap"
                        ),
                    );
                }
            }
            i = j.max(i + 1);
        }
    }
    if text.contains("<!doctype") && (text.contains("system") || text.contains("public")) {
        // Only the doctype declaration itself: a text
        // node saying "system" is not an external DTD.
        if let Some(at) = text.find("<!doctype") {
            let decl = &text[at..text[at..].find('>').map(|i| at + i).unwrap_or(text.len())];
            if decl.contains("system") || decl.contains("public") {
                report.error("svg-external-dtd", "external DTD reference");
            }
        }
    }
    // Event-handler attributes: whitespace + on<name> + '='.
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 3 < bytes.len() {
        if bytes[i].is_ascii_whitespace() && &bytes[i + 1..i + 3] == b"on" {
            let mut j = i + 3;
            while j < bytes.len() && bytes[j].is_ascii_alphabetic() {
                j += 1;
            }
            let mut k = j;
            while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                k += 1;
            }
            if j > i + 3 && k < bytes.len() && bytes[k] == b'=' {
                report.error("svg-event-handler", "event-handler attribute");
                break;
            }
        }
        i += 1;
    }
    // href/src values must be local fragments or
    // raster data:image (a nested data:image/svg+xml
    // is active content, not a picture).
    for attr in ["href", "src"] {
        let mut rest = text.as_str();
        while let Some(at) = rest.find(attr) {
            let after = &rest[at + attr.len()..];
            let after = after.trim_start();
            if let Some(after) = after.strip_prefix('=') {
                let after = after.trim_start();
                let value = after
                    .strip_prefix('"')
                    .and_then(|v| v.split('"').next())
                    .or_else(|| after.strip_prefix('\'').and_then(|v| v.split('\'').next()))
                    .unwrap_or("");
                let value = value.trim();
                if !value.is_empty()
                    && !value.starts_with('#')
                    && (!value.starts_with("data:image/") || value.starts_with("data:image/svg"))
                {
                    report.error(
                        "svg-external-reference",
                        "href/src is not a local fragment or raster data:image",
                    );
                    break;
                }
            }
            rest = &rest[at + attr.len()..];
        }
    }
    // CSS url(...) references likewise.
    let mut rest = text.as_str();
    while let Some(at) = rest.find("url(") {
        let value = rest[at + 4..].trim_start().trim_start_matches(['"', '\'']);
        if !value.starts_with('#')
            && (!value.starts_with("data:image/") || value.starts_with("data:image/svg"))
        {
            report.error("svg-external-reference", "url() is not a local fragment");
            break;
        }
        rest = &rest[at + 4..];
    }
    if !report.has_errors() {
        if let Err(e) = crate::decode_still(data) {
            report.error("svg-decoder-rejects", e);
        }
    }
    report
}

// ---------------------------------------------------------------- JPEG

/// One JPEG segment located by [`jpeg_segments`]: marker code
/// and the byte range of its payload (length field excluded).
/// Standalone markers and SOS entropy data are not segments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JpegSegment {
    pub marker: u8,
    pub payload: Range<usize>,
}

/// MCU count of one JPEG scan from frame geometry: an
/// interleaved scan's MCU spans 8*Hmax x 8*Vmax samples;
/// a single-component scan's MCU is one 8x8 block of that
/// component's own (subsampled) dimensions. Lossless scans
/// count samples, not blocks. `None` when the height is
/// still DNL-pending (zero) or sampling is unknown, so
/// restart-marker counting is skipped rather than guessed.
pub(crate) fn jpeg_scan_mcus(
    width: u64,
    height: u64,
    sampling: &std::collections::HashMap<u8, (u8, u8)>,
    scan_ids: &[u8],
    lossless: bool,
) -> Option<u64> {
    if width == 0 || height == 0 || scan_ids.is_empty() {
        return None;
    }
    let hmax = sampling.values().map(|&(h, _)| h as u64).max()?;
    let vmax = sampling.values().map(|&(_, v)| v as u64).max()?;
    if hmax == 0 || vmax == 0 {
        return None;
    }
    let ceil_div = |a: u64, b: u64| a.div_ceil(b);
    if lossless {
        return Some(width.checked_mul(height)?);
    }
    if scan_ids.len() > 1 {
        let cols = ceil_div(width, 8 * hmax);
        let rows = ceil_div(height, 8 * vmax);
        cols.checked_mul(rows)
    } else {
        let &(hi, vi) = sampling.get(&scan_ids[0])?;
        let comp_w = ceil_div(width * hi as u64, hmax);
        let comp_h = ceil_div(height * vi as u64, vmax);
        ceil_div(comp_w, 8).checked_mul(ceil_div(comp_h, 8))
    }
}

/// Adobe APP14 / JFXX APP0 exact shape, shared by audit
/// and strip/embed: Adobe is 12 bytes with transform
/// 0/1/2; JFXX carries extension 0x10 (JPEG thumbnail),
/// 0x11 (palette thumbnail: 768-byte palette + w*h) or
/// 0x13 (RGB thumbnail: 3*w*h), exactly sized.
pub(crate) fn jpeg_app_shape_ok(marker: u8, seg: &[u8]) -> bool {
    match marker {
        0xEE if seg.starts_with(b"Adobe") => seg.len() == 12 && seg[11] <= 2,
        0xE0 if seg.starts_with(b"JFXX\0") => match seg.get(5) {
            Some(0x10) => {
                seg.len() > 9 && seg[6..8] == [0xFF, 0xD8] && seg[seg.len() - 2..] == [0xFF, 0xD9]
            }
            Some(0x11) => {
                seg.len() >= 8 && seg.len() == 8 + 768 + seg[6] as usize * seg[7] as usize
            }
            Some(0x13) => seg.len() >= 8 && seg.len() == 8 + 3 * seg[6] as usize * seg[7] as usize,
            _ => false,
        },
        _ => true,
    }
}

/// Walk JPEG markers strictly: fill bytes skipped, standalone
/// markers (TEM/RSTn) carry no length, segment lengths are
/// bounds-checked, SOS entropy data is scanned for the next
/// real marker (progressive files interleave segments between
/// scans). Returns the segments plus findings; the walk stops
/// at EOI or at the first structural break.
pub fn jpeg_segments(data: &[u8]) -> (Vec<JpegSegment>, AuditReport) {
    let mut report = AuditReport::new("JPEG");
    let mut segments = Vec::new();
    if !data.starts_with(&[0xFF, 0xD8]) {
        report.error("jpeg-missing-soi", "does not start with FF D8 (SOI)");
        return (segments, report);
    }
    let mut pos = 2usize;
    let mut seen_sof = false;
    let mut sof_precision = 8u8;
    let mut sof_ids: Vec<u8> = Vec::new();
    let mut seen_sos = false;
    let mut seen_eoi = false;
    let mut seen_metadata: HashSet<&'static str> = HashSet::new();
    // Defined tables by id, for redefinition and
    // undefined-reference checks at SOS.
    let mut dqt_tables: std::collections::HashMap<u8, Vec<u8>> = Default::default();
    let mut dht_tables: std::collections::HashMap<u8, Vec<u8>> = Default::default();
    let mut sof_quant_selectors: Vec<u8> = Vec::new();
    let mut sof_marker: Option<u8> = None;
    let mut scanned_ids: HashSet<u8> = HashSet::new();
    let mut dac_tables: HashSet<u8> = HashSet::new();
    // Proof16 state: restart interval, DNL placement,
    // referenced tables, per-component coefficient
    // coverage (successive-approximation Al per coeff).
    let mut dri: Option<u16> = None;
    let mut sof_height = 0u64;
    // DNL state: scan count, whether the previous segment
    // was the first scan's entropy, and that scan's RST
    // count/ids for the retroactive geometry check.
    let mut scan_count = 0usize;
    let mut after_first_scan = false;
    let mut first_scan_rst: Option<(u64, Vec<u8>)> = None;
    let mut sof_width = 0u64;
    let mut last_scan_ids: Vec<u8> = Vec::new();
    let mut seen_dnl = false;
    let mut sof_sampling: std::collections::HashMap<u8, (u8, u8)> = Default::default();
    // Proof19: JFIF position, Adobe transform, APP2 ICC set.
    let mut coding_seen = false;
    let mut seen_jfif = false;
    let mut adobe_transform: Option<u8> = None;
    let mut icc_chunks: Vec<(u8, u8, std::ops::Range<usize>)> = Vec::new();
    let mut referenced_dqt: HashSet<u8> = HashSet::new();
    let mut referenced_dht: HashSet<u8> = HashSet::new();
    let mut referenced_dac: HashSet<u8> = HashSet::new();
    let mut coverage: std::collections::HashMap<u8, [Option<u8>; 64]> = Default::default();
    loop {
        if pos >= data.len() {
            report.error("jpeg-truncated", "file ends before EOI");
            break;
        }
        if data[pos] != 0xFF {
            report.error(
                "jpeg-expected-marker",
                format!("byte {pos} is not a marker prefix"),
            );
            break;
        }
        let mut marker_at = pos + 1;
        while data.get(marker_at) == Some(&0xFF) {
            marker_at += 1;
        }
        let Some(&marker) = data.get(marker_at) else {
            report.error("jpeg-truncated", "file ends inside a marker");
            break;
        };
        if marker == 0x00 {
            report.error(
                "jpeg-stuffed-byte-outside-scan",
                "FF 00 stuffed byte outside entropy data",
            );
            break;
        }
        if marker == 0xD9 {
            seen_eoi = true;
            if marker_at + 1 < data.len() {
                report.warning(
                    "jpeg-trailing-after-eoi",
                    format!(
                        "{} byte(s) after EOI are not image data (appended metadata?)",
                        data.len() - marker_at - 1
                    ),
                );
            }
            break;
        }
        if marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
            // RSTn/TEM are only meaningful inside entropy
            // data; between segments they are framing junk a
            // tolerant decoder skips silently.
            report.error(
                "jpeg-standalone-outside-scan",
                format!("standalone marker FF{marker:02X} outside entropy data"),
            );
            pos = marker_at + 1;
            continue;
        }
        if marker == 0xD8 {
            report.error("jpeg-nested-soi", "second SOI inside the stream");
            break;
        }
        let len_at = marker_at + 1;
        let Some(len) = be_u16(data, len_at).map(|v| v as usize) else {
            report.error("jpeg-truncated", "file ends inside a segment length");
            break;
        };
        if len < 2 {
            report.error(
                "jpeg-bad-segment-length",
                format!("marker FF{marker:02X} declares length {len}"),
            );
            break;
        }
        let payload = len_at + 2..len_at + len;
        if payload.end > data.len() {
            report.error(
                "jpeg-segment-overruns-file",
                format!(
                    "marker FF{marker:02X} segment ends at {}, file is {} bytes",
                    payload.end,
                    data.len()
                ),
            );
            break;
        }
        let was_after_first_scan = after_first_scan;
        after_first_scan = false;
        match marker {
            0xC0..=0xCF if !matches!(marker, 0xC4 | 0xC8 | 0xCC) => {
                if seen_sof {
                    // A second frame header redefines the
                    // geometry mid-stream; decoders that take
                    // the first (or last) disagree about the
                    // picture size.
                    report.error("jpeg-duplicate-sof", "second SOF segment");
                }
                seen_sof = true;
                sof_marker = Some(marker);
                let body = &data[payload.clone()];
                if body.len() >= 6 {
                    let h = u16::from_be_bytes([body[1], body[2]]) as u64;
                    sof_height = h;
                    let w = u16::from_be_bytes([body[3], body[4]]) as u64;
                    sof_width = w;
                    // Height 0 is the DNL-pending form: the
                    // pixel claim is checked when DNL lands
                    // (and at EOI if it never does).
                    if h == 0 {
                        if w == 0 {
                            check_pixel_claim(&mut report, "JPEG SOF", w, h);
                        }
                    } else {
                        check_pixel_claim(&mut report, "JPEG SOF", w, h);
                    }
                    let components = body[5] as usize;
                    if components == 0 || body.len() != 6 + 3 * components {
                        report.error(
                            "jpeg-bad-sof-components",
                            format!(
                                "SOF declares {components} component(s) in a {}-byte segment",
                                body.len()
                            ),
                        );
                    }
                    sof_precision = body[0];
                    // Per-process precision: baseline is
                    // 8-bit only, extended/progressive
                    // 8/12, lossless 2..=16; differential
                    // processes need a hierarchical DHP
                    // frame this stream does not carry.
                    let precision_ok = match marker {
                        0xC0 => body[0] == 8,
                        0xC1 | 0xC2 | 0xC9 | 0xCA => matches!(body[0], 8 | 12),
                        0xC3 | 0xCB => (2..=16).contains(&body[0]),
                        _ => matches!(body[0], 8 | 12),
                    };
                    if !precision_ok {
                        report.error(
                            "jpeg-bad-sof-precision",
                            format!("SOF{marker:02X} sample precision {}", body[0]),
                        );
                    }
                    if matches!(marker, 0xC5..=0xC7 | 0xCD..=0xCF) {
                        report.error(
                            "jpeg-differential-without-dhp",
                            format!(
                                "differential SOF{marker:02X} without a hierarchical DHP process"
                            ),
                        );
                    }
                    // Component ids unique, sampling factors
                    // 1..=4 per axis.
                    let mut ids = HashSet::new();
                    for c in 0..components {
                        let at = 6 + 3 * c;
                        if at + 2 < body.len() {
                            sof_ids.push(body[at]);
                            if !ids.insert(body[at]) {
                                report.error(
                                    "jpeg-duplicate-component",
                                    format!("component id {} twice in SOF", body[at]),
                                );
                            }
                            let (hs, vs) = (body[at + 1] >> 4, body[at + 1] & 0x0F);
                            sof_sampling.insert(body[at], (hs, vs));
                            if !(1..=4).contains(&hs) || !(1..=4).contains(&vs) {
                                report.error(
                                    "jpeg-bad-sampling",
                                    format!("component sampling {hs}x{vs}"),
                                );
                            }
                            if body[at + 2] > 3 {
                                report.error(
                                    "jpeg-bad-quant-selector",
                                    format!("component quant table selector {}", body[at + 2]),
                                );
                            }
                            sof_quant_selectors.push(body[at + 2]);
                        }
                    }
                } else {
                    report.error("jpeg-short-sof", "SOF segment too short for dimensions");
                }
            }
            0xDB => {
                // DQT: whole tables only (1 header byte +
                // 64 or 128 values by precision), table id
                // 0..=3. A stub segment audited clean.
                let body = &data[payload.clone()];
                let mut at = 0usize;
                let mut ok = !body.is_empty();
                while ok && at < body.len() {
                    let (precision, id) = (body[at] >> 4, body[at] & 0x0F);
                    let table = match precision {
                        0 => 64,
                        1 => 128,
                        _ => {
                            ok = false;
                            break;
                        }
                    };
                    if id > 3 || at + 1 + table > body.len() {
                        ok = false;
                        break;
                    }
                    let values = &body[at + 1..at + 1 + table];
                    // Zero quantizers divide by zero in any
                    // decoder; a table redefined with
                    // different values makes earlier/later
                    // scans disagree about the picture.
                    let zero = if precision == 0 {
                        values.iter().any(|&v| v == 0)
                    } else {
                        values.chunks_exact(2).any(|pair| pair == [0, 0])
                    };
                    if zero {
                        report.error(
                            "jpeg-zero-quantizer",
                            format!("DQT {id} contains a zero quantizer"),
                        );
                    }
                    if let Some(prev) = dqt_tables.get(&id) {
                        if prev != values {
                            report.error(
                                "jpeg-dqt-redefined",
                                format!("DQT {id} redefined with different values"),
                            );
                        }
                    } else {
                        dqt_tables.insert(id, values.to_vec());
                    }
                    at += 1 + table;
                }
                if !ok || at != body.len() {
                    report.error(
                        "jpeg-bad-dqt",
                        format!("DQT segment of {} bytes is not whole tables", body.len()),
                    );
                }
            }
            0xC4 => {
                // DHT: class/id header + 16 counts whose sum
                // is the symbol count that follows.
                let body = &data[payload.clone()];
                let mut at = 0usize;
                let mut ok = !body.is_empty();
                while ok && at < body.len() {
                    if at + 17 > body.len() || body[at] >> 4 > 1 || body[at] & 0x0F > 3 {
                        ok = false;
                        break;
                    }
                    let symbols: usize = body[at + 1..at + 17].iter().map(|&n| n as usize).sum();
                    if symbols == 0 || symbols > 256 || at + 17 + symbols > body.len() {
                        ok = false;
                        break;
                    }
                    // Kraft: counts must describe a real
                    // prefix code (255 codes of length 1
                    // is oversubscribed).
                    let kraft: f64 = body[at + 1..at + 17]
                        .iter()
                        .enumerate()
                        .map(|(i, &n)| n as f64 / (1u64 << (i + 1)) as f64)
                        .sum();
                    if kraft > 1.0 {
                        report.error(
                            "jpeg-dht-oversubscribed",
                            format!("DHT {:02X} counts violate Kraft", body[at]),
                        );
                    }
                    let symbol_bytes = &body[at + 17..at + 17 + symbols];
                    let mut seen_symbols = HashSet::new();
                    if symbol_bytes.iter().any(|sym| !seen_symbols.insert(*sym)) {
                        report.error(
                            "jpeg-dht-duplicate-symbol",
                            format!("DHT {:02X} lists a symbol twice", body[at]),
                        );
                    }
                    let table = &body[at..at + 17 + symbols];
                    if let Some(prev) = dht_tables.get(&body[at]) {
                        if prev != table {
                            report.error(
                                "jpeg-dht-redefined",
                                format!("DHT {:02X} redefined with different values", body[at]),
                            );
                        }
                    } else {
                        dht_tables.insert(body[at], table.to_vec());
                    }
                    at += 17 + symbols;
                }
                if !ok || at != body.len() {
                    report.error(
                        "jpeg-bad-dht",
                        format!("DHT segment of {} bytes is not whole tables", body.len()),
                    );
                }
            }
            0xDA => {
                if !seen_sof {
                    report.error("jpeg-sos-before-sof", "scan data before any frame header");
                }
                let body = &data[payload.clone()];
                if body.is_empty() || body[0] == 0 || body.len() != 1 + 2 * body[0] as usize + 3 {
                    report.error(
                        "jpeg-bad-sos-length",
                        format!("SOS header is {} bytes for its component count", body.len()),
                    );
                } else {
                    // SOS components must be SOF components,
                    // once each, with real Huffman table
                    // selectors (0..=3 per nibble): a scan
                    // naming component 99 audited clean.
                    let mut scan_ids = HashSet::new();
                    for c in 0..body[0] as usize {
                        let (id, selectors) = (body[1 + 2 * c], body[2 + 2 * c]);
                        if seen_sof && !sof_ids.contains(&id) {
                            report.error(
                                "jpeg-sos-unknown-component",
                                format!("SOS component {id} is not in SOF"),
                            );
                        }
                        if !scan_ids.insert(id) {
                            report.error(
                                "jpeg-sos-duplicate-component",
                                format!("SOS component {id} twice"),
                            );
                        }
                        if selectors >> 4 > 3 || selectors & 0x0F > 3 {
                            report.error(
                                "jpeg-bad-huffman-selectors",
                                format!("SOS component {id} selectors {selectors:02X}"),
                            );
                        }
                    }
                    last_scan_ids = scan_ids.iter().copied().collect();
                    // Selectors must resolve: SOF quant
                    // tables and SOS Huffman tables that
                    // were never defined audited clean.
                    for selector in &sof_quant_selectors {
                        if !dqt_tables.contains_key(selector) {
                            report.error(
                                "jpeg-undefined-dqt",
                                format!("SOF quant table {selector} never defined"),
                            );
                        }
                    }
                    // Process/table agreement: DAC belongs
                    // to arithmetic processes, DHT to
                    // Huffman ones; DAC must not satisfy a
                    // Huffman scan's undefined tables.
                    let arithmetic =
                        matches!(sof_marker, Some(0xC9 | 0xCA | 0xCB | 0xCD | 0xCE | 0xCF));
                    if !arithmetic && !dac_tables.is_empty() {
                        report.error("jpeg-dac-in-huffman", "DAC segment in a Huffman process");
                    }
                    for c in 0..body[0] as usize {
                        scanned_ids.insert(body[1 + 2 * c]);
                        let selectors = body[2 + 2 * c];
                        for (class, id) in [(0u8, selectors >> 4), (1u8, selectors & 0x0F)] {
                            let key = (class << 4) | id;
                            if arithmetic {
                                if !dac_tables.contains(&key) {
                                    report.error(
                                        "jpeg-undefined-dac",
                                        format!("SOS arithmetic table {key:02X} never defined"),
                                    );
                                }
                            } else if !dht_tables.contains_key(&key) {
                                report.error(
                                    "jpeg-undefined-dht",
                                    format!(
                                        "SOS {} Huffman table {id} never defined",
                                        if class == 0 { "DC" } else { "AC" }
                                    ),
                                );
                            }
                        }
                    }
                    if body[0] > 4 {
                        report.error(
                            "jpeg-scan-too-many-components",
                            format!("SOS scans {} components (max 4)", body[0]),
                        );
                    }
                    // Spectral selection / successive
                    // approximation trailing bytes: Ss<=Se<=63,
                    // Ah/Al are 4-bit values <= 13.
                    let (ss, se, ah_al) = (
                        body[1 + 2 * body[0] as usize],
                        body[2 + 2 * body[0] as usize],
                        body[3 + 2 * body[0] as usize],
                    );
                    if ss > se || se > 63 || ah_al >> 4 > 13 || ah_al & 0x0F > 13 {
                        report.error(
                            "jpeg-bad-spectral-selection",
                            format!("SOS Ss {ss} Se {se} Ah/Al {ah_al:02X}"),
                        );
                    }
                    let progressive = matches!(sof_marker, Some(0xC2 | 0xC6 | 0xCA | 0xCE));
                    let lossless = matches!(sof_marker, Some(0xC3 | 0xC7 | 0xCB | 0xCF));
                    let spectral_ok = if lossless {
                        ss <= 7 && se == 0 && ah_al >> 4 == 0
                    } else if progressive {
                        // DC scans are Ss=Se=0 (interleaved
                        // allowed); AC scans are single-
                        // component with Ss>=1.
                        (ss == 0 && se == 0) || (ss >= 1 && body[0] == 1)
                    } else {
                        ss == 0 && se == 63 && ah_al == 0
                    };
                    // Referenced-table accounting (audit
                    // parity with strip/embed): defined
                    // tables no scan references are
                    // unaccounted payload.
                    for selector in &sof_quant_selectors {
                        referenced_dqt.insert(*selector);
                    }
                    for c in 0..body[0] as usize {
                        let selectors = body[2 + 2 * c];
                        for (class, id) in [(0u8, selectors >> 4), (1u8, selectors & 0x0F)] {
                            let key = (class << 4) | id;
                            if arithmetic {
                                referenced_dac.insert(key);
                            } else {
                                referenced_dht.insert(key);
                                // DC categories run 0..=11
                                // outside lossless processes
                                // at 8/9-bit precision; 12-bit
                                // samples reach category 12.
                                if class == 0 && !lossless {
                                    let dc_cap = if sof_precision >= 12 { 12 } else { 11 };
                                    if let Some(table) = dht_tables.get(&key) {
                                        if table[17..].iter().any(|&sym| sym > dc_cap) {
                                            report.error(
                                                "jpeg-dht-dc-symbol-range",
                                                format!(
                                                    "DC Huffman table {id} symbol past {dc_cap}"
                                                ),
                                            );
                                        }
                                    }
                                }
                                // AC symbols are run/size:
                                // size (low nibble) is
                                // 0..=10, and size 0 only
                                // for EOB (0x00) / ZRL
                                // (0xF0).
                                if class == 1 && !lossless {
                                    if let Some(table) = dht_tables.get(&key) {
                                        if table[17..].iter().any(|&sym| {
                                            sym & 0x0F > 10
                                                || (sym & 0x0F == 0 && !matches!(sym, 0x00 | 0xF0))
                                        }) {
                                            report.error(
                                                "jpeg-dht-ac-symbol-range",
                                                format!("AC Huffman table {id} symbol size out of range"),
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                    // Interleaved MCU block budget: sum of
                    // Hi*Vi over scanned components <= 10.
                    if body[0] > 1 {
                        let blocks: u32 = (0..body[0] as usize)
                            .filter_map(|c| sof_sampling.get(&body[1 + 2 * c]))
                            .map(|&(hs, vs)| hs as u32 * vs as u32)
                            .sum();
                        if blocks > 10 {
                            report.error(
                                "jpeg-mcu-block-budget",
                                format!("interleaved MCU holds {blocks} blocks (max 10)"),
                            );
                        }
                    }
                    // Coefficient coverage: progressive
                    // scans must build every coefficient
                    // from Ah=0 down to Al=0 in order (AC
                    // after DC); a sequential component is
                    // scanned exactly once.
                    if seen_sof && ss <= se && se <= 63 {
                        let (ah, al) = (ah_al >> 4, ah_al & 0x0F);
                        for c in 0..body[0] as usize {
                            let id = body[1 + 2 * c];
                            let state = coverage.entry(id).or_insert([None; 64]);
                            if progressive {
                                if ss >= 1 && state[0].is_none() {
                                    report.error(
                                        "jpeg-ac-before-dc",
                                        format!("component {id} AC scan before its DC scan"),
                                    );
                                }
                                for coeff in ss..=se {
                                    match state[coeff as usize] {
                                        None => {
                                            if ah != 0 {
                                                report.error(
                                                    "jpeg-refinement-without-initial",
                                                    format!(
                                                        "component {id} coeff {coeff} first scan Ah={ah}"
                                                    ),
                                                );
                                            }
                                        }
                                        Some(prev_al) => {
                                            if ah != prev_al || al + 1 != ah {
                                                report.error(
                                                    "jpeg-bad-refinement",
                                                    format!(
                                                        "component {id} coeff {coeff} refinement Ah={ah} Al={al} after Al={prev_al}"
                                                    ),
                                                );
                                            }
                                        }
                                    }
                                    state[coeff as usize] = Some(al);
                                }
                            } else {
                                if state.iter().any(|v| v.is_some()) {
                                    report.error(
                                        "jpeg-duplicate-scan",
                                        format!("component {id} scanned twice"),
                                    );
                                }
                                *state = [Some(0); 64];
                            }
                        }
                    }
                    if seen_sof && !spectral_ok {
                        report.error(
                            "jpeg-spectral-process-mismatch",
                            format!(
                                "SOS Ss {ss} Se {se} Ah/Al {ah_al:02X} does not match its process"
                            ),
                        );
                    }
                }
            }
            0xE1 => {
                let body = &data[payload.clone()];
                let what = if body.starts_with(b"Exif\0\0") {
                    Some(("EXIF", "jpeg-exif-present"))
                } else if body.starts_with(b"http://ns.adobe.com/xap/1.0/\0") {
                    Some(("XMP", "jpeg-xmp-present"))
                } else {
                    None
                };
                if let Some((name, code)) = what {
                    if !seen_metadata.insert(name) {
                        report.error(
                            "jpeg-duplicate-metadata",
                            format!("second {name} segment; readers must not first-win"),
                        );
                    }
                    report.info(code, format!("{name} APP1 segment present"));
                    // Payload sub-audit: a corrupt EXIF TIFF
                    // blob or garbage XMP packet was presence-
                    // noted only, so the container audited
                    // clean carrying metadata no reader can
                    // honour.
                    if name == "EXIF" && audit_exif_tiff(&body[6..]).has_errors() {
                        report.error(
                            "jpeg-exif-subaudit",
                            "EXIF APP1 payload is not a well-formed TIFF blob",
                        );
                    }
                    if name == "XMP" {
                        let packet = &body[b"http://ns.adobe.com/xap/1.0/\0".len()..];
                        let ok = std::str::from_utf8(packet)
                            .is_ok_and(|xml| !audit_xmp_packet(xml).has_errors());
                        if !ok {
                            report.error(
                                "jpeg-xmp-subaudit",
                                "XMP APP1 payload is not a well-formed XMP packet",
                            );
                        }
                    }
                }
            }
            0xED => {
                let body = &data[payload.clone()];
                if body.starts_with(b"Photoshop 3.0\0") {
                    if !seen_metadata.insert("IPTC") {
                        report.error(
                            "jpeg-duplicate-metadata",
                            "second Photoshop/IPTC segment; readers must not first-win",
                        );
                    }
                    report.info("jpeg-iptc-present", "Photoshop APP13 segment present");
                }
            }
            0xCC => {
                let body = &data[payload.clone()];
                if body.is_empty()
                    || body.len() % 2 != 0
                    || body.iter().step_by(2).any(|&b| b >> 4 > 1 || b & 0x0F > 3)
                {
                    report.error("jpeg-bad-dac", "DAC is not whole conditioning pairs");
                } else {
                    for pair in body.chunks_exact(2) {
                        dac_tables.insert(pair[0]);
                    }
                }
            }
            0xDC | 0xDD => {
                if payload.end - payload.start != 2 {
                    report.error(
                        "jpeg-bad-dnl-dri",
                        format!(
                            "FF{marker:02X} payload is {} bytes, not 2",
                            payload.end - payload.start
                        ),
                    );
                } else {
                    let value = be_u16(data, payload.start).unwrap_or(0);
                    if marker == 0xDD {
                        if dri.is_some() {
                            report.error(
                                "jpeg-dri-redefined",
                                "second DRI segment redefines the restart interval",
                            );
                        }
                        dri = Some(value);
                    } else {
                        // DNL defines the line count only
                        // when SOF left it zero, once,
                        // immediately after the first scan.
                        if seen_dnl || !was_after_first_scan || sof_height != 0 || value == 0 {
                            report.error(
                                "jpeg-bad-dnl",
                                "DNL outside its one legal position (immediately after first scan, zero SOF height)",
                            );
                        } else {
                            sof_height = value as u64;
                            check_pixel_claim(&mut report, "JPEG DNL", sof_width, sof_height);
                            // The height binds the first scan
                            // retroactively: its RST count is
                            // exact against the MCU geometry.
                            if let (Some(interval), Some((rst_count, ids))) =
                                (dri.filter(|v| *v > 0), &first_scan_rst)
                            {
                                let lossless =
                                    matches!(sof_marker, Some(0xC3 | 0xC7 | 0xCB | 0xCF));
                                if let Some(mcus) = jpeg_scan_mcus(
                                    sof_width,
                                    sof_height,
                                    &sof_sampling,
                                    ids,
                                    lossless,
                                ) {
                                    let want = mcus.saturating_sub(1) / interval as u64;
                                    if *rst_count != want {
                                        report.error(
                                            "jpeg-rst-count",
                                            format!(
                                                "first scan of {mcus} MCUs at DRI {interval} carries {rst_count} restart markers, not {want} (DNL height)"
                                            ),
                                        );
                                    }
                                }
                            }
                        }
                        seen_dnl = true;
                    }
                }
            }
            0xE2 => {
                let body = &data[payload.clone()];
                if body.starts_with(b"ICC_PROFILE\0") {
                    if body.len() < 14 {
                        report.error(
                            "jpeg-bad-icc-app2",
                            "ICC APP2 segment too short for sequence fields",
                        );
                    } else {
                        icc_chunks.push((body[12], body[13], payload.start + 14..payload.end));
                    }
                    report.info("jpeg-icc-present", "ICC APP2 segment present");
                }
            }
            0xE0 => {
                let body = &data[payload.clone()];
                if body.starts_with(b"JFIF\0") {
                    // JFIF APP0 belongs before any coding
                    // segment; metadata APPn (EXIF-first
                    // cameras) may precede it.
                    if coding_seen {
                        report.error(
                            "jpeg-jfif-not-first",
                            "JFIF APP0 appears after a coding segment",
                        );
                    }
                    seen_jfif = true;
                    // JFIF APP0: version, density unit
                    // 0..=2, densities, thumbnail exactly
                    // 3*tx*ty bytes and nothing else.
                    let ok = body.len() >= 14
                        && body[5] == 1
                        && body[6] <= 2
                        && body[7] <= 2
                        && (body[7] == 0
                            || (be_u16(body, 8).unwrap_or(0) > 0
                                && be_u16(body, 10).unwrap_or(0) > 0))
                        && body.len() == 14 + 3 * body[12] as usize * body[13] as usize;
                    if !ok {
                        report.error("jpeg-bad-jfif", "JFIF APP0 header/thumbnail shape");
                    }
                    if !seen_metadata.insert("JFIF") {
                        report.error("jpeg-duplicate-metadata", "second JFIF APP0 segment");
                    }
                } else if body.starts_with(b"JFXX\0") {
                    if !seen_jfif {
                        report.error(
                            "jpeg-jfxx-without-jfif",
                            "JFXX extension APP0 with no preceding JFIF APP0",
                        );
                    }
                    if !jpeg_app_shape_ok(0xE0, body) {
                        report.error("jpeg-bad-jfxx", "JFXX APP0 extension/thumbnail shape");
                    }
                    if !seen_metadata.insert("JFXX") {
                        report.error("jpeg-duplicate-metadata", "second JFXX APP0 segment");
                    }
                }
            }
            0xEE => {
                let body = &data[payload.clone()];
                if body.starts_with(b"Adobe") && body.len() == 12 {
                    adobe_transform = Some(body[11]);
                }
                if body.starts_with(b"Adobe") {
                    if !jpeg_app_shape_ok(0xEE, body) {
                        report.error(
                            "jpeg-bad-adobe",
                            "Adobe APP14 is not the 12-byte form with transform 0..=2",
                        );
                    }
                    if !seen_metadata.insert("Adobe") {
                        report.error(
                            "jpeg-duplicate-metadata",
                            "second Adobe APP14 segment; transform is ambiguous",
                        );
                    }
                }
            }
            0xFE => report.info("jpeg-comment-present", "COM segment present"),
            0x02..=0xBF | 0xC8 | 0xDE | 0xDF | 0xF0..=0xFD => {
                report.error(
                    "jpeg-reserved-marker",
                    format!("reserved marker FF{marker:02X} is not image data"),
                );
            }
            _ => {}
        }
        if !matches!(marker, 0xE0..=0xEF | 0xFE) {
            coding_seen = true;
        }
        segments.push(JpegSegment {
            marker,
            payload: payload.clone(),
        });
        pos = payload.end;
        if marker == 0xDA {
            seen_sos = true;
            // Scan entropy data to the next real marker.
            // Restart markers exist only under a nonzero
            // DRI and cycle RST0..RST7 from RST0 each scan.
            let mut i = pos;
            let mut expected_rst = 0u8;
            let mut rst_count = 0u64;
            while i + 1 < data.len() {
                if data[i] == 0xFF {
                    match data[i + 1] {
                        0x00 => i += 2,
                        0xD0..=0xD7 => {
                            if dri.is_none_or(|v| v == 0) {
                                report.error(
                                    "jpeg-rst-without-dri",
                                    "restart marker with no restart interval defined",
                                );
                            } else if data[i + 1] != 0xD0 + expected_rst {
                                report.error(
                                    "jpeg-rst-sequence",
                                    format!(
                                        "restart marker FF{:02X}, expected FF{:02X}",
                                        data[i + 1],
                                        0xD0 + expected_rst
                                    ),
                                );
                            }
                            expected_rst = (expected_rst + 1) % 8;
                            rst_count += 1;
                            i += 2;
                        }
                        0xFF => i += 1,
                        _ => break,
                    }
                } else {
                    i += 1;
                }
            }
            // Restart-marker count vs MCU geometry: RSTn
            // follows every restart interval except the
            // last, so the count is exact, not a range.
            if let Some(interval) = dri.filter(|v| *v > 0) {
                let lossless = matches!(sof_marker, Some(0xC3 | 0xC7 | 0xCB | 0xCF));
                if let Some(mcus) = jpeg_scan_mcus(
                    sof_width,
                    sof_height,
                    &sof_sampling,
                    &last_scan_ids,
                    lossless,
                ) {
                    let want = mcus.saturating_sub(1) / interval as u64;
                    if rst_count != want {
                        report.error(
                            "jpeg-rst-count",
                            format!(
                                "scan of {mcus} MCUs at DRI {interval} carries {rst_count} restart markers, not {want}"
                            ),
                        );
                    }
                }
            }
            scan_count += 1;
            if scan_count == 1 {
                after_first_scan = true;
                first_scan_rst = Some((rst_count, last_scan_ids.clone()));
            }
            if i == pos {
                report.error(
                    "jpeg-empty-scan",
                    "SOS immediately followed by a marker: no entropy data",
                );
            }
            if i + 1 >= data.len() {
                report.error("jpeg-truncated", "entropy data runs to EOF without EOI");
                break;
            }
            pos = i;
        }
        if segments.len() > 4096 {
            report.error(
                "jpeg-many-segments",
                "over 4096 segments; audit walk stopped early (incomplete audit)",
            );
            break;
        }
    }
    if seen_eoi && !seen_sof {
        report.error("jpeg-missing-sof", "EOI reached with no SOF (no frame)");
    }
    if seen_eoi && seen_sof && sof_height == 0 {
        report.error(
            "jpeg-missing-dnl",
            "SOF height is zero and no DNL defined it",
        );
    }
    if seen_eoi && !seen_sos {
        report.error("jpeg-missing-sos", "EOI reached with no SOS (no scan data)");
    }
    if seen_eoi && seen_sos && sof_ids.iter().any(|id| !scanned_ids.contains(id)) {
        report.error(
            "jpeg-incomplete-scan-coverage",
            "frame components with no scan data",
        );
    }
    // Progressive completeness: every coefficient of
    // every component arrived and was refined to Al=0.
    if seen_eoi
        && seen_sos
        && matches!(sof_marker, Some(0xC2 | 0xC6 | 0xCA | 0xCE))
        && sof_ids.iter().any(|id| {
            coverage
                .get(id)
                .is_none_or(|state| state.iter().any(|v| *v != Some(0)))
        })
    {
        report.error(
            "jpeg-incomplete-spectral-coverage",
            "progressive scans do not cover every coefficient to Al=0",
        );
    }
    if seen_eoi
        && seen_sos
        && (dqt_tables.keys().any(|id| !referenced_dqt.contains(id))
            || dht_tables.keys().any(|id| !referenced_dht.contains(id))
            || dac_tables.iter().any(|id| !referenced_dac.contains(id)))
    {
        report.error(
            "jpeg-unreferenced-tables",
            "defined coding tables no scan references",
        );
    }
    // Adobe transform vs frame components: 1=YCbCr (3),
    // 2=YCCK (4), 0=RGB/CMYK (3/4).
    if let Some(transform) = adobe_transform {
        let comps = sof_ids.len();
        let ok = match transform {
            0 => matches!(comps, 1 | 3 | 4),
            1 => comps == 3,
            2 => comps == 4,
            _ => false,
        };
        if seen_sof && !ok {
            report.error(
                "jpeg-adobe-transform-mismatch",
                format!("Adobe transform {transform} with {comps} frame components"),
            );
        }
    }
    // APP2 ICC sequence set: one total, seq 1..=total each
    // exactly once, nonempty payloads (strip drops such a
    // set and the colour reader refuses it; audit/embed
    // certified it).
    if !icc_chunks.is_empty() {
        let total = icc_chunks[0].1;
        let ok = total >= 1
            && icc_chunks.len() == total as usize
            && icc_chunks.iter().all(|c| c.1 == total && !c.2.is_empty())
            && (1..=total).all(|seq| icc_chunks.iter().filter(|c| c.0 == seq).count() == 1)
            && {
                // Assembled payload must be an exact profile,
                // not arbitrary bytes under an ICC label.
                let mut assembled = Vec::new();
                for seq in 1..=total {
                    let range = &icc_chunks.iter().find(|c| c.0 == seq).unwrap().2;
                    assembled.extend_from_slice(&data[range.clone()]);
                }
                crate::metadata::profile_exact(&assembled)
            };
        if !ok {
            report.error(
                "jpeg-bad-icc-sequence",
                "APP2 ICC_PROFILE sequence fields do not form one complete set",
            );
        }
    }
    (segments, report)
}

pub fn audit_jpeg(data: &[u8]) -> AuditReport {
    jpeg_segments(data).1
}

// ----------------------------------------------------------------- PNG

/// One PNG chunk located by [`png_chunks`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PngChunk {
    pub kind: [u8; 4],
    pub data: Range<usize>,
    pub crc_ok: bool,
}

/// Walk PNG chunks strictly: IHDR first and unique, lengths
/// within the PNG 2^31-1 limit, CRCs verified, IDAT present,
/// PLTE present for palette images, acTL/fcTL counts
/// consistent, IEND last with nothing after it.

/// PNG text-chunk keyword: 1-79 printable Latin-1
/// characters, no leading/trailing/consecutive spaces.
fn png_keyword_ok(keyword: &[u8]) -> bool {
    !keyword.is_empty()
        && keyword.len() <= 79
        && keyword
            .iter()
            .all(|&b| (0x20..=0x7E).contains(&b) || b >= 0xA1)
        && keyword.first() != Some(&b' ')
        && keyword.last() != Some(&b' ')
        && !keyword.windows(2).any(|w| w == b"  ")
}

/// Value-level shape of PNG ancillary chunks whose length
/// alone was checked before: gAMA/pHYs/cHRM/cICP values,
/// text-chunk keyword/framing, iCCP name/compression/
/// profile exactness. Shared by audit and strip/embed.
pub(crate) fn png_ancillary_value_ok(kind: &[u8], body: &[u8]) -> bool {
    let be32 = |at: usize| -> u32 {
        body.get(at..at + 4)
            .map(|b| u32::from_be_bytes(b.try_into().unwrap()))
            .unwrap_or(0)
    };
    match kind {
        b"gAMA" => body.len() == 4 && be32(0) != 0,
        b"pHYs" => body.len() == 9 && be32(0) > 0 && be32(4) > 0 && body[8] <= 1,
        b"cHRM" => {
            // Each xy pair is a chromaticity: x+y <= 1.
            body.len() == 32
                && (0..4).all(|i| {
                    let (x, y) = (be32(i * 8), be32(i * 8 + 4));
                    x > 0 && y > 0 && x <= 100_000 && y <= 100_000 && x + y <= 100_000
                })
        }
        b"cICP" => {
            body.len() == 4
                && matches!(body[0], 0 | 1 | 4..=12 | 22)
                && matches!(body[1], 0 | 1 | 4..=18)
                && body[2] == 0
                && body[3] <= 1
        }
        b"mDCv" => {
            // Primaries + white point are xy chromaticities
            // in 1/50000 units: x+y <= 1 for each pair.
            let be16 = |at: usize| u16::from_be_bytes([body[at], body[at + 1]]) as u32;
            body.len() == 24
                && be32(16) > 0
                && be32(16) >= be32(20)
                && (0..4).all(|i| be16(i * 4) + be16(i * 4 + 2) <= 50_000)
        }
        b"tEXt" => match body.iter().position(|&b| b == 0) {
            Some(nul) => {
                png_keyword_ok(&body[..nul])
                    && body[nul + 1..]
                        .iter()
                        .all(|&b| b == b'\n' || (0x20..=0x7E).contains(&b) || b >= 0xA1)
            }
            None => false,
        },
        b"zTXt" => match body.iter().position(|&b| b == 0) {
            // The text is a zlib stream accounting for
            // every byte: a tail past its end smuggled
            // payload in a chunk embed certifies.
            Some(nul) => {
                png_keyword_ok(&body[..nul])
                    && body.get(nul + 1) == Some(&0)
                    && crate::metadata::inflate_zlib_exact(&body[nul + 2..], 16 * 1024 * 1024 + 1)
                        .is_some_and(|text| text.len() <= 16 * 1024 * 1024)
            }
            None => false,
        },
        b"iTXt" => {
            let Some(nul) = body.iter().position(|&b| b == 0) else {
                return false;
            };
            if !png_keyword_ok(&body[..nul]) {
                return false;
            }
            let rest = &body[nul + 1..];
            if rest.len() < 2 || rest[0] > 1 || rest[1] != 0 {
                return false;
            }
            // Language tag and translated keyword, each
            // NUL-terminated, then UTF-8 text (compressed
            // text is not inspected here).
            let Some(lang_end) = rest[2..].iter().position(|&b| b == 0) else {
                return false;
            };
            let lang = &rest[2..2 + lang_end];
            // Language tag: ASCII alphanumerics and hyphens,
            // not leading/trailing hyphen (empty is allowed).
            if !(lang.is_empty()
                || (lang.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
                    && lang.first() != Some(&b'-')
                    && lang.last() != Some(&b'-')))
            {
                return false;
            }
            let after_lang = &rest[2 + lang_end + 1..];
            let Some(trans_end) = after_lang.iter().position(|&b| b == 0) else {
                return false;
            };
            if std::str::from_utf8(&after_lang[..trans_end]).is_err() {
                return false;
            }
            let text = &after_lang[trans_end + 1..];
            if rest[0] == 1 {
                crate::metadata::inflate_zlib_exact(text, 16 * 1024 * 1024 + 1)
                    .is_some_and(|t| t.len() <= 16 * 1024 * 1024 && std::str::from_utf8(&t).is_ok())
            } else {
                std::str::from_utf8(text).is_ok()
            }
        }
        b"iCCP" => crate::metadata::png_iccp_profile_exact(body),
        b"sPLT" => match body.iter().position(|&b| b == 0) {
            // Palette name, sample depth 8/16, whole
            // entries (6/10 bytes), at least one, in
            // decreasing frequency order.
            Some(nul) => {
                let rest = &body[nul + 1..];
                if !png_keyword_ok(&body[..nul])
                    || !matches!(rest.first(), Some(8 | 16))
                    || rest.len() <= 1
                {
                    return false;
                }
                let entry = if rest[0] == 8 { 6 } else { 10 };
                if (rest.len() - 1) % entry != 0 {
                    return false;
                }
                let freq = |e: &[u8]| u16::from_be_bytes([e[entry - 2], e[entry - 1]]);
                rest[1..]
                    .chunks_exact(entry)
                    .map(freq)
                    .collect::<Vec<_>>()
                    .windows(2)
                    .all(|pair| pair[0] >= pair[1])
            }
            None => false,
        },
        b"sTER" => body.len() == 1 && body[0] <= 1,
        b"gIFx" => body.len() >= 11,
        b"oFFs" => body.len() == 9 && body[8] <= 1,
        b"gIFg" => body.len() == 4 && body[0] <= 3 && body[1] <= 1,
        b"gIFt" => {
            // 24-byte plain-text grid header + text; grid
            // fields came from GIF u16s, cells/grid nonzero.
            body.len() >= 24
                && be32(0) <= 65535
                && be32(4) <= 65535
                && (1..=65535).contains(&be32(8))
                && (1..=65535).contains(&be32(12))
                && body[16] > 0
                && body[17] > 0
                && body[24..]
                    .iter()
                    .all(|&b| b == b'\n' || (0x20..=0x7E).contains(&b) || b >= 0xA1)
        }
        b"pCAL" => {
            let Some(nul) = body.iter().position(|&b| b == 0) else {
                return false;
            };
            let rest = &body[nul + 1..];
            if !png_keyword_ok(&body[..nul]) || rest.len() < 11 {
                return false;
            }
            let x0 = i32::from_be_bytes(rest[0..4].try_into().unwrap());
            let x1 = i32::from_be_bytes(rest[4..8].try_into().unwrap());
            let (eq, n) = (rest[8], rest[9] as usize);
            let want = match eq {
                0 => 2,
                1 | 2 => 3,
                3 => 4,
                _ => return false,
            };
            if x0 >= x1 || n != want {
                return false;
            }
            let Some(unit_end) = rest[10..].iter().position(|&b| b == 0) else {
                return false;
            };
            let unit = &rest[10..10 + unit_end];
            if !(unit.is_empty() || png_keyword_ok(unit)) {
                return false;
            }
            let params = &rest[10 + unit_end + 1..];
            let parts: Vec<&[u8]> = params.split(|&b| b == 0).collect();
            parts.len() == n
                && parts.iter().all(|part| {
                    std::str::from_utf8(part)
                        .ok()
                        .and_then(|t| t.parse::<f64>().ok())
                        .is_some_and(|v| v.is_finite())
                        && part.iter().all(|b| {
                            b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'+' | b'e' | b'E')
                        })
                })
        }
        b"sCAL" => {
            if body.len() < 4 || !matches!(body[0], 1 | 2) {
                return false;
            }
            let Some(nul) = body[1..].iter().position(|&b| b == 0) else {
                return false;
            };
            let positive = |part: &[u8]| {
                !part.is_empty()
                    && part.iter().all(|b| {
                        b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-')
                    })
                    && std::str::from_utf8(part)
                        .ok()
                        .and_then(|t| t.parse::<f64>().ok())
                        .is_some_and(|v| v.is_finite() && v > 0.0)
            };
            positive(&body[1..1 + nul]) && positive(&body[1 + nul + 1..])
        }
        b"cLLI" => body.len() == 8 && be32(4) <= be32(0),
        b"tIME" => {
            body.len() == 7 && {
                let year = u16::from_be_bytes([body[0], body[1]]) as u32;
                let (month, day) = (body[2], body[3]);
                let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
                let days = match month {
                    1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
                    4 | 6 | 9 | 11 => 30,
                    2 if leap => 29,
                    2 => 28,
                    _ => 0,
                };
                days > 0 && day >= 1 && day <= days && body[4] < 24 && body[5] < 60 && body[6] <= 60
            }
        }
        _ => true,
    }
}

pub fn png_chunks(data: &[u8]) -> (Vec<PngChunk>, AuditReport) {
    let mut report = AuditReport::new("PNG");
    let mut chunks = Vec::new();
    if !data.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]) {
        report.error("png-bad-signature", "missing PNG signature");
        return (chunks, report);
    }
    let mut pos = 8usize;
    let mut seen_ihdr = false;
    let mut seen_idat = false;
    let mut seen_iend = false;
    let mut seen_plte = false;
    let mut ihdr_dims: Option<(u32, u32)> = None;
    let mut color_type = 0u8;
    let mut bit_depth = 0u8;
    let mut seen_actl = false;
    let mut idat_bytes = 0usize;
    let mut actl_frames: Option<u32> = None;
    let mut seen_singletons: HashSet<[u8; 4]> = HashSet::new();
    let mut idat_ended = false;
    let mut fctl_count = 0u32;
    let mut seq_expected = 0u32;
    let mut prev_kind: [u8; 4] = [0; 4];
    let mut seen_fdat = false;
    let mut plte_entries = 0usize;
    let mut frame_has_data = true;
    let mut splt_names: HashSet<Vec<u8>> = HashSet::new();
    let mut trns_before_plte = false;
    let mut bkgd_before_plte = false;
    let mut interlace = 0u8;
    let mut idat_ranges: Vec<(usize, usize)> = Vec::new();
    // APNG fdAT frames: (frame w, h, payload ranges).
    // Audit inflated IDAT exactly but never fdAT, so a
    // corrupt later frame audited clean.
    let mut fdat_frames: Vec<(u32, u32, Vec<(usize, usize)>)> = Vec::new();
    let mut current_frame: Option<(u32, u32)> = None;
    while pos + 8 <= data.len() {
        let Some(len) = be_u32(data, pos) else { break };
        let kind: [u8; 4] = data[pos + 4..pos + 8].try_into().unwrap();
        if len > 0x7fff_ffff {
            report.error(
                "png-chunk-too-large",
                format!(
                    "chunk {} declares {len} bytes (PNG limit is 2^31-1)",
                    String::from_utf8_lossy(&kind)
                ),
            );
            break;
        }
        let len = len as usize;
        let end = pos + 12 + len;
        if end > data.len() {
            report.error(
                "png-chunk-overruns-file",
                format!(
                    "chunk {} ends at {end}, file is {} bytes",
                    String::from_utf8_lossy(&kind),
                    data.len()
                ),
            );
            break;
        }
        let body = &data[pos + 8..pos + 8 + len];
        let stored = be_u32(data, pos + 8 + len).unwrap_or(0);
        let crc_ok = crc32(&data[pos + 4..pos + 8 + len]) == stored;
        if !crc_ok {
            report.error(
                "png-crc-mismatch",
                format!(
                    "chunk {} CRC does not verify",
                    String::from_utf8_lossy(&kind)
                ),
            );
        }
        if !kind.iter().all(|b| b.is_ascii_alphabetic()) {
            report.error(
                "png-bad-chunk-type",
                format!(
                    "chunk type {} is not four ASCII letters",
                    String::from_utf8_lossy(&kind)
                ),
            );
        }
        // The third type letter is the reserved bit and
        // must be uppercase in every valid PNG.
        if kind[2].is_ascii_lowercase() {
            report.error(
                "png-reserved-bit-chunk-type",
                format!(
                    "chunk type {} violates the reserved bit",
                    String::from_utf8_lossy(&kind)
                ),
            );
        }
        // Singleton chunks: a second PLTE/iCCP/sRGB/gAMA/
        // cHRM/tRNS makes colour/palette facts ambiguous in
        // exactly the way a duplicate IHDR does.
        if matches!(
            &kind,
            b"PLTE"
                | b"iCCP"
                | b"sRGB"
                | b"gAMA"
                | b"cHRM"
                | b"tRNS"
                | b"bKGD"
                | b"pHYs"
                | b"eXIf"
                | b"sBIT"
                | b"hIST"
                | b"cICP"
                | b"mDCv"
                | b"cLLI"
                | b"tIME"
                | b"oFFs"
                | b"pCAL"
                | b"sCAL"
                | b"sTER"
        ) && !seen_singletons.insert(kind)
        {
            report.error(
                "png-duplicate-singleton-chunk",
                format!("second {} chunk", String::from_utf8_lossy(&kind)),
            );
        }
        if seen_idat && &kind != b"IDAT" && &kind != b"IEND" {
            idat_ended = true;
        }
        if &kind == b"IDAT" && idat_ended {
            report.error(
                "png-idat-not-consecutive",
                "IDAT chunks are separated by another chunk",
            );
        }
        // Colour ancillary chunks have exact lengths and
        // must precede PLTE/IDAT: a 0-byte gAMA or 5-byte
        // sRGB after IDAT audited clean while decoders
        // disagree about the colour facts.
        let ancillary_len: Option<usize> = match &kind {
            b"gAMA" => Some(4),
            b"sRGB" => Some(1),
            b"cHRM" => Some(32),
            b"cICP" => Some(4),
            b"mDCv" => Some(24),
            b"cLLI" => Some(8),
            b"pHYs" => Some(9),
            _ => None,
        };
        if let Some(want) = ancillary_len {
            if len != want {
                report.error(
                    "png-bad-ancillary-length",
                    format!(
                        "{} is {len} bytes, not {want}",
                        String::from_utf8_lossy(&kind)
                    ),
                );
            }
            // pHYs may follow PLTE; the colour chunks may not.
            if seen_idat || (seen_plte && &kind != b"pHYs") {
                report.error(
                    "png-ancillary-after-plte-idat",
                    format!("{} appears after PLTE/IDAT", String::from_utf8_lossy(&kind)),
                );
            }
        }
        if &kind == b"pHYs" && len == 9 && body[8] > 1 {
            report.error("png-bad-phys-unit", "pHYs unit specifier > 1");
        }
        // tRNS/bKGD/hIST/sBIT/tIME shapes by colour type:
        // lengths and values no writer produced audited
        // clean (tRNS beside an alpha channel, hIST with
        // no PLTE, sBIT past the bit depth, tIME month 13).
        let channels = match color_type {
            0 => 1,
            2 | 3 => 3,
            4 => 2,
            6 => 4,
            _ => 0,
        };
        match &kind {
            b"tRNS" => {
                if !seen_plte {
                    trns_before_plte = true;
                }
                let want = match color_type {
                    0 => Some(2),
                    2 => Some(6),
                    3 => None,
                    _ => Some(usize::MAX),
                };
                if want == Some(usize::MAX) {
                    report.error("png-trns-forbidden", "tRNS with an alpha channel");
                } else if color_type == 3 {
                    if !seen_plte || len == 0 || len > plte_entries {
                        report.error(
                            "png-bad-trns",
                            format!("tRNS is {len} bytes for {plte_entries} palette entries"),
                        );
                    }
                } else if want.is_some_and(|w| len != w) {
                    report.error("png-bad-trns", format!("tRNS is {len} bytes"));
                } else if bit_depth < 16
                    && body.chunks_exact(2).any(|pair| {
                        u16::from_be_bytes([pair[0], pair[1]]) as u32 >= (1u32 << bit_depth)
                    })
                {
                    report.error("png-bad-trns", "tRNS sample past the bit depth");
                }
                if seen_idat {
                    report.error("png-trns-after-idat", "tRNS after IDAT");
                }
            }
            b"bKGD" => {
                if !seen_plte {
                    bkgd_before_plte = true;
                }
                let want = match color_type {
                    3 => 1,
                    0 | 4 => 2,
                    _ => 6,
                };
                if len != want {
                    report.error(
                        "png-bad-bkgd",
                        format!("bKGD is {len} bytes, not {want} for this colour type"),
                    );
                } else if color_type == 3 && (body[0] as usize) >= plte_entries {
                    report.error("png-bad-bkgd", "bKGD palette index out of range");
                } else if color_type != 3
                    && bit_depth < 16
                    && body.chunks_exact(2).any(|pair| {
                        u16::from_be_bytes([pair[0], pair[1]]) as u32 >= (1u32 << bit_depth)
                    })
                {
                    report.error("png-bad-bkgd", "bKGD sample past the bit depth");
                }
                if seen_idat {
                    report.error("png-bkgd-after-idat", "bKGD after IDAT");
                }
            }
            b"hIST" => {
                if !seen_plte || len != 2 * plte_entries {
                    report.error(
                        "png-bad-hist",
                        format!("hIST is {len} bytes for {plte_entries} palette entries"),
                    );
                }
                if seen_idat {
                    report.error("png-hist-after-idat", "hIST after IDAT");
                }
            }
            b"sBIT" => {
                let max_bit = if color_type == 3 { 8 } else { bit_depth };
                if len != channels || body.iter().any(|&v| v == 0 || v > max_bit) {
                    report.error(
                        "png-bad-sbit",
                        format!("sBIT {body:?} for colour type {color_type} depth {bit_depth}"),
                    );
                }
                if seen_plte || seen_idat {
                    report.error("png-sbit-after-plte-idat", "sBIT after PLTE/IDAT");
                }
            }
            b"tIME" => {
                let valid = len == 7 && {
                    let year = u16::from_be_bytes([body[0], body[1]]) as u32;
                    let (month, day) = (body[2], body[3]);
                    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
                    let days = match month {
                        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
                        4 | 6 | 9 | 11 => 30,
                        2 if leap => 29,
                        2 => 28,
                        _ => 0,
                    };
                    days > 0
                        && day >= 1
                        && day <= days
                        && body[4] < 24
                        && body[5] < 60
                        && body[6] <= 60
                };
                if !valid {
                    report.error("png-bad-time", "tIME is not a valid calendar time");
                }
            }
            _ => {}
        }
        if matches!(
            &kind,
            b"gAMA"
                | b"pHYs"
                | b"cHRM"
                | b"cICP"
                | b"mDCv"
                | b"tEXt"
                | b"zTXt"
                | b"iTXt"
                | b"iCCP"
                | b"sPLT"
                | b"oFFs"
                | b"gIFg"
                | b"gIFt"
                | b"pCAL"
                | b"sCAL"
                | b"cLLI"
                | b"tIME"
                | b"sTER"
                | b"gIFx"
        ) && !png_ancillary_value_ok(&kind, body)
        {
            report.error(
                "png-bad-ancillary-value",
                format!(
                    "{} chunk value is not a valid {}",
                    String::from_utf8_lossy(&kind),
                    String::from_utf8_lossy(&kind)
                ),
            );
        }
        if &kind == b"eXIf" && seen_idat {
            report.error("png-exif-after-idat", "eXIf chunk after IDAT");
        }
        if seen_idat
            && matches!(
                &kind,
                b"sPLT" | b"oFFs" | b"pCAL" | b"sCAL" | b"sTER" | b"gIFg" | b"gIFt" | b"gIFx"
            )
        {
            report.error(
                "png-ancillary-after-idat",
                format!("{} appears after IDAT", String::from_utf8_lossy(&kind)),
            );
        }
        if &kind == b"iCCP" && (seen_plte || seen_idat) {
            report.error("png-iccp-after-plte-idat", "iCCP appears after PLTE/IDAT");
        }
        if &kind == b"pCAL" && seen_plte {
            report.error("png-pcal-after-plte", "pCAL appears after PLTE");
        }
        if &kind == b"sPLT" {
            if let Some(nul) = body.iter().position(|&b| b == 0) {
                if !splt_names.insert(body[..nul].to_vec()) {
                    report.error(
                        "png-duplicate-splt-name",
                        "second sPLT chunk with the same palette name",
                    );
                }
            }
        }
        if &kind == b"sRGB" && len == 1 && body[0] > 3 {
            report.error("png-bad-srgb-intent", "sRGB rendering intent > 3");
        }
        if &kind == b"cICP"
            && (seen_singletons.contains(b"iCCP") || seen_singletons.contains(b"sRGB"))
        {
            report.error(
                "png-cicp-colour-conflict",
                "cICP coexists with iCCP/sRGB colour description",
            );
        }
        if matches!(&kind, b"iCCP" | b"sRGB") && seen_singletons.contains(b"cICP") {
            report.error(
                "png-cicp-colour-conflict",
                "iCCP/sRGB coexists with cICP colour description",
            );
        }
        if chunks.is_empty() && &kind != b"IHDR" {
            report.error(
                "png-ihdr-not-first",
                format!(
                    "first chunk is {}, not IHDR",
                    String::from_utf8_lossy(&kind)
                ),
            );
        }
        match &kind {
            b"IHDR" => {
                if seen_ihdr {
                    report.error("png-duplicate-ihdr", "second IHDR chunk");
                }
                seen_ihdr = true;
                if len != 13 {
                    report.error(
                        "png-bad-ihdr-length",
                        format!("IHDR is {len} bytes, not 13"),
                    );
                } else {
                    let w = be_u32(body, 0).unwrap_or(0) as u64;
                    let h = be_u32(body, 4).unwrap_or(0) as u64;
                    ihdr_dims = Some((w as u32, h as u32));
                    check_pixel_claim(&mut report, "PNG IHDR", w, h);
                    let depth = body[8];
                    bit_depth = depth;
                    color_type = body[9];
                    interlace = body[12];
                    let depth_ok = match color_type {
                        0 => matches!(depth, 1 | 2 | 4 | 8 | 16),
                        2 | 4 | 6 => matches!(depth, 8 | 16),
                        3 => matches!(depth, 1 | 2 | 4 | 8),
                        _ => false,
                    };
                    if !depth_ok {
                        report.error(
                            "png-bad-ihdr-format",
                            format!(
                                "bit depth {depth} / color type {color_type} is not a PNG format"
                            ),
                        );
                    }
                    if body[10] != 0 || body[11] != 0 || body[12] > 1 {
                        report.error(
                            "png-bad-ihdr-methods",
                            "compression/filter/interlace method bytes are invalid",
                        );
                    }
                }
            }
            b"PLTE" => {
                // tRNS/bKGD must follow PLTE when present.
                if trns_before_plte {
                    report.error("png-trns-before-plte", "tRNS appears before PLTE");
                }
                if bkgd_before_plte {
                    report.error("png-bkgd-before-plte", "bKGD appears before PLTE");
                }
                seen_plte = true;
                plte_entries = len / 3;
                if len % 3 != 0 || len == 0 || len > 768 {
                    report.error("png-bad-plte", format!("PLTE is {len} bytes"));
                }
                // PLTE is forbidden for grayscale (0/4) and
                // may not carry more entries than the bit
                // depth can index.
                if matches!(color_type, 0 | 4) {
                    report.error("png-plte-forbidden", "PLTE in a grayscale image");
                }
                if bit_depth > 0 && bit_depth < 8 && len / 3 > (1usize << bit_depth) {
                    report.error(
                        "png-plte-too-many-entries",
                        format!("PLTE has {} entries at bit depth {bit_depth}", len / 3),
                    );
                }
                if seen_idat {
                    report.error("png-plte-after-idat", "PLTE appears after IDAT");
                }
            }
            b"IDAT" => {
                seen_idat = true;
                idat_bytes += len;
                if len > 0 {
                    idat_ranges.push((pos + 8, pos + 8 + len));
                }
                if fctl_count > 0 && len > 0 {
                    frame_has_data = true;
                }
            }
            b"IEND" => {
                seen_iend = true;
                if len != 0 {
                    report.warning("png-nonempty-iend", "IEND carries data");
                }
            }
            b"acTL" => {
                if seen_actl {
                    report.error("png-duplicate-actl", "second acTL chunk");
                }
                seen_actl = true;
                if seen_idat {
                    report.error("png-actl-after-idat", "acTL must precede IDAT");
                }
                if seen_plte {
                    report.error("png-actl-after-plte", "acTL must precede PLTE");
                }
                if len == 8 {
                    actl_frames = be_u32(body, 0);
                    if actl_frames == Some(0) {
                        report.error("png-actl-zero-frames", "acTL declares zero frames");
                    }
                } else {
                    report.error("png-bad-actl-length", format!("acTL is {len} bytes, not 8"));
                }
            }
            b"fcTL" => {
                // seen_actl, not a scan of prior chunks:
                // the scan made fcTL-dense files quadratic.
                if !seen_actl {
                    report.error("png-fctl-without-actl", "fcTL without acTL");
                }
                if fctl_count > 0 && !frame_has_data {
                    report.error(
                        "png-apng-frame-without-data",
                        "APNG frame has no IDAT/fdAT data",
                    );
                }
                frame_has_data = false;
                fctl_count += 1;
                if len == 26 {
                    let seq = be_u32(body, 0).unwrap_or(0);
                    if seq != seq_expected {
                        report.error(
                            "png-apng-sequence-gap",
                            format!("fcTL sequence {seq}, expected {seq_expected}"),
                        );
                    }
                    seq_expected = seq.wrapping_add(1);
                    let (w, h) = (be_u32(body, 4).unwrap_or(0), be_u32(body, 8).unwrap_or(0));
                    if w == 0 || h == 0 {
                        report.error("png-apng-zero-frame", "fcTL frame has a zero dimension");
                    }
                    // The frame rectangle must lie on the
                    // IHDR canvas.
                    let (x, y) = (be_u32(body, 12).unwrap_or(0), be_u32(body, 16).unwrap_or(0));
                    if let Some((canvas_w, canvas_h)) = ihdr_dims {
                        if x as u64 + w as u64 > canvas_w as u64
                            || y as u64 + h as u64 > canvas_h as u64
                        {
                            report.error(
                                "png-apng-frame-outside-canvas",
                                format!(
                                    "fcTL frame {w}x{h} at ({x},{y}) escapes {canvas_w}x{canvas_h} canvas"
                                ),
                            );
                        }
                    }
                    // fcTL before IDAT makes the default
                    // image frame 1: it must be the full
                    // canvas at (0,0), as the player requires.
                    if fctl_count == 1 && !seen_idat {
                        if let Some((canvas_w, canvas_h)) = ihdr_dims {
                            if x != 0 || y != 0 || w != canvas_w || h != canvas_h {
                                report.error(
                                    "png-apng-first-frame-subrect",
                                    "first fcTL before IDAT is not the full canvas",
                                );
                            }
                        }
                    }
                    current_frame = Some((w, h));
                    if body[24] > 2 || body[25] > 1 {
                        report.error(
                            "png-apng-bad-ops",
                            format!("dispose {} / blend {} out of range", body[24], body[25]),
                        );
                    }
                } else {
                    report.error(
                        "png-bad-fctl-length",
                        format!("fcTL is {len} bytes, not 26"),
                    );
                }
            }
            b"fdAT" => {
                // fdAT belongs to an APNG frame: without
                // acTL/fcTL it is orphan data no decoder
                // frame owns.
                if actl_frames.is_none() || fctl_count == 0 {
                    report.error("png-orphan-fdat", "fdAT without acTL/fcTL frame state");
                }
                if seen_fdat && &prev_kind != b"fdAT" && &prev_kind != b"fcTL" {
                    report.error(
                        "png-fdat-not-consecutive",
                        "fdAT chunks of one frame are separated by another chunk",
                    );
                }
                seen_fdat = true;
                if len > 4 {
                    frame_has_data = true;
                    if let Some((fw, fh)) = current_frame {
                        let range = (pos + 12, pos + 8 + len);
                        match fdat_frames.last_mut() {
                            Some((lw, lh, ranges))
                                if *lw == fw && *lh == fh && &prev_kind == b"fdAT" =>
                            {
                                ranges.push(range);
                            }
                            _ => fdat_frames.push((fw, fh, vec![range])),
                        }
                    }
                }
                if len < 4 {
                    report.error("png-bad-fdat", "fdAT too short for its sequence number");
                } else {
                    let seq = be_u32(body, 0).unwrap_or(0);
                    if seq != seq_expected {
                        report.error(
                            "png-apng-sequence-gap",
                            format!("fdAT sequence {seq}, expected {seq_expected}"),
                        );
                    }
                    seq_expected = seq.wrapping_add(1);
                }
            }
            b"iCCP" if seen_singletons.contains(b"sRGB") => {
                report.error(
                    "png-iccp-srgb-conflict",
                    "iCCP and sRGB chunks both present (spec: at most one)",
                );
                report.info("png-icc-present", "iCCP chunk present");
            }
            b"sRGB" if seen_singletons.contains(b"iCCP") => {
                report.error(
                    "png-iccp-srgb-conflict",
                    "iCCP and sRGB chunks both present (spec: at most one)",
                );
            }
            b"eXIf" => {
                report.info("png-exif-present", "eXIf chunk present");
                if audit_exif_tiff(body).has_errors() {
                    report.error(
                        "png-exif-subaudit",
                        "eXIf chunk is not a well-formed TIFF blob",
                    );
                }
            }
            b"iTXt" | b"tEXt" | b"zTXt" => {
                report.info("png-text-present", "text chunk present (may carry XMP)");
                // XMP-carrying text chunks get the packet
                // sub-audit: garbage XMP audited clean.
                if body.starts_with(b"XML:com.adobe.xmp\0") {
                    let rest = &body[b"XML:com.adobe.xmp\0".len()..];
                    let packet: Option<Vec<u8>> =
                        match &kind {
                            b"tEXt" => Some(rest.to_vec()),
                            b"zTXt" => rest.split_first().filter(|(m, _)| **m == 0).and_then(
                                |(_, stream)| {
                                    crate::metadata::inflate_zlib_exact(
                                        stream,
                                        crate::metadata::MAX_XMP_BYTES + 1,
                                    )
                                },
                            ),
                            _ => {
                                // iTXt: flag, method, language\0,
                                // translated\0, text.
                                let parse = |rest: &[u8]| -> Option<Vec<u8>> {
                                    if rest.len() < 2 || rest[1] != 0 {
                                        return None;
                                    }
                                    let compressed = rest[0] != 0;
                                    let rest = &rest[2..];
                                    let lang_end = rest.iter().position(|&b| b == 0)?;
                                    let rest = &rest[lang_end + 1..];
                                    let trans_end = rest.iter().position(|&b| b == 0)?;
                                    let text = &rest[trans_end + 1..];
                                    if compressed {
                                        crate::metadata::inflate_zlib_exact(
                                            text,
                                            crate::metadata::MAX_XMP_BYTES + 1,
                                        )
                                    } else {
                                        Some(text.to_vec())
                                    }
                                };
                                parse(rest)
                            }
                        };
                    let ok = packet.is_some_and(|packet| {
                        std::str::from_utf8(&packet)
                            .is_ok_and(|xml| !audit_xmp_packet(xml).has_errors())
                    });
                    if !ok {
                        report.error(
                            "png-xmp-subaudit",
                            "XMP text chunk is not a well-formed XMP packet",
                        );
                    }
                }
            }
            b"iCCP" => report.info("png-icc-present", "iCCP chunk present"),
            b"sRGB" | b"gAMA" | b"cHRM" | b"tRNS" | b"bKGD" | b"pHYs" => {}
            _ => {
                // Unknown critical chunk (uppercase first letter)
                // is a hard error per PNG spec.
                if kind[0].is_ascii_uppercase() {
                    report.error(
                        "png-unknown-critical-chunk",
                        format!("unknown critical chunk {}", String::from_utf8_lossy(&kind)),
                    );
                }
            }
        }
        prev_kind = kind;
        chunks.push(PngChunk {
            kind,
            data: pos + 8..pos + 8 + len,
            crc_ok,
        });
        pos = end;
        if seen_iend {
            break;
        }
        if chunks.len() > 100_000 {
            report.error(
                "png-many-chunks",
                "over 100000 chunks; audit walk stopped (incomplete audit)",
            );
            break;
        }
    }
    if !seen_ihdr {
        report.error("png-missing-ihdr", "no IHDR chunk");
    }
    if color_type == 3 && !seen_plte {
        report.error("png-missing-plte", "palette image without PLTE");
    }
    if !seen_idat {
        report.error("png-missing-idat", "no IDAT chunk (no pixel data)");
    } else if idat_bytes == 0 {
        report.error("png-empty-idat", "IDAT chunks carry no pixel data");
    }
    if !seen_iend {
        report.error("png-missing-iend", "no IEND chunk (truncated?)");
    } else if pos < data.len() {
        report.warning(
            "png-trailing-after-iend",
            format!("{} byte(s) after IEND", data.len() - pos),
        );
    }
    if actl_frames.is_some() && fctl_count > 0 && !frame_has_data {
        report.error(
            "png-apng-frame-without-data",
            "last APNG frame has no IDAT/fdAT data",
        );
    }
    if let Some(frames) = actl_frames {
        if frames != fctl_count {
            report.error(
                "png-apng-frame-count-mismatch",
                format!("acTL declares {frames} frames, {fctl_count} fcTL present"),
            );
        }
    }
    // Palette indices past PLTE: bounded inflate + unfilter
    // of the IDAT stream (the TIFF audit's pixel budget;
    // past it the audit is explicitly incomplete).
    if !idat_ranges.is_empty() && (color_type != 3 || (seen_plte && plte_entries > 0)) {
        if let Some((w, h)) = ihdr_dims {
            const MAX_AUDIT_PIXELS: u64 = 16_777_216;
            if w as u64 * h as u64 > MAX_AUDIT_PIXELS {
                report.error(
                    "png-audit-pixel-budget",
                    format!(
                        "image {w}x{h} exceeds the {MAX_AUDIT_PIXELS}-pixel audit budget (incomplete audit)"
                    ),
                );
            } else if let Some(expected) =
                crate::metadata::png_raw_size(w, h, bit_depth, color_type, interlace)
            {
                let mut stream = Vec::new();
                for &(start, end) in &idat_ranges {
                    stream.extend_from_slice(&data[start..end]);
                }
                match crate::metadata::inflate_zlib_exact(&stream, expected + 1) {
                    Some(raw) if raw.len() == expected => {
                        // Filter bytes must be 0..=4 per row.
                        let mut off = 0usize;
                        'rows: for (row_len, repeat) in
                            crate::metadata::png_row_lens(w, h, bit_depth, color_type, interlace)
                        {
                            for _ in 0..repeat {
                                if raw.get(off).is_none_or(|&f| f > 4) {
                                    report.error(
                                        "png-bad-filter-byte",
                                        "IDAT row filter byte is not 0..=4",
                                    );
                                    break 'rows;
                                }
                                off += row_len; // row_len includes filter byte
                            }
                        }
                        if color_type == 3
                            && !crate::metadata::png_palette_indices_ok(
                                &raw,
                                w,
                                h,
                                bit_depth,
                                interlace,
                                plte_entries,
                            )
                        {
                            report.error(
                                "png-palette-index-out-of-range",
                                format!("pixel index past the {plte_entries}-entry PLTE palette"),
                            );
                        }
                    }
                    _ => report.error(
                        "png-idat-not-exact",
                        "IDAT stream does not inflate to exactly the declared raw size",
                    ),
                }
            }
        }
    }
    // fdAT streams inflate exactly to their fcTL frame
    // geometry, under the same aggregate pixel budget
    // as the IDAT audit.
    {
        const MAX_AUDIT_PIXELS: u64 = 16_777_216;
        let mut budget: u64 = 0;
        for (fw, fh, ranges) in &fdat_frames {
            budget = budget.saturating_add(*fw as u64 * *fh as u64);
            if budget > MAX_AUDIT_PIXELS {
                report.error(
                    "png-audit-pixel-budget",
                    "APNG frames exceed the audit pixel budget (incomplete audit)",
                );
                break;
            }
            let Some(expected) =
                crate::metadata::png_raw_size(*fw, *fh, bit_depth, color_type, interlace)
            else {
                continue;
            };
            let mut stream = Vec::new();
            for &(start, end) in ranges {
                stream.extend_from_slice(&data[start..end]);
            }
            match crate::metadata::inflate_zlib_exact(&stream, expected + 1) {
                Some(raw) if raw.len() == expected => {
                    let mut off = 0usize;
                    'frows: for (row_len, repeat) in
                        crate::metadata::png_row_lens(*fw, *fh, bit_depth, color_type, interlace)
                    {
                        for _ in 0..repeat {
                            if raw.get(off).is_none_or(|&f| f > 4) {
                                report.error(
                                    "png-bad-filter-byte",
                                    "fdAT row filter byte is not 0..=4",
                                );
                                break 'frows;
                            }
                            off += row_len;
                        }
                    }
                }
                _ => report.error(
                    "png-fdat-not-exact",
                    "fdAT stream does not inflate to exactly the fcTL frame raw size",
                ),
            }
        }
    }
    (chunks, report)
}

pub fn audit_png(data: &[u8]) -> AuditReport {
    png_chunks(data).1
}

// ---------------------------------------------------------------- WebP

/// Strict WebP container walk: RIFF declared size vs actual,
/// chunk bounds and even-padding, VP8X feature flags vs the
/// chunks actually present (a flag claiming EXIF/XMP/ICC/
/// animation with no such chunk — or the reverse — is exactly
/// the false-ready shape a privacy UI must not trust).
/// Declared dimensions of a VP8/VP8L image chunk from
/// its bitstream header, or None when the header is
/// not a keyframe/lossless signature at all. Presence
/// of the chunk alone audited empty/bad payloads clean
/// and let ANMF rects hide a huge inner image from
/// the animation pixel budget.
pub(crate) fn webp_image_dims(kind: &[u8; 4], body: &[u8]) -> Option<(u64, u64)> {
    match kind {
        b"VP8 " => {
            // Frame tag: keyframe, version 0..=3, show_frame
            // set, first-partition length inside the chunk.
            let tag = if body.len() >= 3 {
                body[0] as u32 | (body[1] as u32) << 8 | (body[2] as u32) << 16
            } else {
                0
            };
            let partition = (tag >> 5) as usize;
            if body.len() < 10
                || body[0] & 1 != 0
                || (body[0] >> 1) & 0x07 > 3
                || body[0] & 0x10 == 0
                || partition == 0
                || partition > body.len() - 10
                || body[3..6] != [0x9D, 0x01, 0x2A]
            {
                return None;
            }
            let w = u16::from_le_bytes([body[6], body[7]]) & 0x3FFF;
            let h = u16::from_le_bytes([body[8], body[9]]) & 0x3FFF;
            (w > 0 && h > 0).then_some((w as u64, h as u64))
        }
        b"VP8L" => {
            if body.len() < 5 || body[0] != 0x2F {
                return None;
            }
            let bits = u32::from_le_bytes(body[1..5].try_into().unwrap());
            if bits >> 29 != 0 {
                return None; // version must be 0
            }
            Some((
                (bits & 0x3FFF) as u64 + 1,
                ((bits >> 14) & 0x3FFF) as u64 + 1,
            ))
        }
        _ => None,
    }
}

/// ALPH header byte: compression 0/1 (bit 0), filter
/// 0..=3 (bits 2-3), preprocessing 0/1 (bit 4), the rest
/// reserved zero; plus at least one alpha data byte.
pub(crate) fn webp_alph_ok(body: &[u8]) -> bool {
    body.len() >= 2 && body[0] & 0b1110_0010 == 0
}

pub fn audit_webp(data: &[u8]) -> AuditReport {
    let mut report = AuditReport::new("WebP");
    if data.len() < 12 || &data[0..4] != b"RIFF" || &data[8..12] != b"WEBP" {
        report.error("webp-bad-riff", "missing RIFF/WEBP header");
        return report;
    }
    let riff_size = le_u32(data, 4).unwrap_or(0) as u64;
    if riff_size + 8 != data.len() as u64 {
        report.error(
            "webp-riff-size-mismatch",
            format!(
                "RIFF size field implies {} bytes, file is {}",
                riff_size + 8,
                data.len()
            ),
        );
    }
    let mut pos = 12usize;
    let mut vp8x_flags: Option<u8> = None;
    let mut vp8x_canvas: Option<(u64, u64)> = None;
    let mut have = HashSet::new();
    let mut first = true;
    let mut seen_image = false;
    let mut seen_anim = false;
    let mut seen_anmf = false;
    let mut metadata_after_anmf = false;
    let mut frame_alpha = false;
    let mut still_alpha = false;
    while pos + 8 <= data.len() {
        let kind: [u8; 4] = data[pos..pos + 4].try_into().unwrap();
        let len = le_u32(data, pos + 4).unwrap_or(0) as usize;
        let end = pos + 8 + len + (len & 1);
        if end > data.len() {
            report.error(
                "webp-chunk-overruns-file",
                format!(
                    "chunk {} ends at {end}, file is {} bytes",
                    String::from_utf8_lossy(&kind),
                    data.len()
                ),
            );
            break;
        }
        let body = &data[pos + 8..pos + 8 + len];
        if !kind.iter().all(|b| (0x20..=0x7E).contains(b)) {
            report.error(
                "webp-bad-fourcc",
                "chunk id is not printable ASCII".to_string(),
            );
        }
        if &kind == b"ALPH" {
            still_alpha = true;
            if !webp_alph_ok(body) {
                report.error(
                    "webp-bad-alph",
                    "ALPH header byte has reserved/compression bits set or no alpha data",
                );
            }
            if seen_image || seen_anmf {
                report.error("webp-alph-after-image", "ALPH chunk after the image chunk");
            }
        }
        if matches!(&kind, b"EXIF" | b"XMP " | b"ICCP") && len == 0 {
            report.error(
                "webp-empty-metadata-chunk",
                format!("{} chunk is empty", String::from_utf8_lossy(&kind)),
            );
        }
        if first && !matches!(&kind, b"VP8 " | b"VP8L" | b"VP8X") {
            report.error(
                "webp-bad-first-chunk",
                format!(
                    "first chunk is {}, not VP8/VP8L/VP8X",
                    String::from_utf8_lossy(&kind)
                ),
            );
        }
        if len % 2 == 1 && data.get(pos + 8 + len).is_some_and(|&b| b != 0) {
            report.error(
                "webp-nonzero-padding",
                format!(
                    "{} chunk pad byte is not zero",
                    String::from_utf8_lossy(&kind)
                ),
            );
        }
        if matches!(
            &kind,
            b"VP8X" | b"VP8 " | b"VP8L" | b"ICCP" | b"EXIF" | b"XMP " | b"ANIM" | b"ALPH"
        ) && have.contains(&kind)
        {
            report.error(
                "webp-duplicate-chunk",
                format!(
                    "second {} chunk; readers disagree on which wins",
                    String::from_utf8_lossy(&kind)
                ),
            );
        }
        if &kind == b"VP8X" && !first {
            report.error("webp-vp8x-not-first", "VP8X is not the first chunk");
        }
        if matches!(&kind, b"VP8 " | b"VP8L") {
            if seen_image {
                report.error(
                    "webp-multiple-image-chunks",
                    "more than one VP8/VP8L image chunk",
                );
            }
            seen_image = true;
            if &kind == b"VP8L"
                && body.len() >= 5
                && (u32::from_le_bytes(body[1..5].try_into().unwrap()) >> 28) & 1 != 0
            {
                still_alpha = true;
            }
            match webp_image_dims(&kind, body) {
                None => report.error(
                    "webp-bad-image-header",
                    format!(
                        "{} chunk has no valid bitstream header",
                        String::from_utf8_lossy(&kind)
                    ),
                ),
                Some((w, h)) => {
                    // Simple (no VP8X) images get the
                    // same pixel-claim cap as the canvas.
                    if vp8x_canvas.is_none() {
                        check_pixel_claim(&mut report, "WebP image", w, h);
                    }
                    if let Some((canvas_w, canvas_h)) = vp8x_canvas {
                        if (w, h) != (canvas_w, canvas_h) {
                            report.error(
                                "webp-image-canvas-mismatch",
                                format!(
                                    "image header {w}x{h} vs VP8X canvas {canvas_w}x{canvas_h}"
                                ),
                            );
                        }
                    }
                }
            }
        }
        if &kind == b"ICCP" && (seen_image || seen_anim || seen_anmf) {
            report.error(
                "webp-iccp-after-image",
                "ICCP chunk after the image/animation chunks",
            );
        }
        // EXIF/XMP payload sub-audit, as in PNG/JPEG.
        if &kind == b"EXIF" && audit_exif_tiff(body).has_errors() {
            report.error(
                "webp-exif-subaudit",
                "EXIF chunk is not a well-formed TIFF blob",
            );
        }
        if &kind == b"XMP " {
            let ok = std::str::from_utf8(body).is_ok_and(|xml| !audit_xmp_packet(xml).has_errors());
            if !ok {
                report.error(
                    "webp-xmp-subaudit",
                    "XMP chunk is not a well-formed XMP packet",
                );
            }
        }
        if &kind == b"ICCP" && !crate::metadata::profile_exact(body) {
            report.error(
                "webp-iccp-not-exact",
                "ICCP chunk is not exactly its declared ICC profile",
            );
        }
        if matches!(&kind, b"EXIF" | b"XMP ") && seen_anmf {
            metadata_after_anmf = true;
        }
        if matches!(&kind, b"EXIF" | b"XMP ") && !seen_image && !seen_anmf {
            report.error(
                "webp-metadata-before-image",
                format!(
                    "{} chunk before the image chunk (spec order is after)",
                    String::from_utf8_lossy(&kind)
                ),
            );
        }
        if &kind == b"ANIM" {
            seen_anim = true;
            if len != 6 {
                report.error(
                    "webp-bad-anim-length",
                    format!("ANIM is {len} bytes, not 6"),
                );
            }
            if seen_anmf {
                report.error("webp-anim-after-anmf", "ANIM chunk after ANMF frames");
            }
        }
        if &kind == b"ANMF" {
            if metadata_after_anmf {
                report.error(
                    "webp-metadata-between-frames",
                    "EXIF/XMP chunk between ANMF frames (spec order is after all frames)",
                );
                metadata_after_anmf = false;
            }
            seen_anmf = true;
            if !seen_anim {
                report.error("webp-anmf-without-anim", "ANMF frame without an ANIM chunk");
            }
            // Frame header geometry/flags the animation
            // preflight already enforces: audit recorded
            // only presence, so an off-canvas frame with
            // reserved flags and no image audited clean.
            if len < 16 {
                report.error(
                    "webp-bad-anmf-length",
                    format!("ANMF is {len} bytes, frame header is 16"),
                );
            } else {
                if body[15] & !0b11 != 0 {
                    report.error(
                        "webp-anmf-reserved-flags",
                        format!("ANMF reserved flag bits set: {:#010b}", body[15]),
                    );
                }
                let le24 = |at: usize| {
                    body[at] as u64 | (body[at + 1] as u64) << 8 | (body[at + 2] as u64) << 16
                };
                let (fx, fy) = (le24(0) * 2, le24(3) * 2);
                let (fw, fh) = (le24(6) + 1, le24(9) + 1);
                if let Some((canvas_w, canvas_h)) = vp8x_canvas {
                    if fx + fw > canvas_w || fy + fh > canvas_h {
                        report.error(
                            "webp-anmf-outside-canvas",
                            format!(
                                "ANMF frame {fw}x{fh} at ({fx},{fy}) escapes {canvas_w}x{canvas_h} canvas"
                            ),
                        );
                    }
                }
                // A frame is an optional ALPH plus exactly
                // one VP8/VP8L image sub-chunk: duplicates
                // and nested metadata (EXIF) audited clean
                // while readers last-win or leak them.
                let mut sub = &body[16..];
                let (mut images, mut alphs) = (0usize, 0usize);
                while sub.len() >= 8 {
                    let sub_kind: [u8; 4] = sub[0..4].try_into().unwrap();
                    let sub_len = le_u32(sub, 4).unwrap_or(0) as usize;
                    let sub_end = 8 + sub_len + (sub_len & 1);
                    if sub_end > sub.len() {
                        report.error(
                            "webp-anmf-subchunk-overruns",
                            "ANMF sub-chunk past the frame end",
                        );
                        break;
                    }
                    if sub_len % 2 == 1 && sub[8 + sub_len] != 0 {
                        report.error(
                            "webp-nonzero-padding",
                            "ANMF sub-chunk pad byte is not zero",
                        );
                    }
                    match &sub_kind {
                        b"VP8 " | b"VP8L" => {
                            images += 1;
                            if &sub_kind == b"VP8L"
                                && sub_len >= 5
                                && sub[8] == 0x2F
                                && u32::from_le_bytes(sub[9..13].try_into().unwrap()) >> 28 & 1 != 0
                            {
                                frame_alpha = true;
                            }
                            match webp_image_dims(&sub_kind, &sub[8..8 + sub_len]) {
                                Some((w, h)) if (w, h) == (fw, fh) => {}
                                _ => report.error(
                                    "webp-anmf-image-header-mismatch",
                                    "ANMF image header does not match the frame rectangle",
                                ),
                            }
                        }
                        b"ALPH" => {
                            alphs += 1;
                            frame_alpha = true;
                            if !webp_alph_ok(&sub[8..8 + sub_len]) {
                                report.error(
                                    "webp-bad-alph",
                                    "ANMF ALPH sub-chunk header is malformed",
                                );
                            }
                            if images > 0 {
                                report.error(
                                    "webp-anmf-alph-after-image",
                                    "ALPH sub-chunk after the frame image",
                                );
                            }
                        }
                        _ => report.error(
                            "webp-anmf-unknown-subchunk",
                            format!(
                                "ANMF carries a {} sub-chunk",
                                String::from_utf8_lossy(&sub_kind)
                            ),
                        ),
                    }
                    sub = &sub[sub_end..];
                }
                if images == 0 {
                    report.error(
                        "webp-anmf-no-image",
                        "ANMF frame carries no VP8/VP8L image sub-chunk",
                    );
                }
                if images > 1 || alphs > 1 {
                    report.error(
                        "webp-anmf-duplicate-image",
                        "ANMF frame carries duplicate image/alpha sub-chunks",
                    );
                }
                if !sub.is_empty() {
                    report.error(
                        "webp-anmf-trailing-bytes",
                        "ANMF frame has trailing bytes past its sub-chunks",
                    );
                }
            }
        }
        first = false;
        match &kind {
            b"VP8X" => {
                if len != 10 {
                    report.error(
                        "webp-bad-vp8x-length",
                        format!("VP8X is {len} bytes, not 10"),
                    );
                } else {
                    vp8x_flags = Some(body[0]);
                    let w = (body[4] as u64 | (body[5] as u64) << 8 | (body[6] as u64) << 16) + 1;
                    let h = (body[7] as u64 | (body[8] as u64) << 8 | (body[9] as u64) << 16) + 1;
                    vp8x_canvas = Some((w, h));
                    check_pixel_claim(&mut report, "WebP VP8X canvas", w, h);
                    if body[1] != 0 || body[2] != 0 || body[3] != 0 {
                        report.error(
                            "webp-vp8x-reserved-bytes",
                            "VP8X reserved bytes are not zero",
                        );
                    }
                    if body[0] & 0b1100_0001 != 0 {
                        report.error(
                            "webp-vp8x-reserved-flags",
                            format!("VP8X reserved flag bits set: {:#010b}", body[0]),
                        );
                    }
                }
            }
            b"EXIF" => report.info("webp-exif-present", "EXIF chunk present"),
            b"XMP " => report.info("webp-xmp-present", "XMP chunk present"),
            b"ICCP" => report.info("webp-icc-present", "ICCP chunk present"),
            _ => {}
        }
        have.insert(kind);
        pos = end;
    }
    if pos != data.len() {
        report.error(
            "webp-trailing-bytes",
            format!("{} unparsed byte(s) at end of RIFF", data.len() - pos),
        );
    }
    if seen_anim && !seen_anmf {
        report.error("webp-anim-without-anmf", "ANIM chunk with no ANMF frames");
    }
    if vp8x_flags.is_none()
        && [b"EXIF", b"XMP ", b"ICCP", b"ALPH", b"ANIM", b"ANMF"]
            .iter()
            .any(|kind| have.contains(*kind))
    {
        report.error(
            "webp-extended-chunk-without-vp8x",
            "EXIF/XMP/ICCP/ALPH/ANIM/ANMF chunk in a simple WebP with no VP8X header",
        );
    }
    if have.contains(b"ALPH") && have.contains(b"VP8L") {
        report.error(
            "webp-alph-with-vp8l",
            "ALPH chunk beside VP8L (lossless alpha is in the bitstream)",
        );
    }
    if seen_anim && seen_image {
        report.error(
            "webp-still-and-anim",
            "top-level still image chunk coexists with ANIM frames",
        );
    }
    if !seen_image && !seen_anmf {
        report.error("webp-no-image-chunk", "no VP8/VP8L/ANMF image data");
    }
    if let Some(flags) = vp8x_flags {
        if flags & 0x10 != 0 && !still_alpha && !frame_alpha {
            report.error(
                "webp-alpha-flag-without-alpha",
                "VP8X claims alpha but no ALPH chunk, VP8L alpha bit, or frame alpha",
            );
        }
        if flags & 0x10 == 0 && (frame_alpha || still_alpha) {
            report.error(
                "webp-frame-alpha-without-flag",
                "image carries alpha but the VP8X alpha flag is clear",
            );
        }
        // VP8X flags: ICC 0x20, alpha 0x10, EXIF 0x08,
        // XMP 0x04, animation 0x02.
        for (bit, kind, name) in [
            (0x20u8, *b"ICCP", "ICC"),
            (0x08, *b"EXIF", "EXIF"),
            (0x04, *b"XMP ", "XMP"),
            (0x02, *b"ANIM", "animation"),
        ] {
            let claimed = flags & bit != 0;
            let present = have.contains(&kind);
            if claimed && !present {
                report.error(
                    "webp-vp8x-flag-without-chunk",
                    format!(
                        "VP8X claims {name} but no {} chunk is present",
                        String::from_utf8_lossy(&kind)
                    ),
                );
            }
            if present && !claimed {
                report.error(
                    "webp-chunk-without-vp8x-flag",
                    format!(
                        "{} chunk present but VP8X {name} flag is clear",
                        String::from_utf8_lossy(&kind)
                    ),
                );
            }
        }
    }
    report
}

// ----------------------------------------------------------------- GIF

fn gif_sub_blocks(data: &[u8], mut pos: usize, report: &mut AuditReport) -> Option<usize> {
    loop {
        let Some(&n) = data.get(pos) else {
            report.error("gif-truncated-sub-blocks", "sub-block chain runs to EOF");
            return None;
        };
        pos += 1;
        if n == 0 {
            return Some(pos);
        }
        pos += n as usize;
        if pos > data.len() {
            report.error("gif-sub-block-overruns-file", "sub-block past EOF");
            return None;
        }
    }
}

/// GIF LZW exactness without materialising pixels: the
/// stream must open with a clear code, produce exactly
/// `want` pixels with indices inside the colour table, and
/// end with the EOI code consuming the stream (padding bits
/// in the final byte aside). Dictionary entries track
/// (length, first symbol, max symbol) only.
fn gif_lzw_exact(stream: &[u8], min_code: u8, want: u64, table_entries: usize) -> bool {
    let clear = 1u16 << min_code;
    let eoi = clear + 1;
    let mut bit_pos = 0usize;
    let mut read = |width: u8| -> Option<u16> {
        let mut value = 0u16;
        for i in 0..width as usize {
            let byte = *stream.get((bit_pos + i) / 8)?;
            let bit = (byte >> ((bit_pos + i) % 8)) & 1;
            value |= (bit as u16) << i;
        }
        bit_pos += width as usize;
        Some(value)
    };
    // Entry i: (len, first, max). Literals 0..clear.
    let fresh = |clear: u16| -> Vec<(u64, u16, u16)> { (0..clear).map(|i| (1, i, i)).collect() };
    let mut dict = fresh(clear);
    let mut next_code = eoi + 1;
    let mut width = min_code + 1;
    let mut prev: Option<(u64, u16, u16)> = None;
    let mut produced = 0u64;
    let mut first_code = true;
    loop {
        let Some(code) = read(width) else {
            return false;
        };
        if first_code && code != clear {
            return false;
        }
        first_code = false;
        if code == clear {
            dict = fresh(clear);
            next_code = eoi + 1;
            width = min_code + 1;
            prev = None;
            continue;
        }
        if code == eoi {
            // Exactly the declared pixels, and no whole
            // bytes past the EOI code.
            return produced == want && bit_pos.div_ceil(8) == stream.len();
        }
        let entry = if code < next_code && (code as usize) < dict.len() {
            dict[code as usize]
        } else if code == next_code {
            // KwKwK: prev string + its own first symbol.
            let Some(p) = prev else { return false };
            (p.0 + 1, p.1, p.2)
        } else {
            return false;
        };
        if entry.2 as usize >= table_entries {
            return false;
        }
        produced += entry.0;
        if produced > want {
            return false;
        }
        if let Some(p) = prev {
            if next_code < 4096 {
                let new_entry = (p.0 + 1, p.1, p.2.max(entry.1));
                if (next_code as usize) < dict.len() {
                    dict[next_code as usize] = new_entry;
                } else {
                    // Pad clear/eoi slots on first growth.
                    while dict.len() < next_code as usize {
                        dict.push((0, 0, 0));
                    }
                    dict.push(new_entry);
                }
                next_code += 1;
                if next_code >= (1u16 << width) && width < 12 {
                    width += 1;
                }
            }
        }
        prev = Some(entry);
    }
}

/// Strict GIF block walk: header, logical screen, global
/// colour table size, extension/image sub-block framing,
/// trailer presence and trailing bytes.
pub fn audit_gif(data: &[u8]) -> AuditReport {
    let mut report = AuditReport::new("GIF");
    if !(data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a")) || data.len() < 13 {
        report.error("gif-bad-header", "missing GIF87a/GIF89a header");
        return report;
    }
    let w = le_u16(data, 6).unwrap_or(0) as u64;
    let h = le_u16(data, 8).unwrap_or(0) as u64;
    check_pixel_claim(&mut report, "GIF logical screen", w, h);
    let packed = data[10];
    let has_gct = packed & 0x80 != 0;
    if packed & 0x07 != 0 && !has_gct {
        report.error(
            "gif-gct-size-without-gct",
            "global colour table size bits set with no global colour table",
        );
    }
    if packed & 0x08 != 0 && !has_gct {
        report.error(
            "gif-sort-without-gct",
            "global colour table sort flag set with no global colour table",
        );
    }
    if data[11] != 0 && !has_gct {
        report.error(
            "gif-background-without-gct",
            "background colour index set with no global colour table",
        );
    }
    if has_gct && (data[11] as usize) >= (1usize << ((packed & 0x07) + 1)) {
        report.error(
            "gif-background-outside-gct",
            format!(
                "background index {} with a {}-entry global colour table",
                data[11],
                1usize << ((packed & 0x07) + 1)
            ),
        );
    }
    let mut pos = 13usize;
    if has_gct {
        pos += 3 * (1usize << ((packed & 0x07) + 1));
        if pos > data.len() {
            report.error("gif-truncated-gct", "global colour table past EOF");
            return report;
        }
    }
    let mut images = 0usize;
    let mut trailer = false;
    let mut seen_loop_ext = false;
    let mut gce_pending = false;
    let mut pending_trans_index: Option<usize> = None;
    let gct_entries = if has_gct {
        1usize << ((packed & 0x07) + 1)
    } else {
        0
    };
    while pos < data.len() {
        match data[pos] {
            0x3B => {
                if gce_pending {
                    report.error(
                        "gif-dangling-gce",
                        "graphic control extension with no following image",
                    );
                }
                trailer = true;
                pos += 1;
                break;
            }
            0x21 => {
                // Extension: label byte, then sub-blocks. The
                // graphic control extension is a fixed 4-byte
                // block; framing is the same sub-block shape.
                let Some(&label) = data.get(pos + 1) else {
                    report.error("gif-truncated-extension", "extension label missing");
                    break;
                };
                if data.starts_with(b"GIF87a") {
                    report.error(
                        "gif-extension-in-87a",
                        "extension block in a GIF87a file (extensions are GIF89a)",
                    );
                }
                if label == 0xFE {
                    report.info("gif-comment-present", "comment extension present");
                }
                if label == 0x01 {
                    // Plain text is a graphic rendering block:
                    // it consumes a pending graphic control
                    // extension (a following GCE scopes the
                    // next image, not a duplicate).
                    gce_pending = false;
                    pending_trans_index = None;
                }
                if label == 0x01 && data.get(pos + 2) == Some(&12) {
                    // Plain-text grid: rect inside the
                    // screen, nonzero cells, fg/bg naming
                    // GCT entries.
                    let le = |at: usize| le_u16(data, at).unwrap_or(0) as u64;
                    let (gl, gt, gw, gh) = (le(pos + 3), le(pos + 5), le(pos + 7), le(pos + 9));
                    let (cw, ch) = (
                        data.get(pos + 11).copied().unwrap_or(0),
                        data.get(pos + 12).copied().unwrap_or(0),
                    );
                    let (fg, bg) = (
                        data.get(pos + 13).copied().unwrap_or(0) as usize,
                        data.get(pos + 14).copied().unwrap_or(0) as usize,
                    );
                    if gw == 0
                        || gh == 0
                        || gl + gw > w
                        || gt + gh > h
                        || cw == 0
                        || ch == 0
                        || fg >= gct_entries
                        || bg >= gct_entries
                    {
                        report.error(
                            "gif-bad-plaintext-grid",
                            "plain-text grid/cells/colours do not fit the logical screen and global colour table",
                        );
                    }
                }
                // Extension shapes: application extensions
                // open with an 11-byte identifier, plain
                // text with a 12-byte grid header; other
                // labels are not GIF89a extensions.
                match label {
                    0xF9 | 0xFE => {}
                    0xFF => {
                        if data.get(pos + 2) != Some(&11) {
                            report.error(
                                "gif-bad-app-extension",
                                "application extension identifier is not 11 bytes",
                            );
                        }
                    }
                    0x01 => {
                        if data.get(pos + 2) != Some(&12) {
                            report.error(
                                "gif-bad-plaintext-extension",
                                "plain-text extension header is not 12 bytes",
                            );
                        }
                    }
                    _ => {
                        report.error(
                            "gif-unknown-extension",
                            format!("extension label {label:#04x} is not defined"),
                        );
                    }
                }
                if label == 0xFF
                    && data.get(pos + 2) == Some(&11)
                    && data
                        .get(pos + 3..pos + 14)
                        .is_some_and(|id| id == b"NETSCAPE2.0" || id == b"ANIMEXTS1.0")
                {
                    if seen_loop_ext {
                        report.error(
                            "gif-duplicate-loop-extension",
                            "second loop extension (NETSCAPE2.0/ANIMEXTS1.0; ambiguous loop count)",
                        );
                    }
                    seen_loop_ext = true;
                    // The loop sub-block is exactly
                    // 03 01 lo hi 00, before the first
                    // frame: id 9 silently became loop 1.
                    let shape_ok = data.get(pos + 14) == Some(&3)
                        && data.get(pos + 15) == Some(&1)
                        && data.get(pos + 18) == Some(&0);
                    if !shape_ok {
                        report.error(
                            "gif-bad-netscape-block",
                            "loop extension sub-block is not 03 01 lo hi",
                        );
                    }
                    if images > 0 {
                        report.error(
                            "gif-netscape-after-frame",
                            "loop extension after the first frame",
                        );
                    }
                }
                if label == 0xF9 {
                    if gce_pending {
                        report.error(
                            "gif-duplicate-gce",
                            "second graphic control extension before one frame",
                        );
                    }
                    gce_pending = true;
                }
                if label == 0xF9 {
                    // Graphic Control Extension: one 4-byte
                    // sub-block; disposal 0..=3, and it is a
                    // GIF89a feature.
                    if data.starts_with(b"GIF87a") {
                        report.error(
                            "gif-gce-in-87a",
                            "graphic control extension in a GIF87a file",
                        );
                    }
                    match data.get(pos + 2) {
                        Some(&4) => {
                            let gce_packed = data.get(pos + 3).copied().unwrap_or(0);
                            if (gce_packed >> 2) & 0x07 > 3 {
                                report.error(
                                    "gif-bad-disposal",
                                    format!("disposal method {}", (gce_packed >> 2) & 0x07),
                                );
                            }
                            if gce_packed & 0xE0 != 0 {
                                report.error(
                                    "gif-gce-reserved-bits",
                                    "graphic control reserved bits set",
                                );
                            }
                            if gce_packed & 1 != 0 {
                                pending_trans_index = data.get(pos + 6).map(|&b| b as usize);
                            } else if data.get(pos + 6).is_some_and(|&b| b != 0) {
                                report.error(
                                    "gif-gce-index-without-flag",
                                    "transparent index byte set with transparency flag clear",
                                );
                            }
                            if data.get(pos + 7) != Some(&0) {
                                report.error(
                                    "gif-gce-extra-sub-blocks",
                                    "graphic control extension carries extra sub-blocks",
                                );
                            }
                        }
                        _ => report.error(
                            "gif-bad-gce-size",
                            "graphic control extension block is not 4 bytes",
                        ),
                    }
                }
                match gif_sub_blocks(data, pos + 2, &mut report) {
                    Some(next) => pos = next,
                    None => break,
                }
            }
            0x2C => {
                gce_pending = false;
                images += 1;
                if pos + 10 > data.len() {
                    report.error(
                        "gif-truncated-image-descriptor",
                        "image descriptor past EOF",
                    );
                    break;
                }
                let left = le_u16(data, pos + 1).unwrap_or(0) as u64;
                let top = le_u16(data, pos + 3).unwrap_or(0) as u64;
                let iw = le_u16(data, pos + 5).unwrap_or(0) as u64;
                let ih = le_u16(data, pos + 7).unwrap_or(0) as u64;
                check_pixel_claim(&mut report, "GIF image", iw, ih);
                if left + iw > w || top + ih > h {
                    report.error(
                        "gif-image-outside-screen",
                        format!(
                            "image at ({left},{top}) sized {iw}x{ih} exceeds the {w}x{h} logical screen"
                        ),
                    );
                }
                let ipacked = data[pos + 9];
                if !has_gct && ipacked & 0x80 == 0 {
                    report.error(
                        "gif-no-colour-table",
                        "image has neither a global nor a local colour table",
                    );
                }
                if ipacked & 0x07 != 0 && ipacked & 0x80 == 0 {
                    report.error(
                        "gif-lct-size-without-lct",
                        "local colour table size bits set with no local colour table",
                    );
                }
                if ipacked & 0x20 != 0 && ipacked & 0x80 == 0 {
                    report.error(
                        "gif-sort-without-lct",
                        "local colour table sort flag set with no local colour table",
                    );
                }
                if ipacked & 0x18 != 0 {
                    report.error(
                        "gif-descriptor-reserved-bits",
                        "image descriptor reserved bits set",
                    );
                }
                pos += 10;
                let table_entries = if ipacked & 0x80 != 0 {
                    1usize << ((ipacked & 0x07) + 1)
                } else {
                    gct_entries
                };
                if let Some(index) = pending_trans_index.take() {
                    if index >= table_entries {
                        report.error(
                            "gif-transparent-index-outside-table",
                            format!(
                                "transparent index {index} with a {table_entries}-entry colour table"
                            ),
                        );
                    }
                }
                if ipacked & 0x80 != 0 {
                    pos += 3 * (1usize << ((ipacked & 0x07) + 1));
                    if pos > data.len() {
                        report.error("gif-truncated-lct", "local colour table past EOF");
                        break;
                    }
                }
                let Some(&min_code) = data.get(pos) else {
                    report.error("gif-truncated-image-data", "LZW minimum code size missing");
                    break;
                };
                if !(2..=8).contains(&min_code) {
                    report.error(
                        "gif-bad-lzw-min-code",
                        format!("LZW minimum code size {min_code}"),
                    );
                }
                if data.get(pos + 1) == Some(&0) {
                    report.error(
                        "gif-empty-image-data",
                        "image descriptor with empty LZW data",
                    );
                }
                let stream_start = pos + 1;
                match gif_sub_blocks(data, pos + 1, &mut report) {
                    Some(next) => {
                        // LZW payload exactness: pixel count,
                        // index range, clear/EOI framing.
                        // Counting only (dictionary entries
                        // carry length/first/max symbol), so
                        // the walk is O(file bytes).
                        if (2..=8).contains(&min_code) {
                            let mut stream = Vec::new();
                            let mut at = stream_start;
                            while at < next {
                                let n = data[at] as usize;
                                if n == 0 {
                                    break;
                                }
                                stream.extend_from_slice(&data[at + 1..at + 1 + n]);
                                at += 1 + n;
                            }
                            if !gif_lzw_exact(&stream, min_code, iw * ih, table_entries) {
                                report.error(
                                    "gif-lzw-not-exact",
                                    "LZW stream does not produce exactly the declared pixels within the colour table",
                                );
                            }
                        }
                        pos = next;
                    }
                    None => break,
                }
            }
            other => {
                report.error(
                    "gif-unknown-block",
                    format!("byte {pos} is {other:#04x}, not a GIF block introducer"),
                );
                break;
            }
        }
        if images > 100_000 {
            report.error(
                "gif-many-images",
                "over 100000 images; audit walk stopped (incomplete audit)",
            );
            break;
        }
    }
    if images == 0 {
        report.error("gif-no-images", "no image descriptor in file");
    }
    if !trailer {
        report.error("gif-missing-trailer", "no 0x3B trailer (truncated?)");
    } else if pos < data.len() {
        report.error(
            "gif-trailing-after-trailer",
            format!("{} byte(s) after trailer", data.len() - pos),
        );
    }
    report
}

// ----------------------------------------------------------------- BMP

/// Strict BMP header audit: declared file size, DIB header,
/// planes/bpp/compression, and pixel-array bounds computed
/// with checked stride math (the classic BMP overflow shape
/// is `stride * height` wrapping past the file end).
/// Is [start,end) fully inside the declared V5 ICC
/// profile range (bV5ProfileData is an offset from the
/// start of the BITMAPV5HEADER, i.e. file offset 14)?
fn bmp_gap_accounted(data: &[u8], dib_size: u32, start: u64, end: u64) -> bool {
    if dib_size != 124 {
        return false;
    }
    let profile_at = 14 + le_u32(data, 14 + 112).unwrap_or(0) as u64;
    let profile_len = le_u32(data, 14 + 116).unwrap_or(0) as u64;
    // The declared profile must itself be a real extent:
    // after the DIB header, inside the file, and covering
    // exactly the unaccounted range — a range starting
    // inside the header or running past EOF accounted
    // gap/trailing bytes with a truncated profile.
    profile_len > 0
        && profile_at >= 14 + dib_size as u64
        && profile_at + profile_len <= data.len() as u64
        && start >= profile_at
        && end <= profile_at + profile_len
}

pub fn audit_bmp(data: &[u8]) -> AuditReport {
    let mut report = AuditReport::new("BMP");
    if data.len() < 18 || !data.starts_with(b"BM") {
        report.error("bmp-bad-header", "missing BM header");
        return report;
    }
    let declared = le_u32(data, 2).unwrap_or(0) as u64;
    if declared != 0 && declared != data.len() as u64 {
        report.error(
            "bmp-size-field-mismatch",
            format!("header declares {declared} bytes, file is {}", data.len()),
        );
    }
    if data[6..10].iter().any(|&b| b != 0) {
        report.error("bmp-reserved-nonzero", "reserved header bytes are not zero");
    }
    let pixel_offset = le_u32(data, 10).unwrap_or(0) as u64;
    let dib_size = le_u32(data, 14).unwrap_or(0);
    if !matches!(dib_size, 40 | 52 | 56 | 108 | 124) {
        report.error(
            "bmp-unsupported-dib",
            format!("DIB header size {dib_size} is not a known BITMAP header"),
        );
        return report;
    }
    if data.len() < 14 + dib_size as usize {
        report.error("bmp-truncated-dib", "DIB header past EOF");
        return report;
    }
    let width = le_u32(data, 18).unwrap_or(0) as i32;
    let height = le_u32(data, 22).unwrap_or(0) as i32;
    let planes = le_u16(data, 26).unwrap_or(0);
    let bpp = le_u16(data, 28).unwrap_or(0);
    let compression = le_u32(data, 30).unwrap_or(0);
    if width <= 0 || height == 0 || height == i32::MIN {
        report.error("bmp-bad-dimensions", format!("dimensions {width}x{height}"));
        return report;
    }
    check_pixel_claim(
        &mut report,
        "BMP",
        width as u64,
        height.unsigned_abs() as u64,
    );
    if planes != 1 {
        report.error("bmp-bad-planes", format!("planes {planes}, not 1"));
    }
    if !matches!(bpp, 1 | 4 | 8 | 16 | 24 | 32) {
        report.error("bmp-bad-bpp", format!("bits per pixel {bpp}"));
    }
    if compression != 0 {
        // The decoder refuses every compressed BMP
        // (RLE/bitfields included); warning-only audited
        // an unopenable file as error-free.
        report.error(
            "bmp-compressed",
            format!("compression {compression} is not supported"),
        );
        return report;
    }
    // The pixel array starts after the file header, DIB
    // header and palette: an offset back into the header
    // decoded header bytes as pixels.
    let colors_used = le_u32(data, 46).unwrap_or(0) as u64;
    if bpp <= 8 && colors_used > (1u64 << bpp) {
        report.error(
            "bmp-colors-used-out-of-range",
            format!("colors_used {colors_used} at {bpp}bpp"),
        );
    }
    if bpp > 8 && colors_used != 0 {
        report.error(
            "bmp-colors-used-out-of-range",
            format!("colors_used {colors_used} at {bpp}bpp (no palette)"),
        );
    }
    // biClrImportant cannot exceed the palette; ppm
    // fields are unsigned quantities in signed clothing.
    let clr_important = le_u32(data, 50).unwrap_or(0) as u64;
    let palette_cap = if bpp <= 8 {
        if colors_used == 0 {
            1u64 << bpp
        } else {
            colors_used.min(1u64 << bpp)
        }
    } else {
        0
    };
    if clr_important > palette_cap {
        report.error(
            "bmp-clr-important-out-of-range",
            format!("biClrImportant {clr_important} at {bpp}bpp"),
        );
    }
    for at in [38usize, 42] {
        if (le_u32(data, at).unwrap_or(0) as i32) < 0 {
            report.error("bmp-negative-ppm", "pixels-per-metre is negative");
            break;
        }
    }
    if matches!(dib_size, 52 | 56) {
        // BITMAPV2/V3 masks are meaningful only under
        // BI_BITFIELDS (compression != 0 already refused
        // above): nonzero masks under BI_RGB are a colour
        // claim no reader honours consistently.
        let masks = [40usize, 44, 48]
            .iter()
            .any(|&at| le_u32(data, 14 + at).unwrap_or(0) != 0);
        let alpha_mask = dib_size == 56 && le_u32(data, 14 + 52).unwrap_or(0) != 0;
        if masks || alpha_mask {
            report.error(
                "bmp-masks-under-bi-rgb",
                "bitfield masks present under BI_RGB compression",
            );
        }
    }
    if matches!(dib_size, 108 | 124) {
        // V4/V5 masks under BI_RGB and negative gamma.
        if [40usize, 44, 48, 52]
            .iter()
            .any(|&at| le_u32(data, 14 + at).unwrap_or(0) != 0)
        {
            report.error(
                "bmp-masks-under-bi-rgb",
                "V4/V5 bitfield masks present under BI_RGB compression",
            );
        }
        for at in [96usize, 100, 104] {
            if (le_u32(data, 14 + at).unwrap_or(0) as i32) < 0 {
                report.error("bmp-negative-gamma", "V4/V5 gamma value is negative");
                break;
            }
        }
    }
    if dib_size == 108 {
        // V4 carries CSType/endpoints/gamma like V5.
        let cstype = &data[14 + 56..14 + 60];
        if !matches!(cstype, b"sRGB" | b"Win " | b"LINK" | b"MBED" | [0, 0, 0, 0]) {
            report.error("bmp-bad-v4-cstype", "bV4CSType is not a known signature");
        }
        for at in [96usize, 100, 104] {
            if (le_u32(data, 14 + at).unwrap_or(0) as i32) < 0 {
                report.error("bmp-negative-gamma", "V4 gamma value is negative");
                break;
            }
        }
    }
    if dib_size == 124 {
        // V5: CSType is a known signature, intent an
        // LCS_GM_* value, reserved zero.
        let cstype = &data[14 + 56..14 + 60];
        if !matches!(cstype, b"sRGB" | b"Win " | b"LINK" | b"MBED" | [0, 0, 0, 0]) {
            report.error("bmp-bad-v5-cstype", "bV5CSType is not a known signature");
        }
        let intent = le_u32(data, 14 + 108).unwrap_or(0);
        if !matches!(intent, 0 | 1 | 2 | 4 | 8) {
            report.error(
                "bmp-bad-v5-intent",
                format!("bV5Intent {intent} is not an LCS_GM value"),
            );
        }
        if le_u32(data, 14 + 120).unwrap_or(0) != 0 {
            report.error("bmp-v5-reserved-nonzero", "bV5Reserved is not zero");
        }
        // CSType and the profile range must agree: LINK/
        // MBED promise a profile, sRGB/Win forbid one.
        let profile_len = le_u32(data, 14 + 116).unwrap_or(0);
        if matches!(cstype, b"LINK" | b"MBED") && profile_len == 0 {
            report.error(
                "bmp-v5-profile-missing",
                "bV5CSType promises an ICC profile but bV5ProfileSize is zero",
            );
        }
        // MBED profile content must be exactly its
        // declared ICC profile, as in PNG iCCP / WebP
        // ICCP / JPEG APP2: gap accounting alone let
        // garbage ride under an ICC label the colour
        // reader rejects. (LINK is a filename form.)
        if cstype == b"MBED" && profile_len > 0 {
            let profile_at = 14 + le_u32(data, 14 + 112).unwrap_or(0) as usize;
            let profile = data.get(profile_at..profile_at + profile_len as usize);
            if !profile.is_some_and(crate::metadata::profile_exact) {
                report.error(
                    "bmp-mbed-profile-not-exact",
                    "MBED profile range is not exactly its declared ICC profile",
                );
            }
        }
        if matches!(cstype, b"sRGB" | b"Win ") && profile_len != 0 {
            report.error(
                "bmp-v5-profile-unexpected",
                "bV5CSType is sRGB/Win but a profile range is declared",
            );
        }
    }
    let palette_entries = if bpp <= 8 {
        if colors_used == 0 {
            1u64 << bpp
        } else {
            colors_used
        }
    } else {
        0
    };
    let min_offset = 14 + dib_size as u64 + palette_entries * 4;
    if pixel_offset < min_offset {
        report.error(
            "bmp-pixel-array-overlaps-header",
            format!("pixel array at {pixel_offset}, header/palette ends at {min_offset}"),
        );
    } else if pixel_offset > min_offset
        && !bmp_gap_accounted(data, dib_size, min_offset, pixel_offset)
    {
        // Unaccounted gap bytes between header/palette
        // and pixels; only a declared V5 profile range
        // accounts for them.
        report.error(
            "bmp-pixel-array-gap",
            format!(
                "{} unaccounted byte(s) before the pixel array",
                pixel_offset - min_offset
            ),
        );
    }
    match checked_stride(width as u64, bpp as u64, 4)
        .and_then(|stride| stride.checked_mul(height.unsigned_abs() as u64))
    {
        Some(need) => {
            // Palette RGBQUAD reserved bytes are zero.
            let palette_at = 14 + dib_size as u64;
            for i in 0..palette_entries {
                if data
                    .get((palette_at + i * 4 + 3) as usize)
                    .is_some_and(|&b| b != 0)
                {
                    report.error(
                        "bmp-palette-reserved-nonzero",
                        "palette entry reserved byte is not zero",
                    );
                    break;
                }
            }
            // Row padding to the 4-byte stride is zero.
            if range_within(pixel_offset, need, data.len() as u64) {
                let stride = checked_stride(width as u64, bpp as u64, 4).unwrap_or(0);
                let row_bytes = (width as u64 * bpp as u64).div_ceil(8);
                if stride > row_bytes {
                    let rows = height.unsigned_abs() as u64;
                    let bad = (0..rows).any(|row| {
                        let start = pixel_offset + row * stride + row_bytes;
                        let end = pixel_offset + (row + 1) * stride;
                        data[start as usize..end as usize].iter().any(|&b| b != 0)
                    });
                    if bad {
                        report.error(
                            "bmp-row-padding-nonzero",
                            "pixel row padding bytes are not zero",
                        );
                    }
                }
            }
            // Sub-byte row tail bits are padding, zero.
            if range_within(pixel_offset, need, data.len() as u64) {
                let stride = checked_stride(width as u64, bpp as u64, 4).unwrap_or(0);
                let bits = width as u64 * bpp as u64;
                if bits % 8 != 0 {
                    let row_bytes = bits.div_ceil(8);
                    let mask = ((1u16 << (8 - (bits % 8))) - 1) as u8;
                    let rows = height.unsigned_abs() as u64;
                    let bad = (0..rows).any(|row| {
                        data.get((pixel_offset + row * stride + row_bytes - 1) as usize)
                            .is_some_and(|&b| b & mask != 0)
                    });
                    if bad {
                        report.error(
                            "bmp-padding-bits-nonzero",
                            "sub-byte pixel row padding bits are not zero",
                        );
                    }
                }
            }
            // Indexed pixels must name palette entries.
            if bpp <= 8 && range_within(pixel_offset, need, data.len() as u64) {
                let stride = checked_stride(width as u64, bpp as u64, 4).unwrap_or(0);
                let rows = height.unsigned_abs() as u64;
                let mut bad_index = false;
                'rows: for row in 0..rows {
                    let row_at = (pixel_offset + row * stride) as usize;
                    for x in 0..width as usize {
                        let idx = match bpp {
                            8 => data.get(row_at + x).copied().map(|v| v as u64),
                            4 => data.get(row_at + x / 2).map(|v| {
                                if x % 2 == 0 {
                                    (v >> 4) as u64
                                } else {
                                    (v & 0x0F) as u64
                                }
                            }),
                            _ => data
                                .get(row_at + x / 8)
                                .map(|v| ((v >> (7 - x % 8)) & 1) as u64),
                        };
                        if idx.is_some_and(|i| i >= palette_entries) {
                            bad_index = true;
                            break 'rows;
                        }
                    }
                }
                if bad_index {
                    report.error(
                        "bmp-palette-index-out-of-range",
                        format!("pixel index past the {palette_entries}-entry palette"),
                    );
                }
            }
            if !range_within(pixel_offset, need, data.len() as u64) {
                report.error(
                    "bmp-pixel-array-overruns-file",
                    format!(
                        "pixel array at {pixel_offset} needs {need} bytes, file is {}",
                        data.len()
                    ),
                );
            } else if pixel_offset + need < data.len() as u64
                && !bmp_gap_accounted(data, dib_size, pixel_offset + need, data.len() as u64)
            {
                // Unaccounted trailing payload; only a
                // declared V5 profile range accounts for it.
                report.error(
                    "bmp-trailing-bytes",
                    format!(
                        "{} byte(s) after the pixel array",
                        data.len() as u64 - (pixel_offset + need)
                    ),
                );
            }
            // biSizeImage, when nonzero, is exactly the
            // pixel array size for uncompressed BMP.
            // A declared V5 profile must not overlap the
            // pixel array it accounts bytes around.
            if dib_size == 124 {
                let profile_at = 14 + le_u32(data, 14 + 112).unwrap_or(0) as u64;
                let profile_len = le_u32(data, 14 + 116).unwrap_or(0) as u64;
                if profile_len > 0
                    && profile_at < pixel_offset + need
                    && pixel_offset < profile_at + profile_len
                {
                    report.error(
                        "bmp-profile-overlaps-pixels",
                        "V5 profile range overlaps the pixel array",
                    );
                }
            }
            let size_image = le_u32(data, 34).unwrap_or(0) as u64;
            if size_image != 0 && size_image != need {
                report.error(
                    "bmp-bad-size-image",
                    format!("biSizeImage {size_image}, pixel array is {need} bytes"),
                );
            }
        }
        None => report.error("bmp-stride-overflow", "stride*height overflows u64"),
    }
    report
}

// ---------------------------------------------------------- TIFF / EXIF

struct TiffAudit<'a> {
    data: &'a [u8],
    le: bool,
    big: bool,
}

/// Which directory a walk step is reading: GPS tags are
/// small integers whose shapes only mean anything inside
/// the GPS IFD (tag 5 in an image IFD is not AltitudeRef).
#[derive(Clone, Copy, PartialEq, Eq)]
enum IfdKind {
    Image,
    Exif,
    Gps,
    Interop,
}

/// End offset of an IFD's entry array, checked throughout:
/// the count is capped at 512 before this is called today,
/// but the multiplication must not rely on that cap (or on
/// usize width) to stay panic-/wrap-free.
fn ifd_entries_end(
    at: usize,
    header_size: usize,
    count: usize,
    entry_size: usize,
) -> Option<usize> {
    at.checked_add(header_size)?
        .checked_add(count.checked_mul(entry_size)?)
}

impl TiffAudit<'_> {
    fn u16(&self, at: usize) -> Option<u16> {
        let b = self.data.get(at..at.checked_add(2)?)?;
        Some(if self.le {
            u16::from_le_bytes([b[0], b[1]])
        } else {
            u16::from_be_bytes([b[0], b[1]])
        })
    }
    fn u32(&self, at: usize) -> Option<u32> {
        let b = self.data.get(at..at.checked_add(4)?)?;
        Some(if self.le {
            u32::from_le_bytes(b.try_into().ok()?)
        } else {
            u32::from_be_bytes(b.try_into().ok()?)
        })
    }
    fn u64(&self, at: usize) -> Option<u64> {
        let b = self.data.get(at..at.checked_add(8)?)?;
        Some(if self.le {
            u64::from_le_bytes(b.try_into().ok()?)
        } else {
            u64::from_be_bytes(b.try_into().ok()?)
        })
    }
    fn type_size(typ: u16) -> Option<u64> {
        Some(match typ {
            1 | 2 | 6 | 7 => 1,
            3 | 8 => 2,
            4 | 9 | 11 | 13 => 4,
            5 | 10 | 12 | 16 | 17 | 18 => 8,
            _ => return None,
        })
    }

    /// Raw value bytes of one entry (inline field or the
    /// external array it points at), bounds-checked.
    fn entry_bytes(&self, value_field: usize, typ: u16, n: u64, inline_cap: u64) -> Option<&[u8]> {
        let total = Self::type_size(typ)?.checked_mul(n)?;
        if total <= inline_cap {
            self.data.get(value_field..value_field + total as usize)
        } else {
            let offset = if self.big {
                self.u64(value_field)?
            } else {
                self.u32(value_field)? as u64
            };
            let start = usize::try_from(offset).ok()?;
            self.data
                .get(start..start.checked_add(usize::try_from(total).ok()?)?)
        }
    }

    /// RATIONAL values of one entry; a zero denominator is
    /// a missing value, not zero.
    fn entry_rationals(
        &self,
        value_field: usize,
        typ: u16,
        n: u64,
        inline_cap: u64,
    ) -> Option<Vec<f64>> {
        if typ != 5 || n > 16 {
            return None;
        }
        let bytes = self.entry_bytes(value_field, typ, n, inline_cap)?;
        let mut out = Vec::with_capacity(n as usize);
        let read_u32 = |b: &[u8]| -> Option<u32> {
            let b: [u8; 4] = b.try_into().ok()?;
            Some(if self.le {
                u32::from_le_bytes(b)
            } else {
                u32::from_be_bytes(b)
            })
        };
        for i in 0..n as usize {
            let at = i * 8;
            let num = read_u32(bytes.get(at..at + 4)?)?;
            let den = read_u32(bytes.get(at + 4..at + 8)?)?;
            if den == 0 {
                return None;
            }
            out.push(num as f64 / den as f64);
        }
        Some(out)
    }

    /// Audit one IFD; returns (next_ifd, sub_ifd_pointers).
    /// `visited` is shared across the whole walk so cycles
    /// through next-pointers *or* sub-IFD pointers are caught.
    fn audit_ifd(
        &self,
        report: &mut AuditReport,
        at: usize,
        kind: IfdKind,
        visited: &mut HashSet<usize>,
        depth: usize,
        ifd_extents: &mut Vec<(usize, usize)>,
        value_extents: &mut Vec<(u16, u16, u64, usize, usize)>,
        segment_extents: &mut Vec<(usize, usize)>,
    ) -> (usize, Vec<(usize, IfdKind)>) {
        let mut sub_ifds = Vec::new();
        if at == 0 {
            return (0, sub_ifds);
        }
        if !visited.insert(at) {
            report.error(
                "tiff-ifd-cycle",
                format!("IFD offset {at} visited twice (cycle)"),
            );
            return (0, sub_ifds);
        }
        if depth > 8 {
            report.error("tiff-ifd-nesting-too-deep", "sub-IFD nesting past depth 8");
            return (0, sub_ifds);
        }
        // Every IFD, not just IFD0, is word-aligned and
        // clear of the header.
        if at % 2 != 0 {
            report.error("tiff-ifd-odd-offset", "IFD offset is not word-aligned");
        }
        if at < if self.big { 16 } else { 8 } {
            report.error(
                "tiff-ifd-overlaps-header",
                "IFD offset points into the TIFF header",
            );
        }
        let (count, entry_size, header_size, inline_cap) = if self.big {
            match self.u64(at) {
                Some(c) if c <= 512 => (c as usize, 20usize, 8usize, 8u64),
                Some(c) => {
                    report.error(
                        "tiff-ifd-too-many-entries",
                        format!("IFD at {at} claims {c} entries"),
                    );
                    return (0, sub_ifds);
                }
                None => {
                    report.error("tiff-ifd-truncated", format!("IFD at {at} is truncated"));
                    return (0, sub_ifds);
                }
            }
        } else {
            match self.u16(at) {
                Some(c) if c <= 512 => (c as usize, 12usize, 2usize, 4u64),
                Some(c) => {
                    report.error(
                        "tiff-ifd-too-many-entries",
                        format!("IFD at {at} claims {c} entries"),
                    );
                    return (0, sub_ifds);
                }
                None => {
                    report.error("tiff-ifd-truncated", format!("IFD at {at} is truncated"));
                    return (0, sub_ifds);
                }
            }
        };
        let Some(entries_end) = ifd_entries_end(at, header_size, count, entry_size) else {
            report.error("tiff-ifd-truncated", format!("IFD at {at} is truncated"));
            return (0, sub_ifds);
        };
        if entries_end > self.data.len() {
            report.error(
                "tiff-ifd-entries-overrun-file",
                format!(
                    "IFD at {at} entries end at {entries_end}, file is {}",
                    self.data.len()
                ),
            );
            return (0, sub_ifds);
        }
        let mut seen_tags = HashSet::new();
        let mut prev_tag = 0u16;
        // Strip/tile offset+bytecount arrays, resolved after
        // the entry loop into pixel-segment extents.
        let mut segment_parts: Vec<(u16, u16, u64, usize)> = Vec::new();
        let mut thumbnail: (Option<u64>, Option<u64>) = (None, None);
        for i in 0..count {
            let e = at + header_size + i * entry_size;
            let (Some(tag), Some(typ)) = (self.u16(e), self.u16(e + 2)) else {
                continue;
            };
            if !seen_tags.insert(tag) {
                report.error(
                    "tiff-duplicate-tag",
                    format!("tag {tag} appears twice in IFD at {at}; readers take the first"),
                );
            }
            if tag < prev_tag {
                report.error(
                    "tiff-tags-out-of-order",
                    "IFD entries are not in ascending tag order (spec requires it)",
                );
            }
            prev_tag = tag;
            let n = if self.big {
                self.u64(e + 4).unwrap_or(0)
            } else {
                self.u32(e + 4).unwrap_or(0) as u64
            };
            if !self.big && matches!(typ, 16 | 17 | 18) {
                report.error(
                    "tiff-bigtiff-type-in-classic",
                    format!("tag {tag} uses BigTIFF-only type {typ} in a classic TIFF"),
                );
            }
            let Some(unit) = Self::type_size(typ) else {
                report.error(
                    "tiff-unknown-field-type",
                    format!("tag {tag} has unknown type {typ}"),
                );
                continue;
            };
            let total = unit.saturating_mul(n);
            let value_field = e + if self.big { 12 } else { 8 };
            if n == 0 {
                report.error("tiff-zero-count-tag", format!("tag {tag} has count zero"));
            }
            if total <= inline_cap
                && self
                    .data
                    .get(value_field + total as usize..value_field + inline_cap as usize)
                    .is_some_and(|pad| pad.iter().any(|&b| b != 0))
            {
                report.error(
                    "tiff-inline-padding-nonzero",
                    format!("tag {tag} inline value-field padding is not zero"),
                );
            }
            // Pointer tags: Exif/GPS/Interop a single offset,
            // SubIFDs an offset array, typed LONG or IFD (13)
            // in classic TIFF and additionally LONG8/IFD8
            // (16/18) in BigTIFF. The spec-valid IFD/IFD8
            // forms were refused while the walkers assumed
            // the container's unit, not the type's. A
            // zero-count or zero-valued pointer is degenerate.
            let pointer_type_ok = if self.big {
                matches!(typ, 4 | 13 | 16 | 18)
            } else {
                matches!(typ, 4 | 13)
            };
            if matches!(tag, 34665 | 34853 | 40965) && (!pointer_type_ok || n != 1) {
                report.error(
                    "tiff-bad-pointer-tag",
                    format!("tag {tag} is type {typ} count {n}, not a single offset pointer"),
                );
            }
            if tag == 330 && (!pointer_type_ok || n == 0) {
                report.error(
                    "tiff-bad-pointer-tag",
                    format!("SubIFDs tag is type {typ} count {n}, not an offset array"),
                );
            }
            // Geometry tag types are part of the claim: every
            // scalar BYTE-typed (ImageWidth, StripOffsets,
            // SamplesPerPixel, ...) decoded and audited
            // clean through numeric widening. Mirror the
            // decoder's spec types (LONG8 only in BigTIFF;
            // classic LONG8 already errors above).
            let geometry_type_ok = match tag {
                256 | 257 | 273 | 278 | 279 | 322 | 323 | 324 | 325 | 40962 | 40963 => {
                    matches!(typ, 3 | 4) || (self.big && typ == 16)
                }
                258 | 259 | 262 | 266 | 277 | 284 | 317 | 320 | 338 | 339 | 530 => typ == 3,
                513 | 514 => typ == 4 || (self.big && typ == 16),
                _ => true,
            };
            if !geometry_type_ok {
                report.error(
                    "tiff-bad-geometry-tag-type",
                    format!("tag {tag} is type {typ}, not its spec type"),
                );
            }
            if matches!(tag, 273 | 279 | 324 | 325) {
                segment_parts.push((tag, typ, n, value_field));
            }
            if typ == 2 {
                // ASCII is NUL-terminated with nothing
                // after the terminator.
                let bytes: Option<&[u8]> = if total <= inline_cap {
                    self.data.get(value_field..value_field + total as usize)
                } else {
                    let offset = if self.big {
                        self.u64(value_field).unwrap_or(0)
                    } else {
                        self.u32(value_field).unwrap_or(0) as u64
                    };
                    usize::try_from(offset).ok().and_then(|o| {
                        o.checked_add(total as usize)
                            .and_then(|e| self.data.get(o..e))
                    })
                };
                if let Some(bytes) = bytes {
                    if bytes.last() != Some(&0)
                        || bytes[..bytes.len().saturating_sub(1)].contains(&0)
                    {
                        report.error(
                            "tiff-bad-ascii-value",
                            format!("tag {tag} ASCII value is not a single NUL-terminated string"),
                        );
                    }
                }
            }
            if total > inline_cap {
                let offset = if self.big {
                    self.u64(value_field).unwrap_or(0)
                } else {
                    self.u32(value_field).unwrap_or(0) as u64
                };
                if !range_within(offset, total, self.data.len() as u64) {
                    report.error(
                        "tiff-value-overruns-file",
                        format!(
                            "tag {tag} value at {offset} ({total} bytes) outside {}-byte file",
                            self.data.len()
                        ),
                    );
                }
                if let Ok(start) = usize::try_from(offset) {
                    value_extents.push((tag, typ, n, start, start.saturating_add(total as usize)));
                }
                // External values are word-aligned (8-byte in
                // BigTIFF): an odd offset is a shape no writer
                // produces and some readers fault on.
                let align = if self.big { 8 } else { 2 };
                if offset % align != 0 {
                    report.error(
                        "tiff-value-misaligned",
                        format!("tag {tag} value at {offset} is not {align}-byte aligned"),
                    );
                }
                // A value array pointing back into its own IFD
                // header is a classic parser-confusion shape.
                let header_len = if self.big { 16 } else { 8 };
                if offset < header_len as u64 {
                    report.error(
                        "tiff-value-overlaps-header",
                        format!("tag {tag} value overlaps the TIFF header"),
                    );
                }
                if (offset as usize) >= at && (offset as usize) < entries_end {
                    report.error(
                        "tiff-value-overlaps-ifd",
                        format!("tag {tag} value overlaps its own IFD"),
                    );
                }
            }
            // Sub-IFD pointers: Exif (34665), GPS (34853),
            // Interoperability (40965), SubIFDs (330).
            if matches!(tag, 34665 | 34853 | 40965) && n >= 1 {
                let ptr = if unit == 8 {
                    self.u64(value_field).unwrap_or(0)
                } else {
                    self.u32(value_field).unwrap_or(0) as u64
                };
                if ptr == 0 {
                    report.error(
                        "tiff-bad-pointer-tag",
                        format!("tag {tag} pointer value is zero"),
                    );
                } else {
                    let sub_kind = match tag {
                        34665 => IfdKind::Exif,
                        34853 => IfdKind::Gps,
                        _ => IfdKind::Interop,
                    };
                    sub_ifds.push((usize::try_from(ptr).unwrap_or(usize::MAX), sub_kind));
                }
            }
            if tag == 330 && n >= 1 {
                // SubIFDs is an array of IFD offsets; the
                // comment above long claimed it was walked
                // but it never was, so a cycle through 330
                // audited clean.
                let unit = unit as usize;
                let base = if total <= inline_cap {
                    value_field
                } else if self.big {
                    usize::try_from(self.u64(value_field).unwrap_or(0)).unwrap_or(usize::MAX)
                } else {
                    self.u32(value_field).unwrap_or(0) as usize
                };
                if n > 64 {
                    // The walk cap must not silently stop:
                    // pointers past it were never examined.
                    report.error(
                        "tiff-too-many-subifds",
                        format!("{n} SubIFD pointers; audit walk caps at 64 (incomplete audit)"),
                    );
                }
                for k in 0..(n as usize).min(64) {
                    let Some(at_k) = base.checked_add(k * unit) else {
                        break;
                    };
                    let ptr = if unit == 8 {
                        self.u64(at_k).unwrap_or(0)
                    } else {
                        self.u32(at_k).unwrap_or(0) as u64
                    };
                    if ptr == 0 {
                        report.error("tiff-bad-pointer-tag", "SubIFDs array element is zero");
                    } else {
                        sub_ifds.push((usize::try_from(ptr).unwrap_or(usize::MAX), IfdKind::Image));
                    }
                }
            }
            if tag == 274 {
                // Orientation is a single SHORT, 1..=8: a
                // LONG/ASCII-typed tag read as SHORT reported
                // a value the file never stated.
                let v = self.u16(value_field).unwrap_or(0);
                if typ != 3 || n != 1 {
                    report.error(
                        "tiff-bad-orientation-type",
                        format!("orientation tag is type {typ} count {n}, not one SHORT"),
                    );
                } else if !(1..=8).contains(&v) {
                    report.error(
                        "exif-orientation-out-of-range",
                        format!("orientation tag value {v}"),
                    );
                }
            }
            // GPS IFD shapes: forged GPS (version
            // 02 02 02 02, latitude ref "X", altitude ref 9,
            // 999-degree latitude) audited clean while the
            // reader dropped every field. Audit the spec
            // type/count/value shape of each known GPS tag
            // so the two verdicts agree. Unknown/private
            // tags (>31) stay allowed.
            if kind == IfdKind::Gps && tag <= 31 {
                let bytes = self.entry_bytes(value_field, typ, n, inline_cap);
                let ascii_ref = |allowed: &[u8]| {
                    typ == 2
                        && n == 2
                        && bytes
                            .is_some_and(|b| b.len() == 2 && allowed.contains(&b[0]) && b[1] == 0)
                };
                let rationals = |count: u64| {
                    if n == count {
                        self.entry_rationals(value_field, typ, n, inline_cap)
                    } else {
                        None
                    }
                };
                // DMS exactly as the reader judges it:
                // fractional degrees/minutes alongside
                // smaller units double-count the angle.
                let dms_ok = |limit: f64| {
                    rationals(3).is_some_and(|parts| {
                        let (d, m, s) = (parts[0], parts[1], parts[2]);
                        !((d.fract() != 0.0 && (m != 0.0 || s != 0.0))
                            || (m.fract() != 0.0 && s != 0.0))
                            && (0.0..=limit).contains(&d)
                            && (0.0..60.0).contains(&m)
                            && (0.0..60.0).contains(&s)
                            && d + m / 60.0 + s / 3600.0 <= limit
                    })
                };
                let datestamp_ok = typ == 2
                    && n == 11
                    && bytes.is_some_and(|b| {
                        // "YYYY:MM:DD\0", a real calendar date.
                        if b.len() != 11 || b[4] != b':' || b[7] != b':' || b[10] != 0 {
                            return false;
                        }
                        let num = |at: usize, len: usize| -> Option<u32> {
                            let mut v = 0u32;
                            for &c in &b[at..at + len] {
                                if !c.is_ascii_digit() {
                                    return None;
                                }
                                v = v * 10 + (c - b'0') as u32;
                            }
                            Some(v)
                        };
                        let (Some(year), Some(month), Some(day)) =
                            (num(0, 4), num(5, 2), num(8, 2))
                        else {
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
                        year >= 1 && (1..=days).contains(&day)
                    });
                let ok = match tag {
                    // GPSVersionID: BYTE[4] version quad
                    // 2.x.y.0 ("2.2.0.0", "2.3.0.0", and the
                    // 2.2.3.0 form in the proof18 guard); the
                    // forged 02 02 02 02 has a nonzero
                    // reserved last byte.
                    0 => {
                        typ == 1
                            && n == 4
                            && bytes.is_some_and(|b| {
                                b.len() == 4 && b[0] == 2 && matches!(b[1], 2 | 3 | 4) && b[3] == 0
                            })
                    }
                    1 | 19 => ascii_ref(b"NS"),
                    3 | 21 => ascii_ref(b"EW"),
                    2 | 20 => dms_ok(90.0),
                    4 | 22 => dms_ok(180.0),
                    // GPSAltitudeRef: 0 above / 1 below sea level.
                    5 => {
                        typ == 1
                            && n == 1
                            && bytes.is_some_and(|b| matches!(b.first(), Some(0 | 1)))
                    }
                    // GPSAltitude: unsigned rational in the
                    // range the reader will report.
                    6 => rationals(1).is_some_and(|v| v[0] <= 100_000.0),
                    // GPSTimeStamp: hour/minute/second rationals.
                    7 => rationals(3).is_some_and(|parts| {
                        let (h, m, s) = (parts[0], parts[1], parts[2]);
                        !((h.fract() != 0.0 && (m != 0.0 || s != 0.0))
                            || (m.fract() != 0.0 && s != 0.0))
                            && (0.0..24.0).contains(&h)
                            && (0.0..60.0).contains(&m)
                            && (0.0..=60.0).contains(&s)
                    }),
                    // Satellites / map datum: ASCII (the
                    // generic ASCII shape check already ran).
                    8 | 18 => typ == 2,
                    9 => ascii_ref(b"AV"),
                    10 => ascii_ref(b"23"),
                    12 | 25 => ascii_ref(b"KMN"),
                    14 | 16 | 23 => ascii_ref(b"TM"),
                    // Track / image direction / destination
                    // bearing: degrees, [0, 360).
                    15 | 17 | 24 => rationals(1).is_some_and(|v| v[0] < 360.0),
                    // DOP / speed / destination distance /
                    // horizontal positioning error.
                    11 | 13 | 26 | 31 => rationals(1).is_some(),
                    // Processing method / area information.
                    27 | 28 => typ == 7,
                    29 => datestamp_ok,
                    // GPSDifferential: SHORT 0/1 (always inline).
                    30 => typ == 3 && n == 1 && matches!(self.u16(value_field), Some(0 | 1)),
                    _ => true,
                };
                if !ok {
                    report.error(
                        "exif-bad-gps-tag",
                        format!("GPS tag {tag} is type {typ} count {n} with an out-of-spec value"),
                    );
                }
            }
            // Known-tag shapes with no decoder backstop in a
            // metadata IFD.
            match tag {
                296 => {
                    let v = self.u16(value_field).unwrap_or(0);
                    if typ != 3 || n != 1 || !(1..=3).contains(&v) {
                        report.error(
                            "tiff-bad-resolution-unit",
                            format!("ResolutionUnit type {typ} count {n} value {v}"),
                        );
                    }
                }
                282 | 283 => {
                    // X/YResolution: one positive rational.
                    let bytes: Option<(u32, u32)> = if typ == 5 && n == 1 {
                        let offset = if self.big {
                            self.u64(value_field).unwrap_or(0)
                        } else {
                            self.u32(value_field).unwrap_or(0) as u64
                        };
                        usize::try_from(offset)
                            .ok()
                            .and_then(|o| Some((self.u32(o)?, self.u32(o + 4)?)))
                    } else {
                        None
                    };
                    if !matches!(bytes, Some((num, den)) if num > 0 && den > 0) {
                        report.error(
                            "tiff-bad-resolution",
                            format!("tag {tag} is not one positive rational"),
                        );
                    }
                }
                306 | 36867 | 36868 => {
                    // DateTime forms: "YYYY:MM:DD HH:MM:SS\0".
                    if typ != 2 {
                        report.error(
                            "tiff-bad-datetime",
                            format!("tag {tag} DateTime is type {typ}, not ASCII"),
                        );
                    }
                    if typ == 2 {
                        let total = unit.saturating_mul(n);
                        let bytes: Option<&[u8]> = if total <= inline_cap {
                            self.data.get(value_field..value_field + total as usize)
                        } else {
                            let offset = if self.big {
                                self.u64(value_field).unwrap_or(0)
                            } else {
                                self.u32(value_field).unwrap_or(0) as u64
                            };
                            usize::try_from(offset).ok().and_then(|o| {
                                o.checked_add(total as usize)
                                    .and_then(|e| self.data.get(o..e))
                            })
                        };
                        let valid = bytes.is_some_and(|b| {
                            b.len() == 20
                                && b[19] == 0
                                && std::str::from_utf8(&b[..19])
                                    .is_ok_and(crate::exif::valid_exif_datetime)
                        });
                        if !valid {
                            report.error(
                                "tiff-bad-datetime",
                                format!("tag {tag} is not a valid EXIF datetime"),
                            );
                        }
                    }
                }
                36864 | 40960 => {
                    // ExifVersion/FlashpixVersion: UNDEFINED[4]
                    // of ASCII digits ("0232", "0100").
                    let ok = typ == 7
                        && n == 4
                        && self
                            .data
                            .get(value_field..value_field + 4)
                            .is_some_and(|b| b.iter().all(|c| c.is_ascii_digit()));
                    if !ok {
                        report.error(
                            "tiff-bad-exif-version",
                            format!("tag {tag} is not a 4-digit UNDEFINED version"),
                        );
                    }
                }
                513 => {
                    thumbnail.0 = Some(if unit == 8 {
                        self.u64(value_field).unwrap_or(0)
                    } else {
                        self.u32(value_field).unwrap_or(0) as u64
                    });
                }
                514 => {
                    thumbnail.1 = Some(if unit == 8 {
                        self.u64(value_field).unwrap_or(0)
                    } else {
                        self.u32(value_field).unwrap_or(0) as u64
                    });
                }
                _ => {}
            }
        }
        // Pixel segments (strip/tile offset + byte count):
        // extents the cross-check below holds against every
        // directory and value extent in the file.
        for (off_tag, count_tag) in [(273u16, 279u16), (324, 325)] {
            // Resolve one offset/count array to (base, unit,
            // count) without materialising it. There is no
            // element cap: past 100k strips the extent audit
            // silently stopped and strips pointing into a
            // later directory audited clean. The work stays
            // linear in the array the file actually carries:
            // an external array not fully inside the file
            // already errored as tiff-value-overruns-file in
            // the entry loop, so refusing it here is not a
            // silent stop, and it bounds the loop by the
            // file size instead of the declared count.
            let array = |want: u16| -> Option<(usize, usize, u64)> {
                let &(_, typ, n, value_field) =
                    segment_parts.iter().find(|&&(t, _, _, _)| t == want)?;
                // Spec types only; anything else already
                // errored as tiff-bad-geometry-tag-type (and
                // classic LONG8 as tiff-bigtiff-type-in-classic).
                if !(matches!(typ, 3 | 4) || (self.big && typ == 16)) {
                    return None;
                }
                let unit = Self::type_size(typ)? as usize;
                let total = (unit as u64).checked_mul(n)?;
                let base = if total <= inline_cap {
                    value_field
                } else {
                    let offset = if self.big {
                        self.u64(value_field)?
                    } else {
                        self.u32(value_field)? as u64
                    };
                    if !range_within(offset, total, self.data.len() as u64) {
                        return None;
                    }
                    usize::try_from(offset).ok()?
                };
                Some((base, unit, n))
            };
            let value_at = |(base, unit, _): (usize, usize, u64), k: u64| -> u64 {
                let at = base + k as usize * unit;
                match unit {
                    2 => self.u16(at).unwrap_or(0) as u64,
                    8 => self.u64(at).unwrap_or(0),
                    _ => self.u32(at).unwrap_or(0) as u64,
                }
            };
            if let (Some(offsets), Some(counts)) = (array(off_tag), array(count_tag)) {
                // Identical extents (legal strip dedup, and
                // the >100k-strip shape) collapse here so
                // the sweep-line cross-checks stay small;
                // distinct extents are bounded by the array
                // bytes present in the file.
                let mut seen: HashSet<(usize, usize)> = HashSet::new();
                for k in 0..offsets.2.min(counts.2) {
                    let (off, len) = (value_at(offsets, k), value_at(counts, k));
                    if let (Ok(start), Ok(len)) = (usize::try_from(off), usize::try_from(len)) {
                        let extent = (start, start.saturating_add(len));
                        if seen.insert(extent) {
                            segment_extents.push(extent);
                        }
                    }
                }
            }
        }
        // JPEG thumbnail extent (513/514): both tags or
        // neither, inside the file, a JPEG stream, and
        // cross-checked like a pixel segment.
        match thumbnail {
            (Some(off), Some(len)) => {
                let ok = len >= 4
                    && range_within(off, len, self.data.len() as u64)
                    && usize::try_from(off).is_ok_and(|o| {
                        self.data.get(o..o + 2) == Some(&[0xFF, 0xD8])
                            && self.data.get(o + len as usize - 2..o + len as usize)
                                == Some(&[0xFF, 0xD9])
                    });
                if !ok {
                    report.error(
                        "tiff-bad-thumbnail-extent",
                        "JPEG thumbnail extent is empty, outside the file, or not a JPEG stream",
                    );
                } else if let (Ok(start), Ok(len)) = (usize::try_from(off), usize::try_from(len)) {
                    segment_extents.push((start, start.saturating_add(len)));
                    // Framing (SOI/EOI) is not structure:
                    // the thumbnail gets the JPEG
                    // sub-audit EXIF/XMP/ICC carriers get.
                    if audit_jpeg(&self.data[start..start + len]).has_errors() {
                        report.error(
                            "tiff-thumbnail-subaudit",
                            "JPEG thumbnail is not a well-formed JPEG stream",
                        );
                    }
                }
            }
            (None, None) => {}
            _ => report.error(
                "tiff-bad-thumbnail-extent",
                "JPEG thumbnail offset/length tag without its pair",
            ),
        }
        // The next-IFD pointer is part of the IFD: an entry
        // array that ends exactly at EOF is truncated, not a
        // clean single page (unwrap_or(0) hid that).
        let next_size = if self.big { 8 } else { 4 };
        if entries_end
            .checked_add(next_size)
            .is_none_or(|e| e > self.data.len())
        {
            report.error(
                "tiff-ifd-truncated",
                format!("IFD at {at} is missing its next-IFD pointer"),
            );
            return (0, sub_ifds);
        }
        ifd_extents.push((at, entries_end + next_size));
        let next = if self.big {
            usize::try_from(self.u64(entries_end).unwrap_or(0)).unwrap_or(usize::MAX)
        } else {
            self.u32(entries_end).unwrap_or(0) as usize
        };
        (next, sub_ifds)
    }
}

fn audit_tiff_like(data: &[u8], format: &'static str) -> AuditReport {
    let mut report = AuditReport::new(format);
    let le = if data.starts_with(b"II") {
        true
    } else if data.starts_with(b"MM") {
        false
    } else {
        report.error("tiff-bad-byte-order", "missing II/MM byte-order mark");
        return report;
    };
    let mut t = TiffAudit {
        data,
        le,
        big: false,
    };
    let ifd0 = match t.u16(2) {
        Some(42) => t.u32(4).unwrap_or(0) as usize,
        Some(43) => {
            t.big = true;
            if t.u16(4) != Some(8) {
                report.error("bigtiff-bad-offset-size", "BigTIFF offset size is not 8");
                return report;
            }
            if t.u16(6) != Some(0) {
                // Every reader refuses this; a metadata-only
                // BigTIFF audited clean on structure alone.
                report.error(
                    "bigtiff-bad-reserved",
                    "BigTIFF reserved header field is not zero",
                );
                return report;
            }
            usize::try_from(t.u64(8).unwrap_or(0)).unwrap_or(usize::MAX)
        }
        other => {
            report.error(
                "tiff-bad-magic",
                format!("magic {other:?}, not 42 (TIFF) or 43 (BigTIFF)"),
            );
            return report;
        }
    };
    if ifd0 == 0 {
        report.error("tiff-no-ifd", "first IFD offset is zero");
        return report;
    }
    if ifd0 >= data.len() {
        report.error(
            "tiff-ifd-outside-file",
            format!("first IFD at {ifd0}, file is {} bytes", data.len()),
        );
        return report;
    }
    if ifd0 % 2 != 0 {
        report.error("tiff-ifd-odd-offset", "IFD offset is not word-aligned");
    }
    let mut visited = HashSet::new();
    let mut queue = vec![(ifd0, 0usize, IfdKind::Image)];
    let mut pages = 0usize;
    let mut ifd_extents: Vec<(usize, usize)> = Vec::new();
    let mut value_extents: Vec<(u16, u16, u64, usize, usize)> = Vec::new();
    let mut segment_extents: Vec<(usize, usize)> = Vec::new();
    while let Some((at, depth, kind)) = queue.pop() {
        let (next, subs) = t.audit_ifd(
            &mut report,
            at,
            kind,
            &mut visited,
            depth,
            &mut ifd_extents,
            &mut value_extents,
            &mut segment_extents,
        );
        for (sub, sub_kind) in subs {
            queue.push((sub, depth + 1, sub_kind));
        }
        if next != 0 {
            pages += 1;
            if pages > 1024 {
                report.error("tiff-too-many-pages", "IFD chain past 1024 pages");
                break;
            }
            // A chained directory keeps its kind: a GPS
            // IFD's successor is still read as GPS tags.
            queue.push((next, depth, kind));
        }
    }
    // Directories against each other: the visited set
    // catches an exact-offset cycle, but a sub-IFD target
    // inside its parent's entry field (parsing as an empty
    // IFD in the padding) audited clean. Any two directory
    // extents sharing bytes are parser geometry read as a
    // directory. Sweep-line over sorted extents.
    {
        let mut extents = ifd_extents.clone();
        extents.sort_unstable();
        let mut max_end = 0usize;
        let mut errors = 0usize;
        for (start, end) in extents {
            if start < max_end && errors < 16 {
                errors += 1;
                report.error(
                    "tiff-ifd-extents-overlap",
                    format!("directory at {start} overlaps another directory extent"),
                );
            }
            max_end = max_end.max(end);
        }
    }
    // Extent cross-checks are sweep-line, not pairwise:
    // 100k identical strip segments (legal dedup) or 512k
    // shared value extents made the pairwise loops
    // quadratic (billions of iterations) in a cheap
    // structural audit. Identical extents dedupe first;
    // overlap findings cap once the verdict is established.
    fn merged(mut extents: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
        extents.sort_unstable();
        let mut out: Vec<(usize, usize)> = Vec::new();
        for (start, end) in extents {
            if end <= start {
                continue;
            }
            match out.last_mut() {
                Some(last) if start <= last.1 => last.1 = last.1.max(end),
                _ => out.push((start, end)),
            }
        }
        out
    }
    fn overlaps_any(merged: &[(usize, usize)], start: usize, end: usize) -> bool {
        if end <= start {
            return false;
        }
        let i = merged.partition_point(|&(_, e)| e <= start);
        merged.get(i).is_some_and(|&(s, _)| s < end)
    }
    let ifd_merged = merged(ifd_extents.clone());
    let segment_merged = merged(segment_extents.clone());
    // A value extent overlapping ANY directory (not just
    // its own entry array, and including the next-IFD
    // pointer field) reads parser geometry as field data.
    // A value laid over pixel data reads pixels as fields.
    let mut value_ifd_errors = 0usize;
    let mut value_segment_errors = 0usize;
    for &(tag, _, _, start, end) in &value_extents {
        if value_ifd_errors < 16 && overlaps_any(&ifd_merged, start, end) {
            value_ifd_errors += 1;
            report.error(
                "tiff-value-overlaps-ifd",
                format!("tag {tag} value extent overlaps a directory"),
            );
        }
        if value_segment_errors < 16 && overlaps_any(&segment_merged, start, end) {
            value_segment_errors += 1;
            report.error(
                "tiff-value-overlaps-segment",
                format!("tag {tag} value extent overlaps pixel data"),
            );
        }
    }
    // Partially shared value extents: two fields sharing
    // some but not all bytes. Exactly identical extents of
    // the same type/count are writer dedup and stay legal.
    {
        let mut extents = value_extents.clone();
        extents.sort_unstable_by_key(|&(tag, typ, n, start, end)| (start, end, typ, n, tag));
        extents.dedup_by(|a, b| a.1 == b.1 && a.2 == b.2 && a.3 == b.3 && a.4 == b.4);
        let mut active: Vec<(u16, u16, u64, usize, usize)> = Vec::new();
        let mut errors = 0usize;
        'values: for extent in extents {
            let (tag_b, typ_b, n_b, start_b, end_b) = extent;
            active.retain(|&(_, _, _, _, end_a)| end_a > start_b);
            for &(tag_a, typ_a, n_a, start_a, end_a) in &active {
                if start_a < end_b
                    && start_b < end_a
                    && !(start_a == start_b && end_a == end_b && typ_a == typ_b && n_a == n_b)
                {
                    errors += 1;
                    report.error(
                        "tiff-value-extents-overlap",
                        format!("tags {tag_a} and {tag_b} value extents partially overlap"),
                    );
                    if errors >= 16 {
                        break 'values;
                    }
                }
            }
            active.push(extent);
        }
    }
    // Segments against each other: partial overlap (or
    // containment with a different length) decodes the same
    // bytes as two row ranges. An exactly repeated segment
    // is the deliberate dedup form and stays legal.
    {
        let mut extents = segment_extents.clone();
        extents.sort_unstable();
        extents.dedup();
        let mut active: Vec<(usize, usize)> = Vec::new();
        let mut errors = 0usize;
        'segments: for b in extents {
            active.retain(|&(_, end)| end > b.0);
            for &a in &active {
                if a.0 < b.1 && b.0 < a.1 && a != b {
                    errors += 1;
                    report.error(
                        "tiff-segments-overlap",
                        "pixel segments partially overlap each other",
                    );
                    if errors >= 16 {
                        break 'segments;
                    }
                }
            }
            active.push(b);
        }
    }
    // A segment laid over any directory reads parser
    // geometry as pixels.
    let mut segment_ifd_errors = 0usize;
    for &(start, end) in &segment_extents {
        if segment_ifd_errors >= 16 {
            break;
        }
        if overlaps_any(&ifd_merged, start, end) {
            segment_ifd_errors += 1;
            report.error(
                "tiff-segment-overlaps-ifd",
                "pixel segment extent overlaps a directory",
            );
        }
    }
    report
}

/// Strict TIFF/BigTIFF structural audit: IFD chain and
/// sub-IFD cycles, entry/value bounds, duplicate and
/// out-of-order tags.
/// Does IFD0 claim to be an image (geometry/strip tags, or
/// no tags at all)? A metadata-only EXIF TIFF blob is not
/// an image claim and audits on structure alone.
fn tiff_claims_image(data: &[u8]) -> bool {
    let le = data.starts_with(b"II");
    let u16v = |at: usize| -> Option<u16> {
        let b: [u8; 2] = data.get(at..at + 2)?.try_into().ok()?;
        Some(if le {
            u16::from_le_bytes(b)
        } else {
            u16::from_be_bytes(b)
        })
    };
    let u32v = |at: usize| -> Option<u32> {
        let b: [u8; 4] = data.get(at..at + 4)?.try_into().ok()?;
        Some(if le {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        })
    };
    let u64v = |at: usize| -> Option<u64> {
        let b: [u8; 8] = data.get(at..at + 8)?.try_into().ok()?;
        Some(if le {
            u64::from_le_bytes(b)
        } else {
            u64::from_be_bytes(b)
        })
    };
    let (ifd0, big) = match u16v(2) {
        Some(42) => (u32v(4).unwrap_or(0) as usize, false),
        Some(43) => (
            usize::try_from(u64v(8).unwrap_or(0)).unwrap_or(usize::MAX),
            true,
        ),
        _ => return true,
    };
    // Every IFD in the chain, not just IFD0: a
    // metadata-only first page hid a corrupt image
    // page from decoder agreement. SubIFDs (tag 330)
    // claim images too: a metadata IFD0 pointing at a
    // corrupt SubIFD image audited structural-only.
    let mut queue = vec![ifd0];
    let mut visited = HashSet::new();
    while let Some(ifd) = queue.pop() {
        if ifd == 0 {
            continue;
        }
        if ifd >= data.len() {
            return true;
        }
        if !visited.insert(ifd) {
            continue;
        }
        if visited.len() > 1024 {
            return true;
        }
        let (count, header, entry) = if big {
            (u64v(ifd).unwrap_or(0) as usize, 8usize, 20usize)
        } else {
            (u16v(ifd).unwrap_or(0) as usize, 2usize, 12usize)
        };
        if count == 0 || count > 512 {
            return true;
        }
        for i in 0..count {
            let e = ifd + header + i * entry;
            match u16v(e) {
                Some(256 | 257 | 262 | 273 | 324) => return true,
                Some(34665 | 34853 | 40965) => {
                    // An image claim behind an Exif/GPS/
                    // Interop pointer is still an image
                    // claim (proof16 followed SubIFDs only).
                    // The unit comes from the type (LONG/IFD
                    // 4 bytes, LONG8/IFD8 8), not the container.
                    let value_field = e + if big { 12 } else { 8 };
                    let ptr = if matches!(u16v(e + 2), Some(16 | 18)) {
                        usize::try_from(u64v(value_field).unwrap_or(0)).unwrap_or(usize::MAX)
                    } else {
                        u32v(value_field).unwrap_or(0) as usize
                    };
                    if ptr != 0 {
                        queue.push(ptr);
                    }
                }
                Some(330) => {
                    let n = if big {
                        u64v(e + 4).unwrap_or(0)
                    } else {
                        u32v(e + 4).unwrap_or(0) as u64
                    };
                    let unit = if matches!(u16v(e + 2), Some(16 | 18)) {
                        8usize
                    } else {
                        4usize
                    };
                    let inline_cap = if big { 8u64 } else { 4u64 };
                    let value_field = e + if big { 12 } else { 8 };
                    // Checked: attacker count >= 2^61
                    // overflowed n*unit (debug panic /
                    // release wrap to inline). Overflow
                    // fails closed: claims an image.
                    let Some(byte_len) = n.checked_mul(unit as u64) else {
                        return true;
                    };
                    let base = if byte_len <= inline_cap {
                        value_field
                    } else if big {
                        usize::try_from(u64v(value_field).unwrap_or(0)).unwrap_or(usize::MAX)
                    } else {
                        u32v(value_field).unwrap_or(0) as usize
                    };
                    for k in 0..(n as usize).min(64) {
                        let at = base.saturating_add(k * unit);
                        let ptr = if unit == 8 {
                            usize::try_from(u64v(at).unwrap_or(0)).unwrap_or(usize::MAX)
                        } else {
                            u32v(at).unwrap_or(0) as usize
                        };
                        if ptr != 0 {
                            queue.push(ptr);
                        }
                    }
                }
                _ => {}
            }
        }
        let next_at = ifd + header + count * entry;
        let next = if big {
            usize::try_from(u64v(next_at).unwrap_or(0)).unwrap_or(usize::MAX)
        } else {
            u32v(next_at).unwrap_or(0) as usize
        };
        if next != 0 {
            queue.push(next);
        }
    }
    false
}

pub fn audit_tiff(data: &[u8]) -> AuditReport {
    let mut report = audit_tiff_like(data, "TIFF");
    // Structural walk alone called an imageless IFD and a
    // strip past EOF clean. Audit must agree with the
    // decoder/info path on whether an image exists.
    if !report.has_errors() && tiff_claims_image(data) {
        // Every page, not just page 0: a corrupt second
        // page (strip past EOF) audited clean while
        // decode_tiff_page rejected it. Page count is
        // bounded by the IFD-chain walk; past the audit
        // cap the audit is explicitly incomplete.
        match crate::tiff::tiff_info(data) {
            Err(e) => report.error("tiff-no-decodable-image", e),
            Ok(info) => {
                const MAX_AUDIT_PAGES: usize = 256;
                if info.pages > MAX_AUDIT_PAGES {
                    report.error(
                        "tiff-too-many-pages",
                        format!(
                            "{} pages; audit examined {MAX_AUDIT_PAGES} (incomplete audit)",
                            info.pages
                        ),
                    );
                }
                // Aggregate audited-pixel budget: pages
                // sharing one strip (or compressed) made a
                // small file decode gigapixels in audit,
                // contradicting its structural/cheap
                // contract. Past the budget the audit is
                // explicitly incomplete, never clean.
                const MAX_AUDIT_PIXELS: u64 = 16_777_216;
                let mut audited_pixels = 0u64;
                for page in 0..info.pages.min(MAX_AUDIT_PAGES) {
                    let page_pixels = crate::tiff::tiff_page_info(data, page)
                        .map(|p| p.width as u64 * p.height as u64)
                        .unwrap_or(0);
                    if audited_pixels + page_pixels > MAX_AUDIT_PIXELS {
                        report.error(
                            "tiff-audit-pixel-budget",
                            format!(
                                "page {} exceeds the {MAX_AUDIT_PIXELS}-pixel audit budget (incomplete audit)",
                                page + 1
                            ),
                        );
                        break;
                    }
                    audited_pixels += page_pixels;
                    if let Err(e) = crate::tiff::decode_tiff_page(data, page) {
                        report.error("tiff-no-decodable-image", format!("page {}: {e}", page + 1));
                        break;
                    }
                }
            }
        }
    }
    report
}

/// Audit a raw EXIF TIFF blob (the payload after `Exif\0\0`,
/// or a PNG `eXIf` / WebP `EXIF` chunk body) with the same
/// IFD walk, labelled for metadata reporting.
pub fn audit_exif_tiff(data: &[u8]) -> AuditReport {
    audit_tiff_like(data, "EXIF")
}

// ------------------------------------------------------------- XMP/IPTC

/// Strict XMP packet audit. The tolerant extractor in
/// [`crate::metadata`] reads fields from almost anything;
/// this checks the packet is what it claims: bounded size,
/// no DOCTYPE/ENTITY declarations (entity-expansion shape),
/// balanced `rdf:Description`, and a rating in range.
pub fn audit_xmp_packet(xml: &str) -> AuditReport {
    let mut report = AuditReport::new("XMP");
    if xml.len() > crate::metadata::MAX_XMP_BYTES {
        report.error(
            "xmp-over-size-cap",
            format!(
                "packet is {} bytes, cap is {}",
                xml.len(),
                crate::metadata::MAX_XMP_BYTES
            ),
        );
    }
    // Case-insensitive scan without copying the (possibly
    // far over-cap) packet: to_ascii_lowercase allocated a
    // second copy of attacker-sized input before the cap
    // finding above could mean anything.
    let has_ci = |needle: &[u8]| {
        xml.as_bytes()
            .windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle))
    };
    if has_ci(b"<!doctype") || has_ci(b"<!entity") {
        report.error(
            "xmp-doctype-entity",
            "DOCTYPE/ENTITY declaration in XMP packet (entity-expansion shape)",
        );
    }
    if !xml.contains("xmpmeta") && !xml.contains("rdf:RDF") && !xml.contains("rdf:Description") {
        report.error(
            "xmp-no-rdf-structure",
            "packet has no xmpmeta/RDF structure; fields may be lookalikes",
        );
    }
    // Entity density: a packet that is mostly `&...;` is an
    // expansion attempt, not metadata.
    let entities = xml.matches('&').count();
    if entities > 4096 {
        report.error(
            "xmp-entity-dense",
            format!("{entities} entity references in packet"),
        );
    }
    let meta = crate::metadata::parse_xmp(xml);
    if meta.is_empty() {
        report.info(
            "xmp-no-known-fields",
            "no title/description/keywords/rating parsed",
        );
    }
    // Unclosed known elements: the extractor returns None for
    // these, which a UI might read as "field absent" when the
    // packet actually tried (and failed) to state it.
    // Rating/date claims the reader voids must not audit
    // clean: out-of-range or fractional rating, invalid
    // Create/Modify dates, modify before create, duplicate
    // rating properties.
    {
        let ratings: Vec<String> = crate::metadata::xmp_property_values(xml, "xmp:Rating");
        if ratings.len() > 1 {
            report.error("xmp-duplicate-rating", "xmp:Rating stated more than once");
        }
        for rating in &ratings {
            let ok = rating
                .trim()
                .parse::<i8>()
                .is_ok_and(|r| (-1..=5).contains(&r));
            if !ok {
                report.error(
                    "xmp-bad-rating",
                    format!("xmp:Rating {rating:?} is not -1..=5"),
                );
            }
        }
        let create = crate::metadata::xmp_property_values(xml, "xmp:CreateDate");
        let modify = crate::metadata::xmp_property_values(xml, "xmp:ModifyDate");
        for (name, values) in [("CreateDate", &create), ("ModifyDate", &modify)] {
            if values.len() > 1 {
                report.error(
                    "xmp-duplicate-date",
                    format!("xmp:{name} stated more than once"),
                );
            }
            for value in values {
                if !crate::metadata::valid_xmp_date(value) {
                    report.error(
                        "xmp-bad-date",
                        format!("xmp:{name} {value:?} is not a valid XMP date"),
                    );
                }
            }
        }
        if let (Some(c), Some(m)) = (create.first(), modify.first()) {
            if crate::metadata::valid_xmp_date(c)
                && crate::metadata::valid_xmp_date(m)
                && c.len() >= 19
                && m.len() >= 19
                && c[19..] == m[19..]
                && m.as_str() < c.as_str()
            {
                report.error(
                    "xmp-modify-before-create",
                    "xmp:ModifyDate precedes xmp:CreateDate",
                );
            }
        }
    }
    for tag in [
        "dc:title",
        "dc:description",
        "dc:subject",
        "dc:creator",
        "xmp:Rating",
    ] {
        let open = format!("<{tag}");
        let close = format!("</{tag}>");
        if xml.contains(&open) && !xml.contains(&close) && !xml.contains(&format!("<{tag}/>")) {
            report.error(
                "xmp-unclosed-element",
                format!("<{tag}> has no closing tag"),
            );
        }
    }
    report
}

/// Strict IPTC-IIM stream audit: record framing, extended
/// lengths, truncation, duplicate singleton datasets, and
/// calendar validity of the date dataset.
pub fn audit_iptc_stream(data: &[u8]) -> AuditReport {
    let mut report = AuditReport::new("IPTC");
    let mut pos = 0usize;
    let mut seen_singletons = HashSet::new();
    let mut records = 0usize;
    while pos < data.len() {
        if data[pos] != 0x1C {
            report.error(
                "iptc-bad-record-tag",
                format!("byte {pos} is {:#04x}, not the 0x1C record tag", data[pos]),
            );
            break;
        }
        if pos + 5 > data.len() {
            report.error("iptc-truncated-header", "dataset header runs to EOF");
            break;
        }
        let record = data[pos + 1];
        let dataset = data[pos + 2];
        let raw_len = u16::from_be_bytes([data[pos + 3], data[pos + 4]]) as usize;
        pos += 5;
        let len = if raw_len & 0x8000 != 0 {
            let len_bytes = raw_len & 0x7fff;
            if len_bytes == 0 || len_bytes > 4 || pos + len_bytes > data.len() {
                report.error(
                    "iptc-bad-extended-length",
                    format!("extended length uses {len_bytes} byte(s)"),
                );
                break;
            }
            let mut value = 0usize;
            for &b in &data[pos..pos + len_bytes] {
                value = (value << 8) | b as usize;
            }
            if value < 0x8000 || data[pos] == 0 {
                report.error(
                    "iptc-noncanonical-extended-length",
                    "extended length encodes a short-form value or has leading zeros",
                );
            }
            pos += len_bytes;
            value
        } else {
            raw_len
        };
        if pos + len > data.len() {
            report.error(
                "iptc-dataset-overruns-stream",
                format!(
                    "record {record} dataset {dataset} claims {len} bytes at {pos}, stream is {}",
                    data.len()
                ),
            );
            break;
        }
        let value = &data[pos..pos + len];
        records += 1;
        if record == 2 {
            // Interior NUL with non-zero bytes after it:
            // readers truncate at the NUL and the tail is
            // unaccounted payload (zero padding is fine).
            if let Some(end) = value.iter().position(|&b| b == 0) {
                if value[end..].iter().any(|&b| b != 0) {
                    report.error(
                        "iptc-interior-nul",
                        format!("dataset 2:{dataset} has bytes after an interior NUL"),
                    );
                }
            }
        }
        // Envelope record version and unknown records.
        if record == 1 && dataset == 90 && value != b"\x1b%G" {
            report.error(
                "iptc-non-utf8-charset",
                "coded character set is not UTF-8 (ESC % G)",
            );
        }
        if record == 2 && std::str::from_utf8(value).is_err() {
            report.error(
                "iptc-non-utf8-text",
                format!("dataset 2:{dataset} is not UTF-8 text"),
            );
        }
        if record == 1 && dataset == 0 && value != [0, 2] {
            report.error(
                "iptc-bad-envelope-version",
                "record 1 dataset 0 is not model version 2",
            );
        }
        if !matches!(record, 1 | 2 | 3 | 7 | 8 | 9) {
            report.error(
                "iptc-unknown-record",
                format!("record {record} is not an IIM record"),
            );
        }
        if record == 2 {
            // Singletons: everything except the repeatable
            // datasets (supplemental category 20, keywords
            // 25, byline 80, byline title 85, contact 118).
            if !matches!(dataset, 20 | 25 | 80 | 85 | 118) && !seen_singletons.insert(dataset) {
                report.error(
                    "iptc-duplicate-dataset",
                    format!("dataset 2:{dataset} appears twice; the field is ambiguous"),
                );
            }
            if dataset == 55 {
                let text = String::from_utf8_lossy(value);
                let text = text.trim();
                let valid = text.len() == 8 && text.bytes().all(|b| b.is_ascii_digit()) && {
                    let year = text[0..4].parse::<u32>().unwrap_or(0);
                    let month = text[4..6].parse::<u32>().unwrap_or(0);
                    let day = text[6..8].parse::<u32>().unwrap_or(0);
                    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
                    let days = match month {
                        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
                        4 | 6 | 9 | 11 => 30,
                        2 if leap => 29,
                        2 => 28,
                        _ => 0,
                    };
                    (1..=days).contains(&day)
                };
                if !valid {
                    report.error(
                        "iptc-bad-date",
                        format!("date-created {text:?} is not a CCYYMMDD date"),
                    );
                }
            }
            if len > 8192 {
                report.error(
                    "iptc-oversized-dataset",
                    format!("dataset 2:{dataset} is {len} bytes"),
                );
            }
            // Per-dataset maxima and fixed shapes (IIM spec):
            // oversized fields truncate in readers into
            // partial-as-complete values.
            let max_len = match dataset {
                5 => Some(64),
                10 => Some(1),
                15 => Some(3),
                20 => Some(32),
                25 => Some(64),
                30 | 37 | 55 | 65 => Some(8),
                35 | 38 | 60 => Some(11),
                40 => Some(256),
                80 | 85 | 90 | 92 | 95 | 103 | 110 | 115 | 122 => Some(32),
                100 => Some(3),
                101 => Some(64),
                105 => Some(256),
                116 => Some(128),
                118 => Some(128),
                120 => Some(2000),
                131 => Some(1),
                _ => None,
            };
            if max_len.is_some_and(|max| len > max) {
                report.error(
                    "iptc-field-too-long",
                    format!("dataset 2:{dataset} is {len} bytes, spec maximum exceeded"),
                );
            }
            let text = std::str::from_utf8(value).unwrap_or("");
            let digits = |t: &str| t.bytes().all(|b| b.is_ascii_digit());
            let valid_date = |t: &str| {
                t.len() == 8 && digits(t) && {
                    let year = t[0..4].parse::<u32>().unwrap_or(0);
                    let month = t[4..6].parse::<u32>().unwrap_or(0);
                    let day = t[6..8].parse::<u32>().unwrap_or(0);
                    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
                    let days = match month {
                        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
                        4 | 6 | 9 | 11 => 30,
                        2 if leap => 29,
                        2 => 28,
                        _ => 0,
                    };
                    year >= 1 && (1..=days).contains(&day)
                }
            };
            let valid_time = |t: &str| {
                // HHMMSS±HHMM. Byte-based throughout: a multibyte
                // char crossing a field boundary must report a bad
                // shape, never panic on a non-char-boundary slice.
                let b = t.as_bytes();
                let num = |i: usize| -> u32 {
                    b.get(i..i + 2).map_or(99, |p| {
                        p.iter().fold(0u32, |a, c| a * 10 + u32::from(c - b'0'))
                    })
                };
                b.len() == 11
                    && b[..6].iter().all(u8::is_ascii_digit)
                    && matches!(b[6], b'+' | b'-')
                    && b[7..].iter().all(u8::is_ascii_digit)
                    && num(0) < 24
                    && num(2) < 60
                    && num(4) <= 60
                    && num(7) <= 14
                    && num(9) < 60
            };
            let shape_ok = match dataset {
                10 => len == 1 && value[0].is_ascii_digit() && value[0] <= b'8',
                15 => len == 3,
                30 | 37 | 65 => valid_date(text),
                35 | 38 | 60 => valid_time(text),
                100 => len == 3,
                131 => matches!(value, b"P" | b"L" | b"S"),
                _ => true,
            };
            if !shape_ok {
                report.error(
                    "iptc-bad-dataset-shape",
                    format!("dataset 2:{dataset} value {text:?} is not its spec shape"),
                );
            }
        }
        pos += len;
        if records > 100_000 {
            report.error(
                "iptc-many-records",
                "over 100000 datasets; audit walk stopped (incomplete audit)",
            );
            break;
        }
    }
    if records == 0 && report.findings.is_empty() {
        report.warning("iptc-empty", "no datasets in stream");
    }
    report
}

// ------------------------------------------------------ still formats

/// QOI audit without decoding: header sanity, end marker,
/// and an op-stream walk that counts pixels (never storing
/// them) to prove the stream produces exactly `w*h` pixels
/// and consumes the body exactly.
pub fn audit_qoi(data: &[u8]) -> AuditReport {
    let mut report = AuditReport::new("QOI");
    if data.len() < 22 || !data.starts_with(b"qoif") {
        report.error(
            "qoi-truncated-header",
            "missing qoif header / end marker room",
        );
        return report;
    }
    let w = be_u32(data, 4).unwrap_or(0) as u64;
    let h = be_u32(data, 8).unwrap_or(0) as u64;
    check_pixel_claim(&mut report, "QOI", w, h);
    let channels = data[12];
    if channels != 3 && channels != 4 {
        report.error("qoi-bad-channels", format!("channel count {channels}"));
    }
    if data[13] > 1 {
        report.error(
            "qoi-bad-colorspace",
            format!("colorspace byte {}", data[13]),
        );
    }
    if data[data.len() - 8..] != [0, 0, 0, 0, 0, 0, 0, 1] {
        report.error(
            "qoi-missing-end-marker",
            "last 8 bytes are not the QOI end marker",
        );
        return report;
    }
    let body = &data[14..data.len() - 8];
    let want = w.saturating_mul(h);
    if want > body.len() as u64 * 62 {
        report.error(
            "qoi-body-too-small",
            format!(
                "{want} pixels cannot come from a {}-byte op stream",
                body.len()
            ),
        );
        return report;
    }
    let mut produced = 0u64;
    let mut i = 0usize;
    // Track pixel/index state like the decoder: an INDEX
    // op recalling the initial transparent pixel in a
    // 3-channel stream audited clean while decode refused.
    let mut px = [0u8, 0, 0, 255];
    let mut index = [[0u8; 4]; 64];
    while produced < want {
        let Some(&op) = body.get(i) else {
            report.error(
                "qoi-op-stream-ended-early",
                format!("{produced} of {want} pixels"),
            );
            return report;
        };
        i += 1;
        let run = match op {
            0xFE => {
                if let Some(rgb) = body.get(i..i + 3) {
                    px[0..3].copy_from_slice(rgb);
                }
                i += 3;
                1
            }
            0xFF => {
                if let Some(rgba) = body.get(i..i + 4) {
                    px.copy_from_slice(rgba);
                }
                i += 4;
                1
            }
            _ if op & 0xC0 == 0x00 => {
                px = index[(op & 0x3F) as usize];
                1
            }
            _ if op & 0xC0 == 0x40 => {
                px[0] = px[0].wrapping_add(((op >> 4) & 3).wrapping_sub(2));
                px[1] = px[1].wrapping_add(((op >> 2) & 3).wrapping_sub(2));
                px[2] = px[2].wrapping_add((op & 3).wrapping_sub(2));
                1
            }
            _ if op & 0xC0 == 0x80 => {
                if let Some(&b2) = body.get(i) {
                    let dg = (op & 0x3F).wrapping_sub(32);
                    px[0] = px[0].wrapping_add(dg.wrapping_add((b2 >> 4).wrapping_sub(8)));
                    px[1] = px[1].wrapping_add(dg);
                    px[2] = px[2].wrapping_add(dg.wrapping_add((b2 & 0xF).wrapping_sub(8)));
                }
                i += 1;
                1
            }
            _ => (op & 0x3F) as u64 + 1,
        };
        if i > body.len() {
            report.error("qoi-truncated-op", "op payload runs past the body");
            return report;
        }
        index[(px[0] as usize * 3
            + px[1] as usize * 5
            + px[2] as usize * 7
            + px[3] as usize * 11)
            % 64] = px;
        if channels == 3 && px[3] != 255 {
            report.error(
                "qoi-alpha-in-rgb-stream",
                "alpha change in a 3-channel stream",
            );
            return report;
        }
        produced += run;
        if produced > want {
            report.error(
                "qoi-run-overruns-image",
                format!("op stream produces more than {want} pixels"),
            );
            return report;
        }
    }
    if i != body.len() {
        // The decoder refuses trailing op bytes; a
        // warning-only audit presented an unopenable
        // file as error-free.
        report.error(
            "qoi-trailing-ops",
            format!("{} unused op byte(s) after the last pixel", body.len() - i),
        );
    }
    report
}

/// TGA audit: header consistency (via the decoder's own
/// conservative sniff), colormap bounds, and pixel-data
/// plausibility against the bytes present.
pub fn audit_tga(data: &[u8]) -> AuditReport {
    let mut report = AuditReport::new("TGA");
    if data.len() < 18 {
        report.error("tga-truncated-header", "shorter than the 18-byte header");
        return report;
    }
    if !crate::formats::is_tga(data) {
        report.error(
            "tga-header-inconsistent",
            "header fields do not form a supported TGA variant",
        );
        return report;
    }
    let id_len = data[0] as usize;
    let cmap_type = data[1];
    let img_type = data[2];
    let cmap_len = le_u16(data, 5).unwrap_or(0) as usize;
    let cmap_depth = data[7] as usize;
    let w = le_u16(data, 12).unwrap_or(0) as u64;
    let h = le_u16(data, 14).unwrap_or(0) as u64;
    let depth = data[16] as usize;
    check_pixel_claim(&mut report, "TGA", w, h);
    let cmap_bytes = if cmap_type == 1 {
        cmap_len * cmap_depth.div_ceil(8)
    } else {
        0
    };
    let pixel_at = 18 + id_len + cmap_bytes;
    if pixel_at >= data.len() {
        report.error("tga-no-pixel-data", "colormap/id field consumes the file");
        return report;
    }
    let remaining = data.len() - pixel_at;
    let bytes = depth.div_ceil(8);
    let n = w.saturating_mul(h);
    let plausible = if matches!(img_type, 9 | 10 | 11) {
        n <= remaining as u64 * 128 / (1 + bytes as u64)
    } else {
        n.saturating_mul(bytes as u64) <= remaining as u64
    };
    if !plausible {
        report.error(
            "tga-pixel-claim-exceeds-data",
            format!("{n} pixels claimed, {remaining} byte(s) of pixel data present"),
        );
    }
    // TGA 2.0 footer signature, when present, must be exact.
    // (The old 17-byte slice vs 16-byte literal never matched.)
    if data.len() >= 26 && &data[data.len() - 18..data.len() - 2] == b"TRUEVISION-XFILE." {
        if data[data.len() - 1] != 0 {
            report.warning("tga-bad-footer", "footer signature not NUL-terminated");
        }
    }
    // Audit/decoder agreement: trailing junk, scanline-
    // crossing RLE and out-of-range colormap indices all
    // audited clean while the decoder refused them.
    if !report.has_errors() {
        if let Err(e) = crate::formats::decode_tga(data) {
            report.error("tga-decoder-rejects", e);
        }
    }
    report
}

/// ICO/CUR audit: directory bounds, entry ranges (including
/// entries pointing back into the directory), DIB geometry
/// vs directory geometry, palette-index range for indexed
/// entries.
pub fn audit_ico(data: &[u8]) -> AuditReport {
    let mut report = AuditReport::new("ICO");
    if !crate::formats::is_ico(data) {
        report.error("ico-bad-header", "missing ICO/CUR header");
        return report;
    }
    let count = le_u16(data, 4).unwrap_or(0) as usize;
    if count > 256 {
        report.error("ico-implausible-count", format!("{count} entries claimed"));
        return report;
    }
    let dir_end = 6 + count * 16;
    if dir_end > data.len() {
        report.error("ico-truncated-directory", "directory entries past EOF");
        return report;
    }
    let mut seen_sizes: HashSet<(u32, u32, u16)> = HashSet::new();
    let mut entry_extents: Vec<(usize, usize)> = Vec::new();
    for i in 0..count {
        let e = 6 + i * 16;
        let entry = &data[e..e + 16];
        let w = if entry[0] == 0 { 256 } else { entry[0] as u32 };
        let h = if entry[1] == 0 { 256 } else { entry[1] as u32 };
        let len = le_u32(entry, 8).unwrap_or(0) as usize;
        let offset = le_u32(entry, 12).unwrap_or(0) as usize;
        if len == 0 || offset.checked_add(len).is_none_or(|end| end > data.len()) {
            report.error(
                "ico-entry-outside-file",
                format!(
                    "entry {i} at {offset} ({len} bytes) outside {}-byte file",
                    data.len()
                ),
            );
            continue;
        }
        if offset < dir_end {
            report.error(
                "ico-entry-overlaps-directory",
                format!("entry {i} data overlaps the directory"),
            );
        }
        if entry[3] != 0 {
            report.error(
                "ico-entry-reserved-nonzero",
                format!("entry {i} reserved byte is {}", entry[3]),
            );
        }
        // CUR hotspot (planes/bpp fields) inside the cursor;
        // ICO color-count byte agrees with depth.
        if data[2] == 2 {
            let (hx, hy) = (le_u16(entry, 4).unwrap_or(0), le_u16(entry, 6).unwrap_or(0));
            if hx as u32 >= w || hy as u32 >= h {
                report.error(
                    "cur-hotspot-outside",
                    format!("entry {i} hotspot ({hx},{hy}) outside {w}x{h}"),
                );
            }
        }
        let dir_bpp_field = le_u16(entry, 6).unwrap_or(0);
        if data[2] == 1 && dir_bpp_field >= 8 && entry[2] != 0 {
            report.error(
                "ico-color-count-mismatch",
                format!("entry {i} color count {} at {dir_bpp_field}bpp", entry[2]),
            );
        }
        if !seen_sizes.insert((w, h, dir_bpp_field)) {
            report.error(
                "ico-duplicate-entry-size",
                format!("entry {i} duplicates an earlier {w}x{h} entry"),
            );
        }
        if entry_extents
            .iter()
            .any(|&(s, e)| offset < e && s < offset + len && (s, e) != (offset, offset + len))
        {
            report.error(
                "ico-entries-overlap",
                format!("entry {i} data partially overlaps another entry"),
            );
        }
        entry_extents.push((offset, offset + len));
        let body = &data[offset..offset + len];
        if body.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]) {
            let sub = audit_png(body);
            if sub.has_errors() {
                report.error(
                    "ico-png-entry-findings",
                    format!("entry {i} PNG: {}", sub.summary()),
                );
            }
            // Directory geometry must describe the PNG:
            // the decoder only opens the largest entry,
            // so a mismatched smaller entry audited clean.
            if body.len() >= 24 && &body[12..16] == b"IHDR" {
                let pw = be_u32(body, 16).unwrap_or(0);
                let ph = be_u32(body, 20).unwrap_or(0);
                if pw != w || ph != h {
                    report.error(
                        "ico-png-directory-mismatch",
                        format!("entry {i}: PNG {pw}x{ph} vs directory {w}x{h}"),
                    );
                }
            }
            continue;
        }
        if body.len() < 40 {
            report.error(
                "ico-truncated-dib",
                format!("entry {i} DIB header truncated"),
            );
            continue;
        }
        let dib_w = le_u32(body, 4).unwrap_or(0) as i32;
        let dib_h2 = le_u32(body, 8).unwrap_or(0) as i32;
        let bpp = le_u16(body, 14).unwrap_or(0);
        if dib_w != w as i32 || dib_h2 != (h as i32) * 2 {
            report.error(
                "ico-dib-directory-mismatch",
                format!("entry {i}: DIB {dib_w}x{} vs directory {w}x{h}", dib_h2 / 2),
            );
        }
        if !matches!(bpp, 1 | 4 | 8 | 24 | 32) {
            report.error("ico-bad-bpp", format!("entry {i} bit depth {bpp}"));
        } else if dib_w == w as i32 && dib_h2 == (h as i32) * 2 {
            // Exact DIB length for every entry, not just
            // the decoded one: trailing/truncated pixel
            // data in a smaller entry audited clean.
            let header_size = le_u32(body, 0).unwrap_or(0) as usize;
            let colors_used = le_u32(body, 32).unwrap_or(0) as usize;
            let palette_len = if bpp <= 8 {
                if colors_used == 0 {
                    1usize << bpp
                } else {
                    colors_used
                }
            } else {
                colors_used
            };
            let xor_row = ((w as usize * bpp as usize + 31) / 32) * 4;
            let and_row = ((w as usize + 31) / 32) * 4;
            let want = header_size
                .saturating_add(palette_len.saturating_mul(4))
                .saturating_add((xor_row + and_row).saturating_mul(h as usize));
            if !matches!(header_size, 40 | 52 | 56 | 108 | 124) || body.len() != want {
                report.error(
                    "ico-dib-length-mismatch",
                    format!(
                        "entry {i}: DIB is {} bytes, geometry needs {want}",
                        body.len()
                    ),
                );
            }
        }
        // Directory depth (ICO only; CUR stores hotspot-Y)
        // and palette-index range, as the decoder checks:
        // both audited clean while decode refused.
        if data[2] == 1 {
            let dir_bpp = le_u16(entry, 6).unwrap_or(0);
            if !matches!(dir_bpp, 0 | 1 | 2 | 4 | 8 | 24 | 32) || (dir_bpp != 0 && dir_bpp != bpp) {
                report.error(
                    "ico-directory-bpp-mismatch",
                    format!("entry {i}: directory {dir_bpp}bpp vs DIB {bpp}bpp"),
                );
            }
        }
        if matches!(bpp, 1 | 4 | 8) && dib_w > 0 && dib_h2 > 0 {
            let header_size = le_u32(body, 0).unwrap_or(40) as usize;
            let colors_used = le_u32(body, 32).unwrap_or(0) as usize;
            let palette_len = if colors_used == 0 {
                1usize << bpp
            } else {
                colors_used
            };
            let xor_at = header_size + palette_len * 4;
            let xor_row = ((w as usize * bpp as usize + 31) / 32) * 4;
            let mut bad_index = false;
            for row in 0..h as usize {
                for x in 0..w as usize {
                    let at = xor_at + row * xor_row;
                    let idx = match bpp {
                        8 => body.get(at + x).copied().map(|v| v as usize),
                        4 => body.get(at + x / 2).map(|v| {
                            if x % 2 == 0 {
                                (v >> 4) as usize
                            } else {
                                (v & 0x0f) as usize
                            }
                        }),
                        _ => body
                            .get(at + x / 8)
                            .map(|v| ((v >> (7 - x % 8)) & 1) as usize),
                    };
                    if idx.is_some_and(|idx| idx >= palette_len) {
                        bad_index = true;
                    }
                }
            }
            if bad_index {
                report.error(
                    "ico-palette-index-out-of-range",
                    format!("entry {i}: pixel index past the {palette_len}-entry palette"),
                );
            }
        }
    }
    // Audit/decoder agreement: trailing bytes, PNG-entry
    // dimension mismatch and DIB compression audited clean.
    if !report.has_errors() {
        if let Err(e) = crate::formats::decode_ico(data) {
            report.error("ico-decoder-rejects", e);
        }
    }
    report
}

/// PAM audit: header fields, duplicate keys, TUPLTYPE/DEPTH
/// agreement, exact body size.
pub fn audit_pam(data: &[u8]) -> AuditReport {
    let mut report = AuditReport::new("PAM");
    if !crate::formats::is_pam(data) {
        report.error("pam-bad-magic", "missing P7 magic");
        return report;
    }
    // Line-exact ENDHDR in the same 64 KiB window the
    // decoder scans: a comment merely mentioning ENDHDR is
    // not the end of the header, and a valid header with a
    // long comment is not "missing ENDHDR" either. The old
    // substring search disagreed with the decoder both ways.
    let scan = &data[..data.len().min(65_536)];
    let mut head_len = None;
    let mut at = 0usize;
    while at < scan.len() {
        let line_end = scan[at..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|i| at + i)
            .unwrap_or(scan.len());
        let line = &scan[at..line_end];
        if line.strip_suffix(b"\r").unwrap_or(line) == b"ENDHDR" {
            head_len = Some(line_end);
            break;
        }
        at = line_end + 1;
    }
    let Some(head_len) = head_len else {
        report.error("pam-missing-endhdr", "no ENDHDR line in the first 64 KiB");
        return report;
    };
    let Ok(text) = std::str::from_utf8(&data[..head_len]) else {
        report.error("pam-header-not-text", "header is not UTF-8");
        return report;
    };
    if text
        .chars()
        .any(|c| c.is_whitespace() && !matches!(c, ' ' | '\n' | '\r' | '\t'))
    {
        report.error(
            "pam-unicode-whitespace",
            "header uses non-ASCII whitespace as grammar",
        );
    }
    let (mut w, mut h, mut depth, mut maxval) = (0u64, 0u64, 0u64, 0u64);
    let mut tupl = "";
    let mut seen = HashSet::new();
    for line in text.lines() {
        let line = line.trim();
        let mut parts = line.split_whitespace();
        let (key, value) = (parts.next(), parts.next());
        if let Some(key) = key {
            if matches!(key, "WIDTH" | "HEIGHT" | "DEPTH" | "MAXVAL" | "TUPLTYPE")
                && !seen.insert(key)
            {
                report.error("pam-duplicate-key", format!("duplicate {key}"));
            }
            if parts.next().is_some() && matches!(key, "WIDTH" | "HEIGHT" | "DEPTH" | "MAXVAL") {
                report.warning("pam-extra-tokens", format!("extra tokens on {key} line"));
            }
        }
        match (key, value) {
            (Some("WIDTH"), Some(v)) => w = v.parse().unwrap_or(0),
            (Some("HEIGHT"), Some(v)) => h = v.parse().unwrap_or(0),
            (Some("DEPTH"), Some(v)) => depth = v.parse().unwrap_or(0),
            (Some("MAXVAL"), Some(v)) => maxval = v.parse().unwrap_or(0),
            (Some("TUPLTYPE"), Some(v)) => tupl = v,
            _ => {}
        }
    }
    check_pixel_claim(&mut report, "PAM", w, h);
    if !(1..=4).contains(&depth) || maxval == 0 || maxval > 65535 {
        report.error(
            "pam-bad-depth-maxval",
            format!("DEPTH {depth} / MAXVAL {maxval}"),
        );
        return report;
    }
    if !tupl.is_empty() {
        let want = match tupl {
            "BLACKANDWHITE" | "GRAYSCALE" => 1,
            "BLACKANDWHITE_ALPHA" | "GRAYSCALE_ALPHA" => 2,
            "RGB" => 3,
            "RGB_ALPHA" => 4,
            _ => 0,
        };
        if want == 0 {
            report.error("pam-unknown-tupltype", format!("TUPLTYPE {tupl}"));
        } else if want != depth {
            report.error(
                "pam-tupltype-depth-mismatch",
                format!("TUPLTYPE {tupl} implies DEPTH {want}, header says {depth}"),
            );
        }
        if tupl.starts_with("BLACKANDWHITE") && maxval != 1 {
            report.warning(
                "pam-blackandwhite-maxval",
                format!("BLACKANDWHITE with MAXVAL {maxval} (spec: 1)"),
            );
        }
    }
    let mut body_at = head_len;
    if data.get(body_at) == Some(&b'\r') {
        body_at += 1;
    }
    if data.get(body_at) == Some(&b'\n') {
        body_at += 1;
    }
    let bytes_per = if maxval > 255 { 2 } else { 1 };
    // saturating_mul all the way: w*h*depth can saturate
    // u64, and the trailing `* bytes_per` then overflowed
    // (panic in debug, wrap to a small "need" in release).
    let need = w
        .saturating_mul(h)
        .saturating_mul(depth)
        .saturating_mul(bytes_per);
    let have = data.len().saturating_sub(body_at) as u64;
    if have < need {
        report.error(
            "pam-truncated-body",
            format!("body is {have} bytes, header needs {need}"),
        );
    } else if have > need {
        report.warning(
            "pam-trailing-bytes",
            format!("{} trailing byte(s) after body", have - need),
        );
    }
    // A sample past MAXVAL is corrupt data the decoder
    // refuses; it audited clean.
    if have >= need {
        let body = &data[body_at..body_at + need as usize];
        let samples = (need / bytes_per) as usize;
        for i in 0..samples {
            let v = if bytes_per == 2 {
                u16::from_be_bytes([body[i * 2], body[i * 2 + 1]]) as u64
            } else {
                body[i] as u64
            };
            if v > maxval {
                report.error(
                    "pam-sample-exceeds-maxval",
                    format!("sample {v} exceeds MAXVAL {maxval}"),
                );
                break;
            }
        }
    }
    // Audit/decoder agreement (as TGA/ICO/PCX): grammar
    // and exactness failures the decoder rejects must not
    // audit clean or warning-only.
    if !report.has_errors() {
        if let Err(e) = crate::formats::decode_pam(data) {
            report.error("pam-decoder-rejects", e);
        }
    }
    report
}

/// PFM audit: header tokens, scale sanity, exact body size.
pub fn audit_pfm(data: &[u8]) -> AuditReport {
    let mut report = AuditReport::new("PFM");
    if !crate::formats::is_pfm(data) {
        report.error("pfm-bad-magic", "missing PF/Pf magic");
        return report;
    }
    let color = data[1] == b'F';
    let mut pos = 2usize;
    let mut tokens: Vec<&str> = Vec::new();
    while tokens.len() < 3 {
        if pos > 65_536 {
            report.error("pfm-header-too-large", "header exceeds 64 KiB");
            return report;
        }
        while pos < data.len() && data[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos < data.len() && data[pos] == b'#' {
            while pos < data.len() && data[pos] != b'\n' {
                pos += 1;
            }
            continue;
        }
        let start = pos;
        while pos < data.len() && !data[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if start == pos {
            report.error("pfm-truncated-header", "header tokens missing");
            return report;
        }
        if pos - start > 64 {
            report.error("pfm-token-too-long", "header token over 64 bytes");
            return report;
        }
        match std::str::from_utf8(&data[start..pos]) {
            Ok(t) => tokens.push(t),
            Err(_) => {
                report.error("pfm-header-not-text", "header token is not UTF-8");
                return report;
            }
        }
    }
    if data.get(pos) == Some(&b'\r') && data.get(pos + 1) == Some(&b'\n') {
        pos += 2;
    } else {
        pos += 1;
    }
    let w: u64 = tokens[0].parse().unwrap_or(0);
    let h: u64 = tokens[1].parse().unwrap_or(0);
    let scale: f32 = tokens[2].parse().unwrap_or(0.0);
    check_pixel_claim(&mut report, "PFM", w, h);
    if scale == 0.0 || !scale.is_finite() {
        report.error("pfm-bad-scale", format!("scale {scale}"));
    }
    let channels = if color { 3 } else { 1 };
    let need = w
        .saturating_mul(h)
        .saturating_mul(channels)
        .saturating_mul(4);
    let have = data.len().saturating_sub(pos) as u64;
    if have < need {
        report.error(
            "pfm-truncated-body",
            format!("body is {have} bytes, header needs {need}"),
        );
    } else if have > need {
        report.warning(
            "pfm-trailing-bytes",
            format!("{} trailing byte(s) after body", have - need),
        );
    }
    // Non-finite samples are refused by the decoder.
    if have >= need && scale.is_finite() && scale != 0.0 {
        let body = &data[pos..pos + need as usize];
        let little = scale < 0.0;
        for chunk in body.chunks_exact(4) {
            let bytes: [u8; 4] = chunk.try_into().unwrap();
            let v = if little {
                f32::from_le_bytes(bytes)
            } else {
                f32::from_be_bytes(bytes)
            };
            if !v.is_finite() {
                report.error("pfm-non-finite-sample", "float sample is NaN or infinite");
                break;
            }
        }
    }
    if !report.has_errors() {
        if let Err(e) = crate::formats::decode_pfm(data) {
            report.error("pfm-decoder-rejects", e);
        }
    }
    report
}

/// farbfeld audit: dimensions and exact body size.
pub fn audit_farbfeld(data: &[u8]) -> AuditReport {
    let mut report = AuditReport::new("farbfeld");
    if data.len() < 16 || !data.starts_with(b"farbfeld") {
        report.error("farbfeld-truncated-header", "missing farbfeld header");
        return report;
    }
    let w = be_u32(data, 8).unwrap_or(0) as u64;
    let h = be_u32(data, 12).unwrap_or(0) as u64;
    check_pixel_claim(&mut report, "farbfeld", w, h);
    let need = w.saturating_mul(h).saturating_mul(8);
    let have = (data.len() - 16) as u64;
    if have < need {
        report.error(
            "farbfeld-truncated-body",
            format!("body is {have} bytes, header needs {need}"),
        );
    } else if have > need {
        report.warning(
            "farbfeld-trailing-bytes",
            format!("{} trailing byte(s) after body", have - need),
        );
    }
    if !report.has_errors() {
        if let Err(e) = crate::formats::decode_farbfeld(data) {
            report.error("farbfeld-decoder-rejects", e);
        }
    }
    report
}

/// PCX audit: header consistency, RLE scanline simulation
/// (counting only, no pixel allocation) proving every row
/// fills exactly, and trailer-palette presence for indexed
/// images.
pub fn audit_pcx(data: &[u8]) -> AuditReport {
    let mut report = AuditReport::new("PCX");
    if !crate::formats::is_pcx(data) {
        report.error("pcx-header-inconsistent", "header fields do not form a PCX");
        return report;
    }
    let bpp = data[3] as usize;
    let planes = data[65] as usize;
    let xmin = le_u16(data, 4).unwrap_or(0) as u64;
    let ymin = le_u16(data, 6).unwrap_or(0) as u64;
    let xmax = le_u16(data, 8).unwrap_or(0) as u64;
    let ymax = le_u16(data, 10).unwrap_or(0) as u64;
    let (w, h) = (xmax - xmin + 1, ymax - ymin + 1);
    check_pixel_claim(&mut report, "PCX", w, h);
    let bpl = le_u16(data, 66).unwrap_or(0) as usize;
    let row_bytes = bpl * planes;
    // The 256-colour trailer palette is not scanline data:
    // simulating RLE into it let a truncated file "fill"
    // its last rows from palette bytes and audit clean
    // while the decoder (correctly) refused it.
    let data_end =
        if bpp == 8 && planes == 1 && data.len() >= 128 + 769 && data[data.len() - 769] == 0x0C {
            data.len() - 769
        } else {
            data.len()
        };
    // Simulate RLE row filling without materialising pixels.
    let mut pos = 128usize;
    for row in 0..h {
        let mut filled = 0usize;
        while filled < row_bytes {
            let Some(&byte) = data.get(pos).filter(|_| pos < data_end) else {
                report.error(
                    "pcx-truncated-scanlines",
                    format!("row {row} of {h} runs to EOF"),
                );
                return report;
            };
            pos += 1;
            if byte >= 0xC0 {
                let count = (byte & 0x3F) as usize;
                if pos >= data_end {
                    report.error("pcx-truncated-run", "RLE run value missing");
                    return report;
                }
                pos += 1;
                if count == 0 || filled + count > row_bytes {
                    report.error(
                        "pcx-run-overruns-scanline",
                        format!("row {row}: run of {count} at {filled}/{row_bytes}"),
                    );
                    return report;
                }
                filled += count;
            } else {
                filled += 1;
            }
        }
    }
    if bpp == 8 && planes == 1 {
        let has_trailer = data.len() >= 769 && data[data.len() - 769] == 0x0C;
        if !has_trailer {
            report.warning(
                "pcx-missing-trailer-palette",
                "256-colour PCX without the 0x0C trailer palette",
            );
        }
    }
    if pos < data.len() {
        let trailer = if bpp == 8 && planes == 1 { 769 } else { 0 };
        if data.len() - pos > trailer {
            report.warning(
                "pcx-trailing-bytes",
                format!("{} byte(s) after scanline data", data.len() - pos - trailer),
            );
        }
    }
    // Audit/decoder agreement: palette-info, reserved
    // filler and plane-crossing runs audited clean.
    if !report.has_errors() {
        if let Err(e) = crate::formats::decode_pcx(data) {
            report.error("pcx-decoder-rejects", e);
        }
    }
    report
}

// -------------------------------------------------------- corpus harness

/// Deterministic xorshift64* RNG for corpus mutation. Same
/// seed, same corpus, on every machine — a failing case is
/// reproducible from its seed alone.
#[derive(Clone, Debug)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        // xorshift cannot start from zero.
        Rng(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    pub fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    /// Uniform-ish value in `0..n` (`n` must be non-zero).
    pub fn below(&mut self, n: usize) -> usize {
        debug_assert!(n > 0);
        (self.next_u64() % n as u64) as usize
    }

    pub fn byte(&mut self) -> u8 {
        self.next_u64() as u8
    }
}

/// Mutate `data` with `rounds` seeded operations chosen from
/// the shapes that historically break image parsers: byte
/// flips, zero/0xFF fills, truncation, extension with garbage,
/// chunk duplication, and — most importantly — overwriting
/// aligned u16/u32 fields with extreme values (0, 1, 0x7FFF,
/// 0xFFFF, 0x7FFF_FFFF, 0xFFFF_FFFF) to forge dimensions,
/// lengths and offsets.
pub fn mutate(data: &[u8], rng: &mut Rng, rounds: usize) -> Vec<u8> {
    let mut out = data.to_vec();
    for _ in 0..rounds {
        if out.is_empty() {
            out.push(rng.byte());
            continue;
        }
        match rng.below(8) {
            0 => {
                let at = rng.below(out.len());
                out[at] ^= 1 << rng.below(8);
            }
            1 => {
                let at = rng.below(out.len());
                out[at] = if rng.below(2) == 0 { 0 } else { 0xFF };
            }
            2 => {
                // Forge an aligned u16 field.
                if out.len() >= 2 {
                    let at = rng.below(out.len() - 1);
                    let v = [0u16, 1, 0x7FFF, 0x8000, 0xFFFF][rng.below(5)];
                    let bytes = if rng.below(2) == 0 {
                        v.to_le_bytes()
                    } else {
                        v.to_be_bytes()
                    };
                    out[at..at + 2].copy_from_slice(&bytes);
                }
            }
            3 => {
                // Forge an aligned u32 field.
                if out.len() >= 4 {
                    let at = rng.below(out.len() - 3);
                    let v =
                        [0u32, 1, 0x7FFF_FFFF, 0x8000_0000, 0xFFFF_FFFF, 100_000_000][rng.below(6)];
                    let bytes = if rng.below(2) == 0 {
                        v.to_le_bytes()
                    } else {
                        v.to_be_bytes()
                    };
                    out[at..at + 4].copy_from_slice(&bytes);
                }
            }
            4 => {
                let cut = rng.below(out.len());
                out.truncate(cut);
            }
            5 => {
                let extra = rng.below(64);
                for _ in 0..extra {
                    out.push(rng.byte());
                }
            }
            6 => {
                // Duplicate a slice (chunk/segment replay).
                let start = rng.below(out.len());
                let len = (1 + rng.below(64)).min(out.len() - start);
                let slice: Vec<u8> = out[start..start + len].to_vec();
                let at = rng.below(out.len());
                for (i, b) in slice.into_iter().enumerate() {
                    out.insert(at + i, b);
                }
            }
            _ => {
                // Zero or 0xFF a run.
                let start = rng.below(out.len());
                let len = (1 + rng.below(32)).min(out.len() - start);
                let v = if rng.below(2) == 0 { 0 } else { 0xFF };
                out[start..start + len].fill(v);
            }
        }
        // Keep mutated cases bounded so a sweep stays fast and
        // a single case cannot grow without limit.
        if out.len() > 1_000_000 {
            out.truncate(1_000_000);
        }
    }
    out
}

/// What one pass over every untrusted-bytes entry point did,
/// plus any invariant violations found in the results.
#[derive(Clone, Debug, Default)]
pub struct ParserOutcomes {
    pub decoded_still: bool,
    pub decoded_animation: bool,
    pub exif_fields: usize,
    pub xmp_empty: bool,
    pub iptc_empty: bool,
    pub audit_errors: usize,
    pub invariant_violations: Vec<String>,
}

/// Run every parser the viewer applies to untrusted bytes and
/// check the results for self-contradiction:
///
/// - a decoded still's pixel buffer matches its geometry and
///   respects the pixel cap;
/// - animation frames match the canvas geometry;
/// - EXIF/XMP/IPTC fields respect their documented caps;
/// - a successful metadata strip re-strips to a no-op (the
///   stripped output carries nothing left to remove — the
///   privacy claim the strip report makes).
///
/// Errors and `None`s are fine. Panics are not: they fail the
/// caller, which is the point of the harness.
pub fn run_parsers(data: &[u8]) -> ParserOutcomes {
    let mut out = ParserOutcomes::default();
    let mut violate = |msg: String| {
        if out.invariant_violations.len() < 16 {
            out.invariant_violations.push(msg);
        }
    };
    match crate::decode_still(data) {
        Ok(img) => {
            out.decoded_still = true;
            if img.pixels.len() as u64 != img.width as u64 * img.height as u64 {
                violate(format!(
                    "still {}x{} has {} pixels",
                    img.width,
                    img.height,
                    img.pixels.len()
                ));
            }
            if img.width as u64 * img.height as u64 > AUDIT_MAX_PIXELS {
                violate(format!("still {}x{} over pixel cap", img.width, img.height));
            }
            if img.width == 0 || img.height == 0 {
                violate("still decoded with a zero dimension".into());
            }
        }
        Err(_) => {}
    }
    let _ = crate::decode_still_page(data, 1);
    if let Some(anim) = crate::decode_animation(data) {
        out.decoded_animation = true;
        if anim.frames.len() < 2 {
            violate(format!("animation with {} frame(s)", anim.frames.len()));
        }
        for (i, frame) in anim.frames.iter().enumerate() {
            if frame.image.width != anim.width || frame.image.height != anim.height {
                violate(format!(
                    "animation frame {i} is {}x{}, canvas {}x{}",
                    frame.image.width, frame.image.height, anim.width, anim.height
                ));
            }
            if frame.image.pixels.len() as u64
                != frame.image.width as u64 * frame.image.height as u64
            {
                violate(format!("animation frame {i} pixel buffer mismatch"));
            }
        }
        // Player invariants under absurd elapsed values.
        let mut player = crate::anim::Player::new(anim);
        player.advance(u64::MAX);
        player.advance(1_000_000);
        let _ = player.current_image();
        player.step_frame(i32::MIN);
        player.step_frame(i32::MAX);
        let _ = player.current_image();
    }
    let fields = crate::parse_exif_fields(data);
    out.exif_fields = fields.len();
    for (label, value) in &fields {
        if value.chars().count() > 512 {
            violate(format!("EXIF field {label} exceeds 512 chars"));
        }
    }
    if let Some(o) = crate::parse_orientation(data) {
        if !(1..=8).contains(&o) {
            violate(format!("orientation {o} out of range"));
        }
    }
    let xmp = crate::xmp_metadata(data);
    out.xmp_empty = xmp.is_empty();
    if xmp.keywords.len() > 64 {
        violate(format!("XMP keywords {} over cap", xmp.keywords.len()));
    }
    if let Some(rating) = xmp.rating {
        if !(-1..=5).contains(&rating) {
            violate(format!("XMP rating {rating} out of range"));
        }
    }
    let iptc = crate::iptc_metadata(data);
    out.iptc_empty = iptc.is_empty();
    if iptc.keywords.len() > 64 {
        violate(format!("IPTC keywords {} over cap", iptc.keywords.len()));
    }
    let _ = crate::color_info(data);
    let _ = crate::tiff_info(data);
    let _ = crate::exif::format_name(data);
    let audit = audit_image(data);
    out.audit_errors = audit.error_count();
    if audit.findings.len() > MAX_FINDINGS {
        violate("audit findings over cap".into());
    }
    // Strip honesty: whatever strip_metadata claims to have
    // removed must actually be gone — re-stripping its output
    // removes nothing further.
    if let Ok((clean, _)) = crate::strip_metadata(data, true) {
        match crate::strip_metadata(&clean, true) {
            Ok((_, second)) => {
                if !second.removed.is_empty() {
                    violate(format!(
                        "strip output still carries removable metadata: {:?}",
                        second.removed
                    ));
                }
            }
            Err(e) => violate(format!("strip output does not re-strip: {e}")),
        }
    }
    out
}

/// Aggregate statistics from a corpus sweep.
#[derive(Clone, Debug, Default)]
pub struct CorpusStats {
    pub cases: usize,
    pub decoded_stills: usize,
    pub decoded_animations: usize,
    pub cases_with_exif: usize,
    pub cases_with_audit_errors: usize,
    pub invariant_violations: Vec<String>,
}

impl CorpusStats {
    fn absorb(&mut self, outcomes: ParserOutcomes) {
        self.cases += 1;
        self.decoded_stills += outcomes.decoded_still as usize;
        self.decoded_animations += outcomes.decoded_animation as usize;
        self.cases_with_exif += (outcomes.exif_fields > 0) as usize;
        self.cases_with_audit_errors += (outcomes.audit_errors > 0) as usize;
        for v in outcomes.invariant_violations {
            if self.invariant_violations.len() < 32 {
                self.invariant_violations.push(v);
            }
        }
    }

    pub fn merge(&mut self, other: CorpusStats) {
        self.cases += other.cases;
        self.decoded_stills += other.decoded_stills;
        self.decoded_animations += other.decoded_animations;
        self.cases_with_exif += other.cases_with_exif;
        self.cases_with_audit_errors += other.cases_with_audit_errors;
        for v in other.invariant_violations {
            if self.invariant_violations.len() < 32 {
                self.invariant_violations.push(v);
            }
        }
    }
}

/// Seeded mutation sweep: `iterations` mutations per seed,
/// 1-8 mutation rounds each, all through [`run_parsers`].
pub fn corpus_sweep(seeds: &[Vec<u8>], iterations: usize, seed: u64) -> CorpusStats {
    let mut rng = Rng::new(seed);
    let mut stats = CorpusStats::default();
    for base in seeds {
        for _ in 0..iterations {
            let rounds = 1 + rng.below(8);
            let case = mutate(base, &mut rng, rounds);
            stats.absorb(run_parsers(&case));
        }
    }
    stats
}

/// Every truncation of `seed` (0..len) through the parsers.
pub fn truncation_sweep(seed: &[u8]) -> CorpusStats {
    let mut stats = CorpusStats::default();
    for cut in 0..seed.len() {
        stats.absorb(run_parsers(&seed[..cut]));
    }
    stats
}

/// Every-byte mutation (zero / 0xFF / flip) at `stride`
/// intervals through the parsers.
pub fn byte_mutation_sweep(seed: &[u8], stride: usize) -> CorpusStats {
    let mut stats = CorpusStats::default();
    let stride = stride.max(1);
    for at in (0..seed.len()).step_by(stride) {
        for value in [0u8, 0xFF, seed[at] ^ 0xFF] {
            if value == seed[at] {
                continue;
            }
            let mut case = seed.to_vec();
            case[at] = value;
            stats.absorb(run_parsers(&case));
        }
    }
    stats
}

// ------------------------------------------------------------ seed corpus

fn png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], body: &[u8]) {
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(body);
    let mut crc_input = kind.to_vec();
    crc_input.extend_from_slice(body);
    out.extend_from_slice(&crc32(&crc_input).to_be_bytes());
}

fn zlib_stored(raw: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01];
    for (i, block) in raw.chunks(65_535).enumerate() {
        let last = (i + 1) * 65_535 >= raw.len();
        out.push(last as u8);
        out.extend_from_slice(&(block.len() as u16).to_le_bytes());
        out.extend_from_slice(&(!(block.len() as u16)).to_le_bytes());
        out.extend_from_slice(block);
    }
    let (mut a, mut b) = (1u32, 0u32);
    for &byte in raw {
        a = (a + byte as u32) % 65_521;
        b = (b + a) % 65_521;
    }
    out.extend_from_slice(&((b << 16) | a).to_be_bytes());
    out
}

/// Small valid PNG (RGBA8, stored zlib) with optional EXIF
/// and XMP chunks, for corpus seeding.
pub fn seed_png(width: u32, height: u32, with_metadata: bool) -> Vec<u8> {
    let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    png_chunk(&mut png, b"IHDR", &ihdr);
    if with_metadata {
        png_chunk(&mut png, b"eXIf", &seed_exif_tiff());
        let mut itxt = b"XML:com.adobe.xmp\0".to_vec();
        itxt.extend([0, 0, 0, 0]);
        itxt.extend_from_slice(seed_xmp_packet().as_bytes());
        png_chunk(&mut png, b"iTXt", &itxt);
    }
    let mut raw = Vec::new();
    for y in 0..height {
        raw.push(0);
        for x in 0..width {
            raw.extend_from_slice(&[(x * 40) as u8, (y * 40) as u8, 128, 255]);
        }
    }
    png_chunk(&mut png, b"IDAT", &zlib_stored(&raw));
    png_chunk(&mut png, b"IEND", &[]);
    png
}

/// Minimal valid APNG (2 frames, default image is frame 1).
pub fn seed_apng() -> Vec<u8> {
    let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&2u32.to_be_bytes());
    ihdr.extend_from_slice(&2u32.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    png_chunk(&mut png, b"IHDR", &ihdr);
    let mut actl = Vec::new();
    actl.extend_from_slice(&2u32.to_be_bytes());
    actl.extend_from_slice(&0u32.to_be_bytes());
    png_chunk(&mut png, b"acTL", &actl);
    let fctl = |seq: u32| {
        let mut d = Vec::new();
        for v in [seq, 2u32, 2, 0, 0] {
            d.extend_from_slice(&v.to_be_bytes());
        }
        d.extend_from_slice(&1u16.to_be_bytes());
        d.extend_from_slice(&10u16.to_be_bytes());
        d.extend([0, 0]);
        d
    };
    let frame = |rgba: [u8; 4]| {
        let mut raw = Vec::new();
        for _ in 0..2 {
            raw.push(0);
            raw.extend_from_slice(&rgba);
            raw.extend_from_slice(&rgba);
        }
        zlib_stored(&raw)
    };
    png_chunk(&mut png, b"fcTL", &fctl(0));
    png_chunk(&mut png, b"IDAT", &frame([255, 0, 0, 255]));
    png_chunk(&mut png, b"fcTL", &fctl(1));
    let mut fdat = 2u32.to_be_bytes().to_vec();
    fdat.extend_from_slice(&frame([0, 255, 0, 255]));
    png_chunk(&mut png, b"fdAT", &fdat);
    png_chunk(&mut png, b"IEND", &[]);
    png
}

/// Little-endian EXIF TIFF blob: IFD0 (make, orientation,
/// ExifIFD + GPS pointers), ExifIFD (ISO, shutter), GPS IFD
/// (valid DMS coordinates). Layout computed as built.
pub fn seed_exif_tiff() -> Vec<u8> {
    let mut t: Vec<u8> = Vec::new();
    let u16le = |t: &mut Vec<u8>, v: u16| t.extend_from_slice(&v.to_le_bytes());
    let u32le = |t: &mut Vec<u8>, v: u32| t.extend_from_slice(&v.to_le_bytes());
    t.extend_from_slice(b"II");
    u16le(&mut t, 42);
    u32le(&mut t, 8);
    // IFD0: 4 entries = 2 + 48 + 4 = 54 bytes, at 8..62.
    // Strings at 62, ExifIFD after, GPS after, rationals last.
    let make = b"CrabbyCam\0";
    let strings_at = 62usize;
    let exif_at = strings_at + make.len();
    // ExifIFD: 2 entries = 2 + 24 + 4 = 30 bytes.
    let gps_at = exif_at + 30;
    // GPS: 4 entries = 2 + 48 + 4 = 54 bytes.
    let rationals_at = gps_at + 54;
    u16le(&mut t, 4);
    // Make
    u16le(&mut t, 0x010F);
    u16le(&mut t, 2);
    u32le(&mut t, make.len() as u32);
    u32le(&mut t, strings_at as u32);
    // Orientation = 6 (SHORT inline)
    u16le(&mut t, 0x0112);
    u16le(&mut t, 3);
    u32le(&mut t, 1);
    u16le(&mut t, 6);
    u16le(&mut t, 0);
    // ExifIFD pointer
    u16le(&mut t, 0x8769);
    u16le(&mut t, 4);
    u32le(&mut t, 1);
    u32le(&mut t, exif_at as u32);
    // GPS pointer
    u16le(&mut t, 0x8825);
    u16le(&mut t, 4);
    u32le(&mut t, 1);
    u32le(&mut t, gps_at as u32);
    u32le(&mut t, 0);
    debug_assert_eq!(t.len(), strings_at);
    t.extend_from_slice(make);
    debug_assert_eq!(t.len(), exif_at);
    u16le(&mut t, 2);
    // Shutter 1/250 (rational at rationals_at)
    u16le(&mut t, 0x829A);
    u16le(&mut t, 5);
    u32le(&mut t, 1);
    u32le(&mut t, rationals_at as u32);
    // ISO 400 inline
    u16le(&mut t, 0x8827);
    u16le(&mut t, 3);
    u32le(&mut t, 1);
    u16le(&mut t, 400);
    u16le(&mut t, 0);
    u32le(&mut t, 0);
    debug_assert_eq!(t.len(), gps_at);
    u16le(&mut t, 4);
    // LatRef "N", Lat 51/1 30/1 0/1, LonRef "W", Lon 0/1 7/1 30/1
    u16le(&mut t, 1);
    u16le(&mut t, 2);
    u32le(&mut t, 2);
    t.extend_from_slice(b"N\0\0\0");
    u16le(&mut t, 2);
    u16le(&mut t, 5);
    u32le(&mut t, 3);
    u32le(&mut t, (rationals_at + 8) as u32);
    u16le(&mut t, 3);
    u16le(&mut t, 2);
    u32le(&mut t, 2);
    t.extend_from_slice(b"W\0\0\0");
    u16le(&mut t, 4);
    u16le(&mut t, 5);
    u32le(&mut t, 3);
    u32le(&mut t, (rationals_at + 32) as u32);
    u32le(&mut t, 0);
    debug_assert_eq!(t.len(), rationals_at);
    for (n, d) in [
        (1u32, 250u32),
        (51, 1),
        (30, 1),
        (0, 1),
        (0, 1),
        (7, 1),
        (30, 1),
    ] {
        u32le(&mut t, n);
        u32le(&mut t, d);
    }
    t
}

/// JPEG carrying the seed EXIF blob in APP1, built from the
/// crate's own encoder output with the segment spliced after
/// SOI.
pub fn seed_jpeg_with_exif() -> Vec<u8> {
    let img = crate::synthetic_photo(3, 16, 12);
    let jpeg = crate::encode_jpeg(&img, 85);
    let mut payload = b"Exif\0\0".to_vec();
    payload.extend_from_slice(&seed_exif_tiff());
    let mut out = vec![0xFF, 0xD8, 0xFF, 0xE1];
    out.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
    out.extend_from_slice(&payload);
    out.extend_from_slice(&jpeg[2..]);
    out
}

/// Minimal uncompressed RGB TIFF (2x2), little-endian.
pub fn seed_tiff() -> Vec<u8> {
    // Tags: width, height, bits(8,8,8), compression, photo,
    // strip offset, spp, rows/strip, strip byte counts.
    let pixels: [u8; 12] = [255, 0, 0, 0, 255, 0, 0, 0, 255, 10, 20, 30];
    let entries: [(u16, u16, u32, [u8; 4]); 9] = [
        (256, 4, 1, 2u32.to_le_bytes()),
        (257, 4, 1, 2u32.to_le_bytes()),
        (258, 3, 3, [0; 4]), // patched below: points at bits array
        (259, 3, 1, [1, 0, 0, 0]),
        (262, 3, 1, [2, 0, 0, 0]),
        (273, 4, 1, [0; 4]), // patched: strip offset
        (277, 3, 1, [3, 0, 0, 0]),
        (278, 4, 1, 2u32.to_le_bytes()),
        (279, 4, 1, 12u32.to_le_bytes()),
    ];
    let ifd_at = 8usize;
    let ifd_len = 2 + entries.len() * 12 + 4;
    let bits_at = ifd_at + ifd_len;
    let strip_at = bits_at + 6;
    let mut out = Vec::new();
    out.extend_from_slice(b"II");
    out.extend_from_slice(&42u16.to_le_bytes());
    out.extend_from_slice(&(ifd_at as u32).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    for (tag, typ, count, mut value) in entries {
        if tag == 258 {
            value = (bits_at as u32).to_le_bytes();
        }
        if tag == 273 {
            value = (strip_at as u32).to_le_bytes();
        }
        out.extend_from_slice(&tag.to_le_bytes());
        out.extend_from_slice(&typ.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&value);
    }
    out.extend_from_slice(&0u32.to_le_bytes());
    for _ in 0..3 {
        out.extend_from_slice(&8u16.to_le_bytes());
    }
    out.extend_from_slice(&pixels);
    out
}

/// XMP packet with title/keywords/rating, via the crate's
/// own packet builder.
pub fn seed_xmp_packet() -> String {
    crate::build_xmp_packet(&crate::XmpMetadata {
        title: Some("Harbour at dusk".into()),
        description: Some("Seed packet".into()),
        creator: Some("Remy".into()),
        keywords: vec!["harbour".into(), "dusk".into()],
        rating: Some(4),
        ..Default::default()
    })
    .expect("seed XMP packet builds")
}

/// Raw IPTC-IIM stream: headline, two keywords, date, byline.
pub fn seed_iptc_stream() -> Vec<u8> {
    let mut out = Vec::new();
    for (dataset, text) in [
        (105u8, "Harbour at dusk"),
        (25, "harbour"),
        (25, "dusk"),
        (55, "20261219"),
        (80, "Remy"),
        (120, "Caption text"),
    ] {
        out.extend([0x1C, 2, dataset]);
        out.extend_from_slice(&(text.len() as u16).to_be_bytes());
        out.extend_from_slice(text.as_bytes());
    }
    out
}

/// Extended WebP container (VP8X + EXIF + XMP + VP8 stub).
/// Structurally valid for audit purposes; the VP8 payload is
/// a stub, so this seed is *not* claimed to decode.
pub fn seed_webp_container() -> Vec<u8> {
    let chunk = |kind: &[u8; 4], body: &[u8]| {
        let mut v = kind.to_vec();
        v.extend_from_slice(&(body.len() as u32).to_le_bytes());
        v.extend_from_slice(body);
        if body.len() % 2 == 1 {
            v.push(0);
        }
        v
    };
    let mut body = b"WEBP".to_vec();
    // VP8X flags: EXIF | XMP; canvas 16x12 (stored minus one).
    body.extend(chunk(b"VP8X", &[0x0C, 0, 0, 0, 15, 0, 0, 11, 0, 0]));
    body.extend(chunk(
        b"VP8 ",
        &[
            0x90, 0x00, 0x00, 0x9D, 0x01, 0x2A, 16, 0, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
    ));
    body.extend(chunk(b"EXIF", &seed_exif_tiff()));
    body.extend(chunk(b"XMP ", seed_xmp_packet().as_bytes()));
    let mut out = b"RIFF".to_vec();
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

/// The standard corpus: one small valid seed per format the
/// viewer parses, built by the crate's own encoders where
/// they exist so seeds cannot drift from the writers.
pub fn seed_corpus() -> Vec<(&'static str, Vec<u8>)> {
    let img = crate::synthetic_photo(1, 16, 12);
    let mut pam =
        b"P7\nWIDTH 2\nHEIGHT 2\nDEPTH 4\nMAXVAL 255\nTUPLTYPE RGB_ALPHA\nENDHDR\n".to_vec();
    pam.extend([255, 0, 0, 255, 0, 255, 0, 128, 0, 0, 255, 255, 9, 9, 9, 255]);
    let mut pfm = b"PF\n2 2\n-1.0\n".to_vec();
    for v in [0.0f32, 0.5, 1.0, 0.25] {
        for _ in 0..3 {
            pfm.extend(v.to_le_bytes());
        }
    }
    let mut ff = b"farbfeld".to_vec();
    ff.extend(2u32.to_be_bytes());
    ff.extend(1u32.to_be_bytes());
    ff.extend([0xFF; 16]);
    // 2x2 32bpp ICO/DIB with AND mask.
    let mut dib = Vec::new();
    dib.extend(40u32.to_le_bytes());
    dib.extend(2i32.to_le_bytes());
    dib.extend(4i32.to_le_bytes());
    dib.extend(1u16.to_le_bytes());
    dib.extend(32u16.to_le_bytes());
    dib.extend([0u8; 24]);
    dib.extend([255, 0, 0, 255, 255, 255, 255, 255]);
    dib.extend([0, 0, 255, 255, 0, 255, 0, 255]);
    dib.extend([0u8; 8]);
    let mut ico = vec![0, 0, 1, 0, 1, 0, 2, 2, 0, 0];
    ico.extend(1u16.to_le_bytes());
    ico.extend(32u16.to_le_bytes());
    ico.extend((dib.len() as u32).to_le_bytes());
    ico.extend(22u32.to_le_bytes());
    ico.extend(&dib);
    vec![
        ("jpeg", crate::encode_jpeg(&img, 85)),
        ("jpeg-exif", seed_jpeg_with_exif()),
        ("png", seed_png(8, 6, false)),
        ("png-metadata", seed_png(8, 6, true)),
        ("apng", seed_apng()),
        ("gif", crate::encode_gif(&img)),
        ("webp-container", seed_webp_container()),
        ("tiff", seed_tiff()),
        ("exif-tiff", seed_exif_tiff()),
        ("qoi", crate::encode_qoi(&img)),
        ("tga", crate::encode_tga(&img)),
        ("pcx", crate::encode_pcx(&img)),
        ("ico", ico),
        ("pam", pam),
        ("pfm", pfm),
        ("farbfeld", ff),
        ("xmp", seed_xmp_packet().into_bytes()),
        ("iptc", seed_iptc_stream()),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checked_math_rejects_overflow_and_over_cap() {
        assert_eq!(checked_pixel_bytes(100, 100, 4, 1, 1_000_000), Some(40_000));
        assert_eq!(checked_pixel_bytes(0, 100, 4, 1, 1_000_000), None);
        assert_eq!(checked_pixel_bytes(u64::MAX, 2, 1, 1, u64::MAX), None);
        assert_eq!(checked_pixel_bytes(10_000, 10_000, 4, 1, 1_000_000), None);
        assert_eq!(checked_stride(3, 24, 4), Some(12));
        assert_eq!(checked_stride(1, 1, 4), Some(4));
        assert_eq!(
            checked_stride(10, 8, 3),
            None,
            "align must be a power of two"
        );
        assert_eq!(checked_stride(u64::MAX, 32, 4), None);
        assert!(range_within(10, 5, 15));
        assert!(!range_within(10, 6, 15));
        assert!(!range_within(u64::MAX - 1, 4, u64::MAX));
        assert_eq!(crc32(b"IEND"), 0xAE42_6082);
    }

    #[test]
    fn seeds_audit_without_errors_and_decode_where_claimed() {
        for (name, seed) in seed_corpus() {
            let report = audit_image(&seed);
            assert!(
                !report.has_errors(),
                "seed {name} audits with errors: {:?}",
                report.findings
            );
            let outcomes = run_parsers(&seed);
            assert!(
                outcomes.invariant_violations.is_empty(),
                "seed {name}: {:?}",
                outcomes.invariant_violations
            );
        }
        // The still seeds really decode (webp-container and
        // metadata-only seeds are audit fixtures, not claimed
        // decodable).
        for name in [
            "jpeg", "png", "gif", "tiff", "qoi", "tga", "pcx", "ico", "pam", "pfm", "farbfeld",
        ] {
            let seed = &seed_corpus()
                .into_iter()
                .find(|(n, _)| *n == name)
                .unwrap()
                .1;
            assert!(crate::decode_still(seed).is_ok(), "seed {name} decodes");
        }
        let apng = seed_apng();
        assert!(crate::decode_animation(&apng).is_some());
    }

    #[test]
    fn jpeg_audit_catches_trailing_and_truncation() {
        let mut jpeg = seed_jpeg_with_exif();
        assert!(audit_jpeg(&jpeg).has_code("jpeg-exif-present"));
        jpeg.extend_from_slice(b"Exif\0\0appended-gps");
        let report = audit_jpeg(&jpeg);
        assert!(report.has_code("jpeg-trailing-after-eoi"), "{report:?}");
        let truncated = &seed_jpeg_with_exif()[..40];
        assert!(audit_jpeg(truncated).has_errors());
        // Segment length forged past EOF.
        let mut forged = seed_jpeg_with_exif();
        forged[4] = 0xFF;
        forged[5] = 0xFF;
        assert!(audit_jpeg(&forged).has_code("jpeg-segment-overruns-file"));
        let (segments, _) = jpeg_segments(&seed_jpeg_with_exif());
        assert!(segments.iter().any(|s| s.marker == 0xE1));
        assert!(segments.iter().any(|s| s.marker == 0xDA));
    }

    #[test]
    fn png_audit_catches_crc_iend_and_apng_counts() {
        let png = seed_png(4, 4, true);
        let report = audit_png(&png);
        assert!(!report.has_errors(), "{report:?}");
        assert!(report.has_code("png-exif-present"));
        // Flip a byte inside IDAT data: CRC must catch it.
        let mut bad = png.clone();
        let idat = bad.windows(4).position(|w| w == b"IDAT").unwrap();
        bad[idat + 6] ^= 0xFF;
        assert!(audit_png(&bad).has_code("png-crc-mismatch"));
        // Drop IEND.
        let no_iend = &png[..png.len() - 12];
        assert!(audit_png(no_iend).has_code("png-missing-iend"));
        // Trailing garbage.
        let mut trailing = png.clone();
        trailing.extend_from_slice(b"junk");
        assert!(audit_png(&trailing).has_code("png-trailing-after-iend"));
        // APNG frame count lie.
        let mut apng = seed_apng();
        let actl = apng.windows(4).position(|w| w == b"acTL").unwrap();
        apng[actl + 7] = 9; // num_frames low byte
                            // Fix the CRC so only the count is wrong.
        let body_at = actl + 4;
        let mut crc_input = b"acTL".to_vec();
        crc_input.extend_from_slice(&apng[body_at..body_at + 8]);
        let crc = crc32(&crc_input);
        apng[body_at + 8..body_at + 12].copy_from_slice(&crc.to_be_bytes());
        assert!(audit_png(&apng).has_code("png-apng-frame-count-mismatch"));
        let (chunks, _) = png_chunks(&png);
        assert!(chunks.iter().all(|c| c.crc_ok));
    }

    #[test]
    fn webp_audit_catches_flag_lies_and_riff_size() {
        let webp = seed_webp_container();
        let report = audit_webp(&webp);
        assert!(!report.has_errors(), "{report:?}");
        assert!(report.has_code("webp-exif-present"));
        // Clear the VP8X EXIF flag: chunk present, flag clear.
        let mut lying = webp.clone();
        lying[20] &= !0x08;
        assert!(audit_webp(&lying).has_code("webp-chunk-without-vp8x-flag"));
        // Claim ICC with no ICCP chunk.
        let mut claiming = webp.clone();
        claiming[20] |= 0x20;
        assert!(audit_webp(&claiming).has_code("webp-vp8x-flag-without-chunk"));
        // RIFF size lie.
        let mut sized = webp.clone();
        sized[4] = 0xFF;
        assert!(audit_webp(&sized).has_code("webp-riff-size-mismatch"));
    }

    #[test]
    fn gif_bmp_audits() {
        let img = crate::synthetic_photo(1, 16, 12);
        let gif = crate::encode_gif(&img);
        assert!(!audit_gif(&gif).has_errors());
        let mut no_trailer = gif.clone();
        no_trailer.pop();
        assert!(audit_gif(&no_trailer).has_errors());
        let mut trailing = gif.clone();
        trailing.extend_from_slice(b"junk");
        assert!(audit_gif(&trailing).has_code("gif-trailing-after-trailer"));

        // 2x2 24bpp BMP, stride 8, bottom-up.
        let mut bmp = Vec::new();
        bmp.extend_from_slice(b"BM");
        bmp.extend_from_slice(&70u32.to_le_bytes());
        bmp.extend([0; 4]);
        bmp.extend_from_slice(&54u32.to_le_bytes());
        bmp.extend_from_slice(&40u32.to_le_bytes());
        bmp.extend_from_slice(&2i32.to_le_bytes());
        bmp.extend_from_slice(&2i32.to_le_bytes());
        bmp.extend_from_slice(&1u16.to_le_bytes());
        bmp.extend_from_slice(&24u16.to_le_bytes());
        bmp.extend([0; 24]);
        bmp.extend([0u8; 16]);
        assert_eq!(bmp.len(), 70);
        assert!(!audit_bmp(&bmp).has_errors(), "{:?}", audit_bmp(&bmp));
        // Forged height: pixel array overruns the file.
        let mut forged = bmp.clone();
        forged[22..26].copy_from_slice(&100_000i32.to_le_bytes());
        assert!(audit_bmp(&forged).has_code("bmp-pixel-array-overruns-file"));
    }

    #[test]
    fn tiff_audit_catches_cycles_and_value_overruns() {
        let tiff = seed_tiff();
        assert!(!audit_tiff(&tiff).has_errors(), "{:?}", audit_tiff(&tiff));
        // Next-IFD pointer back to IFD0: cycle.
        let mut cyclic = tiff.clone();
        let next_at = 8 + 2 + 9 * 12;
        cyclic[next_at..next_at + 4].copy_from_slice(&8u32.to_le_bytes());
        assert!(audit_tiff(&cyclic).has_code("tiff-ifd-cycle"));
        // Strip offset forged past EOF (tag 273 value).
        let mut forged = tiff.clone();
        let strip_entry = 8 + 2 + 5 * 12;
        forged[strip_entry + 8..strip_entry + 12].copy_from_slice(&0xFFFF_FF00u32.to_le_bytes());
        // The value itself is inline (a LONG), so the audit
        // does not flag it; the decoder must name the error.
        assert!(crate::decode_tiff(&forged).is_err());
        // EXIF blob: sub-IFD cycle via GPS pointer -> IFD0.
        let exif = seed_exif_tiff();
        assert!(
            !audit_exif_tiff(&exif).has_errors(),
            "{:?}",
            audit_exif_tiff(&exif)
        );
        let mut exif_cycle = exif.clone();
        // GPS pointer entry is IFD0 entry 3 (value at +8).
        let gps_entry = 8 + 2 + 3 * 12;
        exif_cycle[gps_entry + 8..gps_entry + 12].copy_from_slice(&8u32.to_le_bytes());
        assert!(audit_exif_tiff(&exif_cycle).has_code("tiff-ifd-cycle"));
    }

    #[test]
    fn xmp_iptc_audits() {
        assert!(!audit_xmp_packet(&seed_xmp_packet()).has_errors());
        let xxe = "<x:xmpmeta><!DOCTYPE rdf [<!ENTITY x \"y\">]></x:xmpmeta>";
        assert!(audit_xmp_packet(xxe).has_code("xmp-doctype-entity"));
        let unclosed = "<x:xmpmeta><dc:title>Hi</x:xmpmeta>";
        assert!(audit_xmp_packet(unclosed).has_code("xmp-unclosed-element"));

        assert!(!audit_iptc_stream(&seed_iptc_stream()).has_errors());
        let mut truncated = seed_iptc_stream();
        truncated.truncate(10);
        assert!(audit_iptc_stream(&truncated).has_errors());
        let mut bad_date = Vec::new();
        bad_date.extend([0x1C, 2, 55]);
        bad_date.extend_from_slice(&8u16.to_be_bytes());
        bad_date.extend_from_slice(b"99999999");
        assert!(audit_iptc_stream(&bad_date).has_code("iptc-bad-date"));
    }

    #[test]
    fn still_format_audits_catch_forged_headers() {
        // QOI: claim 10000x10000 in a tiny file.
        let mut qoi = b"qoif".to_vec();
        qoi.extend(10_000u32.to_be_bytes());
        qoi.extend(10_000u32.to_be_bytes());
        qoi.extend([3, 0]);
        qoi.extend([0xC0]);
        qoi.extend([0, 0, 0, 0, 0, 0, 0, 1]);
        assert!(audit_qoi(&qoi).has_code("qoi-body-too-small"));

        // farbfeld / PFM / PAM trailing + truncated.
        let mut ff = b"farbfeld".to_vec();
        ff.extend(4u32.to_be_bytes());
        ff.extend(4u32.to_be_bytes());
        assert!(audit_farbfeld(&ff).has_code("farbfeld-truncated-body"));
        let pfm = b"PF\n2 2\n-1.0\nshort";
        assert!(audit_pfm(pfm).has_code("pfm-truncated-body"));
        let pam = b"P7\nWIDTH 2\nWIDTH 2\nHEIGHT 1\nDEPTH 3\nMAXVAL 255\nENDHDR\n123456";
        assert!(audit_pam(pam).has_code("pam-duplicate-key"));

        // PCX claiming rows the body cannot fill.
        let img = crate::synthetic_photo(1, 16, 12);
        let mut pcx = crate::encode_pcx(&img);
        assert!(!audit_pcx(&pcx).has_errors());
        pcx[10] = 0xFF;
        pcx[11] = 0xFF; // ymax forged
        assert!(audit_pcx(&pcx).has_errors());

        // TGA / ICO seeds audit clean; forged ICO entry does not.
        assert!(!audit_tga(&crate::encode_tga(&img)).has_errors());
        let ico = seed_corpus()
            .into_iter()
            .find(|(n, _)| *n == "ico")
            .unwrap()
            .1;
        assert!(!audit_ico(&ico).has_errors());
        let mut forged_ico = ico.clone();
        forged_ico[18] = 0xFF; // entry length low byte
        forged_ico[19] = 0xFF;
        assert!(audit_ico(&forged_ico).has_errors());
    }

    #[test]
    fn unknown_data_is_not_clean() {
        let report = audit_image(b"definitely not an image");
        assert!(report.has_code("unknown-format"));
        assert!(!report.is_clean());
        assert!(report.summary().contains("error"));
        assert_eq!(Severity::Error.label(), "error");
    }

    #[test]
    fn rng_and_mutate_are_deterministic() {
        let seed = seed_png(4, 4, true);
        let a = mutate(&seed, &mut Rng::new(42), 8);
        let b = mutate(&seed, &mut Rng::new(42), 8);
        assert_eq!(a, b);
        let c = mutate(&seed, &mut Rng::new(43), 8);
        assert_ne!(a, c);
        let mut rng = Rng::new(0);
        assert_ne!(rng.next_u64(), rng.next_u64());
    }

    #[test]
    fn corpus_sweep_holds_invariants() {
        let seeds: Vec<Vec<u8>> = seed_corpus().into_iter().map(|(_, s)| s).collect();
        let stats = corpus_sweep(&seeds, 300, 0xC0FFEE);
        assert_eq!(stats.cases, seeds.len() * 300);
        assert!(
            stats.invariant_violations.is_empty(),
            "{:?}",
            stats.invariant_violations
        );
        // The sweep must actually exercise both outcomes.
        assert!(stats.decoded_stills > 0);
        assert!(stats.cases_with_audit_errors > 0);
    }

    #[test]
    fn truncation_and_byte_mutation_sweeps_hold_invariants() {
        for (name, seed) in seed_corpus() {
            // Keep the sweep bounded: full truncation for all,
            // byte mutation at a stride for the larger seeds.
            let stats = truncation_sweep(&seed);
            assert!(
                stats.invariant_violations.is_empty(),
                "truncation {name}: {:?}",
                stats.invariant_violations
            );
            let stride = if seed.len() > 600 { 7 } else { 1 };
            let stats = byte_mutation_sweep(&seed, stride);
            assert!(
                stats.invariant_violations.is_empty(),
                "byte-mutation {name}: {:?}",
                stats.invariant_violations
            );
        }
    }

    #[test]
    fn merge_combines_stats() {
        let mut a = CorpusStats::default();
        a.merge(corpus_sweep(&[seed_png(2, 2, false)], 4, 7));
        assert_eq!(a.cases, 4);
    }
}

#[cfg(test)]
mod proof_tests {
    use super::*;

    #[test]
    fn bigtiff_huge_ifd_pointers_no_panic() {
        // First-IFD offset near usize::MAX.
        let mut data = Vec::new();
        data.extend(b"II");
        data.extend(43u16.to_le_bytes());
        data.extend(8u16.to_le_bytes());
        data.extend(0u16.to_le_bytes());
        data.extend((u64::MAX - 3).to_le_bytes());
        let report = audit_image(&data);
        assert!(report.error_count() > 0);
        // Valid IFD0 whose next-IFD pointer is huge.
        let mut data = Vec::new();
        data.extend(b"II");
        data.extend(43u16.to_le_bytes());
        data.extend(8u16.to_le_bytes());
        data.extend(0u16.to_le_bytes());
        data.extend(16u64.to_le_bytes());
        data.extend(0u64.to_le_bytes()); // zero entries
        data.extend((u64::MAX - 3).to_le_bytes()); // next IFD
        let report = audit_image(&data);
        assert!(report.error_count() > 0, "{report:?}");
    }

    #[test]
    fn ifd_entries_end_checked_mul() {
        // Normal classic and BigTIFF geometries.
        assert_eq!(ifd_entries_end(8, 2, 10, 12), Some(130));
        assert_eq!(ifd_entries_end(16, 8, 10, 20), Some(224));
        assert_eq!(ifd_entries_end(8, 2, 0, 12), Some(10));
        // count * entry_size overflow is None, never a wrap
        // to a small in-file end (the count cap at the call
        // site makes this unreachable today; the arithmetic
        // must not depend on that).
        assert_eq!(ifd_entries_end(8, 2, usize::MAX, 12), None);
        assert_eq!(ifd_entries_end(usize::MAX - 4, 8, 1, 20), None);
        // And a forged huge entry count is an audit error,
        // not a panic, end to end.
        let mut data = Vec::new();
        data.extend(b"II");
        data.extend(42u16.to_le_bytes());
        data.extend(8u32.to_le_bytes());
        data.extend(0xFFFFu16.to_le_bytes()); // entry count
        data.extend([0u8; 64]);
        let report = audit_tiff(&data);
        assert!(report.error_count() > 0, "{report:?}");
    }
}
