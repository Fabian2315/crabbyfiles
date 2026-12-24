//! Encoding audit (Leap-8): a reporting layer over the
//! decode/encode machinery in [`crate::encoding`]. Where
//! `decode` answers "give me the text", this answers "what
//! exactly is in these bytes, and what would a conversion
//! do" — BOM identification, UTF-8 validity with the first
//! invalid offset, UTF-16 decode planning (surrogate
//! census), Latin-1 / Windows-1252 mapping and
//! representability, and a line-ending census with a
//! conversion plan. Pure logic, no allocation beyond
//! capped position lists.
//!
//! Hostile-input rules: scans are capped, position lists
//! are capped, arithmetic is checked/saturating, and no
//! input — truncated UTF-16, overlong UTF-8, lone
//! surrogates — can panic.

use crate::encoding::LineEnding;

/// Most bytes one audit scans.
pub const MAX_AUDIT_BYTES: usize = 4 * 1024 * 1024;
/// Most problem positions listed per audit.
pub const MAX_AUDIT_POSITIONS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BomKind {
    Utf8,
    Utf16Le,
    Utf16Be,
    Utf32Le,
    Utf32Be,
}

impl BomKind {
    pub fn label(self) -> &'static str {
        match self {
            BomKind::Utf8 => "UTF-8 BOM",
            BomKind::Utf16Le => "UTF-16 LE BOM",
            BomKind::Utf16Be => "UTF-16 BE BOM",
            BomKind::Utf32Le => "UTF-32 LE BOM",
            BomKind::Utf32Be => "UTF-32 BE BOM",
        }
    }
    pub fn len(self) -> usize {
        match self {
            BomKind::Utf8 => 3,
            BomKind::Utf16Le | BomKind::Utf16Be => 2,
            BomKind::Utf32Le | BomKind::Utf32Be => 4,
        }
    }
}

/// Identify a byte-order mark. UTF-32 BOMs are checked
/// before UTF-16LE, whose BOM is a prefix of UTF-32LE's.
pub fn detect_bom(bytes: &[u8]) -> Option<BomKind> {
    if bytes.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) {
        Some(BomKind::Utf32Le)
    } else if bytes.starts_with(&[0x00, 0x00, 0xFE, 0xFF]) {
        Some(BomKind::Utf32Be)
    } else if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        Some(BomKind::Utf8)
    } else if bytes.starts_with(&[0xFF, 0xFE]) {
        Some(BomKind::Utf16Le)
    } else if bytes.starts_with(&[0xFE, 0xFF]) {
        Some(BomKind::Utf16Be)
    } else {
        None
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Utf8Audit {
    pub valid: bool,
    /// Byte offset of the first invalid sequence.
    pub first_invalid_offset: Option<usize>,
    /// Invalid sequences (each resyncs by one byte, the
    /// same recovery `from_utf8_lossy` approximates).
    pub invalid_sequences: usize,
    /// Offsets of invalid sequences, capped.
    pub invalid_offsets: Vec<usize>,
    pub codepoints: usize,
    pub ascii_bytes: usize,
    pub multibyte_sequences: usize,
    /// Overlong encodings seen (a classic smuggling shape).
    pub overlong_sequences: usize,
    pub truncated: bool,
}

/// Audit UTF-8 validity byte by byte: rejects overlong
/// forms, UTF-16 surrogate code points, values above
/// U+10FFFF, stray continuation bytes and truncated
/// sequences, reporting where the first problem is.
pub fn audit_utf8(bytes: &[u8]) -> Utf8Audit {
    let mut audit = Utf8Audit {
        valid: true,
        ..Default::default()
    };
    let scan = if bytes.len() > MAX_AUDIT_BYTES {
        audit.truncated = true;
        &bytes[..MAX_AUDIT_BYTES]
    } else {
        bytes
    };
    let mut i = 0usize;
    while i < scan.len() {
        let b = scan[i];
        if b < 0x80 {
            audit.ascii_bytes += 1;
            audit.codepoints += 1;
            i += 1;
            continue;
        }
        let (len, min_cp): (usize, u32) = match b {
            0xC0..=0xDF => (2, 0x80),
            0xE0..=0xEF => (3, 0x800),
            0xF0..=0xF7 => (4, 0x10000),
            _ => {
                record_invalid(&mut audit, i);
                i += 1;
                continue;
            }
        };
        if i + len > scan.len() {
            if audit.truncated {
                // Sequence straddles the scan cap: truncated,
                // not invalid — unless the continuation bytes
                // already visible are wrong (proof14).
                if scan[i + 1..].iter().any(|cb| !(0x80..=0xBF).contains(cb)) {
                    record_invalid(&mut audit, i);
                }
            } else {
                record_invalid(&mut audit, i);
            }
            break;
        }
        let mut cp: u32 = u32::from(b) & (0x7F >> len);
        let mut ok = true;
        for j in 1..len {
            let cb = scan[i + j];
            if !(0x80..=0xBF).contains(&cb) {
                ok = false;
                break;
            }
            cp = (cp << 6) | u32::from(cb & 0x3F);
        }
        if !ok {
            record_invalid(&mut audit, i);
            i += 1;
            continue;
        }
        if cp < min_cp {
            audit.overlong_sequences += 1;
            record_invalid(&mut audit, i);
            i += 1;
            continue;
        }
        if cp > 0x10FFFF || (0xD800..0xE000).contains(&cp) {
            record_invalid(&mut audit, i);
            i += 1;
            continue;
        }
        audit.codepoints += 1;
        audit.multibyte_sequences += 1;
        i += len;
    }
    // A truncated scan never examined the tail, so it
    // cannot claim validity (proof14).
    audit.valid = audit.invalid_sequences == 0 && !audit.truncated;
    audit
}

fn record_invalid(audit: &mut Utf8Audit, offset: usize) {
    if audit.first_invalid_offset.is_none() {
        audit.first_invalid_offset = Some(offset);
    }
    audit.invalid_sequences += 1;
    if audit.invalid_offsets.len() < MAX_AUDIT_POSITIONS {
        audit.invalid_offsets.push(offset);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Endian {
    Little,
    Big,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Utf16Plan {
    pub units: usize,
    /// Code points a decode would produce (unpaired
    /// surrogates count once each, as U+FFFD).
    pub codepoints: usize,
    pub surrogate_pairs: usize,
    pub unpaired_high: usize,
    pub unpaired_low: usize,
    /// Byte offsets of unpaired surrogates, capped.
    pub unpaired_offsets: Vec<usize>,
    /// Odd trailing byte (truncated final unit).
    pub odd_trailing_byte: bool,
    pub nul_units: usize,
    /// Bytes the decoded text would occupy as UTF-8.
    pub estimated_utf8_bytes: usize,
    pub truncated: bool,
}

/// Plan a UTF-16 decode without performing it: surrogate
/// census and output-size estimate. A leading BOM matching
/// `endian` is skipped (and not counted).
pub fn plan_utf16(bytes: &[u8], endian: Endian) -> Utf16Plan {
    let mut plan = Utf16Plan::default();
    let mut body = bytes;
    let mut bom_len = 0usize;
    match (endian, detect_bom(bytes)) {
        (Endian::Little, Some(BomKind::Utf16Le)) | (Endian::Big, Some(BomKind::Utf16Be)) => {
            body = &bytes[2..];
            bom_len = 2;
        }
        _ => {}
    }
    // Oddness is a property of the whole body, not of the
    // capped scan: capping first (to an even cap) erased a
    // real odd trailing byte (proof24).
    plan.odd_trailing_byte = body.len() % 2 == 1;
    let full_body_len = body.len();
    if body.len() > MAX_AUDIT_BYTES {
        plan.truncated = true;
        body = &body[..MAX_AUDIT_BYTES];
    }
    let unit = |idx: usize| -> u16 {
        let pair = [body[idx * 2], body[idx * 2 + 1]];
        match endian {
            Endian::Little => u16::from_le_bytes(pair),
            Endian::Big => u16::from_be_bytes(pair),
        }
    };
    plan.units = body.len() / 2;
    let mut i = 0usize;
    while i < plan.units {
        let u = unit(i);
        if u == 0 {
            plan.nul_units += 1;
        }
        if (0xD800..0xDC00).contains(&u) {
            if i + 1 < plan.units && (0xDC00..0xE000).contains(&unit(i + 1)) {
                plan.surrogate_pairs += 1;
                plan.codepoints += 1;
                plan.estimated_utf8_bytes += 4;
                i += 2;
            } else if plan.truncated && i + 1 == plan.units && full_body_len - body.len() >= 2 {
                // High surrogate at the scan cap with a whole
                // unseen unit after it: it may be half of a
                // pair straddling the cap, so it is neither
                // unpaired nor a codepoint the scan can claim
                // (proof24). With only one byte past the cap
                // no pair is possible and it counts unpaired.
                i += 1;
            } else {
                plan.unpaired_high += 1;
                record_unpaired(&mut plan, bom_len + i * 2);
                plan.codepoints += 1;
                plan.estimated_utf8_bytes += 3; // U+FFFD
                i += 1;
            }
        } else if (0xDC00..0xE000).contains(&u) {
            plan.unpaired_low += 1;
            record_unpaired(&mut plan, bom_len + i * 2);
            plan.codepoints += 1;
            plan.estimated_utf8_bytes += 3;
            i += 1;
        } else {
            plan.codepoints += 1;
            plan.estimated_utf8_bytes += match u {
                0..=0x7F => 1,
                0x80..=0x7FF => 2,
                _ => 3,
            };
            i += 1;
        }
    }
    plan
}

fn record_unpaired(plan: &mut Utf16Plan, offset: usize) {
    if plan.unpaired_offsets.len() < MAX_AUDIT_POSITIONS {
        plan.unpaired_offsets.push(offset);
    }
}

/// Windows-1252 mapping for 0x80..=0x9F (the range where it
/// differs from Latin-1). The five undefined slots map to
/// the C1 controls of the same value, per WHATWG encoding
/// practice, so every byte maps somewhere.
const CP1252_HIGH: [char; 32] = [
    '\u{20AC}', '\u{0081}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}', '\u{2021}',
    '\u{02C6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{008D}', '\u{017D}', '\u{008F}',
    '\u{0090}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}', '\u{2022}', '\u{2013}', '\u{2014}',
    '\u{02DC}', '\u{2122}', '\u{0161}', '\u{203A}', '\u{0153}', '\u{009D}', '\u{017E}', '\u{0178}',
];

/// Byte -> char under Windows-1252 (total: every byte maps).
pub fn cp1252_byte_to_char(byte: u8) -> char {
    match byte {
        0x80..=0x9F => CP1252_HIGH[(byte - 0x80) as usize],
        // ASCII and the Latin-1 supplement range map to
        // the code point of the same value.
        _ => byte as char,
    }
}

/// Char -> byte under Windows-1252, if representable.
pub fn cp1252_char_to_byte(c: char) -> Option<u8> {
    if (c as u32) < 0x80 || (0xA0..=0xFF).contains(&(c as u32)) {
        return Some(c as u8);
    }
    CP1252_HIGH
        .iter()
        .position(|&mapped| mapped == c)
        .map(|i| 0x80 + i as u8)
}

/// Byte -> char under ISO-8859-1 (identity by definition).
pub fn latin1_byte_to_char(byte: u8) -> char {
    byte as char
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SingleByte {
    Latin1,
    Windows1252,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Representability {
    pub representable: bool,
    /// Distinct characters that cannot be represented,
    /// capped, in first-seen order.
    pub unmappable: Vec<char>,
    /// Total unmappable character occurrences.
    pub unmappable_count: usize,
}

/// Can `text` be written in a single-byte encoding without
/// loss? Reports exactly which characters would be lost.
pub fn check_representable(text: &str, encoding: SingleByte) -> Representability {
    let mut out = Representability {
        representable: true,
        ..Default::default()
    };
    for c in text.chars() {
        let ok = match encoding {
            SingleByte::Latin1 => (c as u32) <= 0xFF,
            SingleByte::Windows1252 => cp1252_char_to_byte(c).is_some(),
        };
        if !ok {
            out.representable = false;
            out.unmappable_count += 1;
            if !out.unmappable.contains(&c) && out.unmappable.len() < MAX_AUDIT_POSITIONS {
                out.unmappable.push(c);
            }
        }
    }
    out
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SingleByteAudit {
    pub bytes: usize,
    pub ascii_bytes: usize,
    pub high_bytes: usize,
    /// Bytes in the C1 range 0x80..=0x9F: printable in
    /// Windows-1252, controls in Latin-1 — the tell-tale
    /// that a "Latin-1" file is really Windows-1252.
    pub c1_bytes: usize,
    /// The five undefined Windows-1252 slots.
    pub undefined_cp1252_bytes: usize,
}

pub fn audit_single_byte(bytes: &[u8]) -> SingleByteAudit {
    let mut audit = SingleByteAudit {
        bytes: bytes.len().min(MAX_AUDIT_BYTES),
        ..Default::default()
    };
    for &b in bytes.iter().take(MAX_AUDIT_BYTES) {
        match b {
            0..=0x7F => audit.ascii_bytes += 1,
            0x80..=0x9F => {
                audit.high_bytes += 1;
                audit.c1_bytes += 1;
                if matches!(b, 0x81 | 0x8D | 0x8F | 0x90 | 0x9D) {
                    audit.undefined_cp1252_bytes += 1;
                }
            }
            _ => audit.high_bytes += 1,
        }
    }
    audit
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LineEndingCensus {
    pub crlf: usize,
    pub lf: usize,
    pub cr: usize,
    pub dominant: LineEnding,
    pub mixed: bool,
    pub final_newline: bool,
    pub lines: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineEndingPlan {
    pub target: LineEnding,
    /// Endings whose kind would change.
    pub endings_to_change: usize,
    pub bytes_before: usize,
    pub bytes_after: usize,
}

impl LineEndingCensus {
    pub fn total_endings(&self) -> usize {
        // Fields are pub; forged counts saturate, never wrap.
        self.crlf.saturating_add(self.lf).saturating_add(self.cr)
    }

    /// What converting every ending to `target` would do,
    /// given the census was taken over `byte_len` bytes.
    /// `Mixed` as a target means LF (the editor's in-memory
    /// form), matching `LineEnding::as_str`.
    pub fn conversion_plan(&self, byte_len: usize, target: LineEnding) -> LineEndingPlan {
        let (target_len, same) = match target {
            LineEnding::CrLf => (2usize, self.crlf),
            LineEnding::Cr => (1, self.cr),
            LineEnding::Lf | LineEnding::Mixed => (1, self.lf),
        };
        let ending_bytes = self
            .crlf
            .saturating_mul(2)
            .saturating_add(self.lf)
            .saturating_add(self.cr);
        let body_bytes = byte_len.saturating_sub(ending_bytes);
        LineEndingPlan {
            target,
            endings_to_change: self.total_endings().saturating_sub(same),
            bytes_before: byte_len,
            bytes_after: body_bytes.saturating_add(self.total_endings().saturating_mul(target_len)),
        }
    }
}

/// Census line endings in raw bytes (works pre-decode:
/// CR/LF bytes are unambiguous in every encoding the
/// editor supports except UTF-16/32, where the caller
/// should census decoded text instead).
pub fn census_line_endings(bytes: &[u8]) -> LineEndingCensus {
    let mut census = LineEndingCensus::default();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\r' if bytes.get(i + 1) == Some(&b'\n') => {
                census.crlf += 1;
                i += 2;
            }
            b'\r' => {
                census.cr += 1;
                i += 1;
            }
            b'\n' => {
                census.lf += 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
    let kinds = [census.crlf > 0, census.lf > 0, census.cr > 0]
        .iter()
        .filter(|&&k| k)
        .count();
    census.mixed = kinds > 1;
    census.dominant = if census.mixed {
        LineEnding::Mixed
    } else if census.crlf > 0 {
        LineEnding::CrLf
    } else if census.cr > 0 {
        LineEnding::Cr
    } else {
        LineEnding::Lf
    };
    census.final_newline = matches!(bytes.last(), Some(b'\n' | b'\r'));
    census.lines = if bytes.is_empty() {
        0
    } else {
        census.total_endings() + usize::from(!census.final_newline)
    };
    census
}

/// What the bytes most likely are, for a status-bar label.
/// A guess with stated evidence (the audit fields), never
/// a silent commitment — `decode` remains the decider.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LikelyEncoding {
    Utf8,
    Utf8Bom,
    Utf16Le,
    Utf16Be,
    Utf32Le,
    Utf32Be,
    Windows1252,
    Binary,
}

impl LikelyEncoding {
    pub fn label(self) -> &'static str {
        match self {
            LikelyEncoding::Utf8 => "UTF-8",
            LikelyEncoding::Utf8Bom => "UTF-8 BOM",
            LikelyEncoding::Utf16Le => "UTF-16 LE",
            LikelyEncoding::Utf16Be => "UTF-16 BE",
            LikelyEncoding::Utf32Le => "UTF-32 LE",
            LikelyEncoding::Utf32Be => "UTF-32 BE",
            LikelyEncoding::Windows1252 => "Windows-1252",
            LikelyEncoding::Binary => "binary",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodingAudit {
    pub bytes: usize,
    pub bom: Option<BomKind>,
    pub likely: LikelyEncoding,
    pub utf8: Utf8Audit,
    pub single_byte: SingleByteAudit,
    pub line_endings: LineEndingCensus,
    pub nul_bytes: usize,
    pub control_bytes: usize,
    pub truncated: bool,
}

/// Full audit of raw bytes.
pub fn audit_bytes(bytes: &[u8]) -> EncodingAudit {
    let truncated = bytes.len() > MAX_AUDIT_BYTES;
    let scan = if truncated {
        &bytes[..MAX_AUDIT_BYTES]
    } else {
        bytes
    };
    let bom = detect_bom(scan);
    // Hand the sub-audits the original bytes: they cap
    // internally and mark themselves truncated. Passing the
    // pre-capped scan made the UTF-8 audit claim `valid`
    // for a tail it never examined (proof24).
    let utf8 = audit_utf8(bytes);
    let single_byte = audit_single_byte(bytes);
    let line_endings = census_line_endings(scan);
    let nul_bytes = scan.iter().filter(|&&b| b == 0).count();
    let control_bytes = scan
        .iter()
        .filter(|&&b| b < 0x20 && !matches!(b, b'\n' | b'\r' | b'\t'))
        .count();
    let likely = match bom {
        Some(BomKind::Utf8) => LikelyEncoding::Utf8Bom,
        Some(BomKind::Utf16Le) => LikelyEncoding::Utf16Le,
        Some(BomKind::Utf16Be) => LikelyEncoding::Utf16Be,
        Some(BomKind::Utf32Le) => LikelyEncoding::Utf32Le,
        Some(BomKind::Utf32Be) => LikelyEncoding::Utf32Be,
        None => {
            if nul_bytes > 0 && nul_bytes * 4 > scan.len() {
                // Dense NULs without a BOM: binary or a
                // BOM-less UTF-16/32 the decoder's heuristic
                // owns; the audit only flags it.
                LikelyEncoding::Binary
            } else if utf8.valid || (truncated && utf8.invalid_sequences == 0) {
                // A truncated scan cannot claim validity, but
                // a clean scanned head is still most likely
                // UTF-8 rather than Windows-1252.
                LikelyEncoding::Utf8
            } else if control_bytes * 10 > scan.len().max(1) {
                LikelyEncoding::Binary
            } else {
                LikelyEncoding::Windows1252
            }
        }
    };
    EncodingAudit {
        bytes: bytes.len(),
        bom,
        likely,
        utf8,
        single_byte,
        line_endings,
        nul_bytes,
        control_bytes,
        truncated,
    }
}

/// Audit of already-decoded text (the agent/tab surface):
/// line-ending census, replacement-character damage, a
/// stray BOM char, NULs and non-ASCII count.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TextEncodingAudit {
    pub line_endings: LineEndingCensus,
    pub replacement_chars: usize,
    pub nul_chars: usize,
    pub non_ascii_chars: usize,
    pub leading_bom_char: bool,
    pub chars: usize,
}

pub fn audit_text(text: &str) -> TextEncodingAudit {
    TextEncodingAudit {
        line_endings: census_line_endings(text.as_bytes()),
        replacement_chars: text.chars().filter(|&c| c == '\u{fffd}').count(),
        nul_chars: text.chars().filter(|&c| c == '\0').count(),
        non_ascii_chars: text.chars().filter(|c| !c.is_ascii()).count(),
        leading_bom_char: text.starts_with('\u{feff}'),
        chars: text.chars().count(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bom_detection_order() {
        assert_eq!(detect_bom(&[0xEF, 0xBB, 0xBF, b'a']), Some(BomKind::Utf8));
        assert_eq!(detect_bom(&[0xFF, 0xFE, 0, 0]), Some(BomKind::Utf32Le));
        assert_eq!(detect_bom(&[0xFF, 0xFE, b'a', 0]), Some(BomKind::Utf16Le));
        assert_eq!(detect_bom(&[0xFE, 0xFF, 0, b'a']), Some(BomKind::Utf16Be));
        assert_eq!(detect_bom(&[0, 0, 0xFE, 0xFF]), Some(BomKind::Utf32Be));
        assert_eq!(detect_bom(b"plain"), None);
        assert_eq!(detect_bom(&[]), None);
        assert_eq!(detect_bom(&[0xFF]), None);
    }

    #[test]
    fn utf8_audit_positions_and_overlong() {
        let ok = audit_utf8("héllo 😀".as_bytes());
        assert!(ok.valid);
        assert_eq!(ok.multibyte_sequences, 2);
        let bad = audit_utf8(b"abc\xffdef\x80");
        assert!(!bad.valid);
        assert_eq!(bad.first_invalid_offset, Some(3));
        assert_eq!(bad.invalid_sequences, 2);
        // Overlong '/' and a surrogate encoding.
        let over = audit_utf8(&[0xC0, 0xAF]);
        assert!(!over.valid);
        assert_eq!(over.overlong_sequences, 1);
        assert!(!audit_utf8(&[0xED, 0xA0, 0x80]).valid);
        assert!(!audit_utf8(&[0xF4, 0x90, 0x80, 0x80]).valid); // > U+10FFFF
        assert!(!audit_utf8(&[0xE2, 0x82]).valid); // truncated
        assert!(audit_utf8(b"").valid);
    }

    #[test]
    fn utf16_plan_surrogates() {
        // "A😀B" LE with BOM.
        let mut bytes = vec![0xFF, 0xFE];
        for u in [0x0041u16, 0xD83D, 0xDE00, 0x0042] {
            bytes.extend(u.to_le_bytes());
        }
        let plan = plan_utf16(&bytes, Endian::Little);
        assert_eq!(plan.units, 4);
        assert_eq!(plan.codepoints, 3);
        assert_eq!(plan.surrogate_pairs, 1);
        assert_eq!(plan.estimated_utf8_bytes, 1 + 4 + 1);
        // Unpaired high + odd byte.
        let plan = plan_utf16(&[0x3D, 0xD8, 0x41], Endian::Little);
        assert_eq!(plan.unpaired_high, 1);
        assert!(plan.odd_trailing_byte);
        let plan = plan_utf16(&[0xDC, 0x00], Endian::Big);
        assert_eq!(plan.unpaired_low, 1);
        assert_eq!(plan_utf16(&[], Endian::Little).units, 0);
    }

    #[test]
    fn single_byte_mappings() {
        assert_eq!(cp1252_byte_to_char(0x93), '\u{201C}');
        assert_eq!(cp1252_byte_to_char(0xE9), 'é');
        assert_eq!(cp1252_char_to_byte('\u{20AC}'), Some(0x80));
        assert_eq!(cp1252_char_to_byte('é'), Some(0xE9));
        assert_eq!(cp1252_char_to_byte('😀'), None);
        assert_eq!(latin1_byte_to_char(0x93), '\u{0093}');
        // Round trip every byte.
        for b in 0..=255u8 {
            assert_eq!(cp1252_char_to_byte(cp1252_byte_to_char(b)), Some(b));
        }
        let rep = check_representable("café € 😀", SingleByte::Windows1252);
        assert!(!rep.representable);
        assert_eq!(rep.unmappable, vec!['😀']);
        let rep = check_representable("café €", SingleByte::Latin1);
        assert_eq!(rep.unmappable, vec!['€']);
        assert!(check_representable("plain ascii", SingleByte::Latin1).representable);
        let audit = audit_single_byte(&[b'a', 0x93, 0x81, 0xE9]);
        assert_eq!(audit.c1_bytes, 2);
        assert_eq!(audit.undefined_cp1252_bytes, 1);
    }

    #[test]
    fn line_ending_census_and_plan() {
        let census = census_line_endings(b"a\r\nb\nc\rd\r\n");
        assert_eq!((census.crlf, census.lf, census.cr), (2, 1, 1));
        assert!(census.mixed);
        assert_eq!(census.dominant, LineEnding::Mixed);
        assert!(census.final_newline);
        let plan = census.conversion_plan(10, LineEnding::Lf);
        assert_eq!(plan.endings_to_change, 3);
        assert_eq!(plan.bytes_after, 8);
        let census = census_line_endings(b"a\nb");
        assert_eq!(census.lines, 2);
        assert_eq!(census.dominant, LineEnding::Lf);
        assert_eq!(census_line_endings(b"").lines, 0);
    }

    #[test]
    fn audit_bytes_likely_kinds() {
        assert_eq!(
            audit_bytes("héllo\n".as_bytes()).likely,
            LikelyEncoding::Utf8
        );
        assert_eq!(
            audit_bytes(&[0xEF, 0xBB, 0xBF, b'a']).likely,
            LikelyEncoding::Utf8Bom
        );
        assert_eq!(
            audit_bytes(&[b'c', b'a', b'f', 0xE9]).likely,
            LikelyEncoding::Windows1252
        );
        assert_eq!(
            audit_bytes(&[0, 1, 2, 0, 3, 0]).likely,
            LikelyEncoding::Binary
        );
        let text = audit_text("\u{feff}héllo\u{fffd}\n");
        assert!(text.leading_bom_char);
        assert_eq!(text.replacement_chars, 1);
        assert_eq!(text.non_ascii_chars, 3);
    }
    #[test]
    fn proof4_forged_census_saturates() {
        let census = LineEndingCensus {
            crlf: usize::MAX / 2 + 1,
            ..Default::default()
        };
        let plan = census.conversion_plan(0, LineEnding::Lf);
        assert_eq!(plan.bytes_after, usize::MAX / 2 + 1);
        assert_eq!(census.total_endings(), usize::MAX / 2 + 1);
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    #[test]
    fn proof13_utf16_unpaired_offset_counts_bom() {
        let plan = plan_utf16(&[0xFF, 0xFE, 0x00, 0xD8], Endian::Little);
        assert_eq!(plan.unpaired_offsets, vec![2]);
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_utf8_audit_truncated_never_valid() {
        let mut b = vec![b'a'; MAX_AUDIT_BYTES];
        b.push(0xff);
        let audit = audit_utf8(&b);
        assert!(audit.truncated);
        assert!(!audit.valid, "unscanned tail claimed valid");
        // A valid sequence straddling the cap is truncated,
        // not invalid.
        let mut b = vec![b'a'; MAX_AUDIT_BYTES - 1];
        b.extend([0xC3, 0xA9]);
        let audit = audit_utf8(&b);
        assert!(audit.truncated);
        assert_eq!(audit.invalid_sequences, 0);
        assert!(!audit.valid);
    }
}
