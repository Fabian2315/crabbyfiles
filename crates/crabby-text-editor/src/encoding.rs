//! Encoding + line-ending detection, decode and re-encode.
//!
//! Pure Rust, no dependencies. Honest scope:
//! - BOM-driven UTF-8 / UTF-16LE/BE / UTF-32LE/BE (the encodings
//!   Windows Notepad and PowerShell actually produce).
//! - Without a BOM: a NUL-pattern heuristic for BOM-less UTF-32 /
//!   UTF-16 (ASCII/BMP-heavy text), then strict UTF-8; a file that
//!   is mostly valid UTF-8 with a few damaged bytes decodes as
//!   UTF-8 with errors flagged (not whole-file Windows-1252
//!   mojibake), else Windows-1252 (a superset of Latin-1 for
//!   0x80..=0x9F) — the fallback legacy Windows files need. We never
//!   guess CJK encodings (Shift-JIS/GBK/EUC): a wrong guess corrupts
//!   silently, so those bytes land in Windows-1252 visibly and the
//!   status bar says which encoding was chosen.
//! - Re-encoding preserves the detected encoding *and* BOM
//!   presence: a UTF-16LE PowerShell script stays UTF-16LE+BOM
//!   after save, and a BOM-less UTF-16 file does not gain a BOM.
//!   Characters unrepresentable in Windows-1252 become `?` and are
//!   counted for the caller.

/// Text encoding a document was decoded from / will be saved as.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Encoding {
    Utf8,
    /// UTF-8 with a byte-order mark (kept on save).
    Utf8Bom,
    Utf16Le,
    Utf16Be,
    Utf32Le,
    Utf32Be,
    /// BOM-less variants detected by the NUL-pattern heuristic;
    /// kept distinct so saving does not silently add a BOM.
    Utf16LeNoBom,
    Utf16BeNoBom,
    Utf32LeNoBom,
    Utf32BeNoBom,
    /// Legacy single-byte fallback (superset of Latin-1).
    Windows1252,
}

impl Encoding {
    pub fn label(self) -> &'static str {
        match self {
            Encoding::Utf8 => "UTF-8",
            Encoding::Utf8Bom => "UTF-8 BOM",
            Encoding::Utf16Le => "UTF-16 LE",
            Encoding::Utf16Be => "UTF-16 BE",
            Encoding::Utf32Le => "UTF-32 LE",
            Encoding::Utf32Be => "UTF-32 BE",
            Encoding::Utf16LeNoBom => "UTF-16 LE (no BOM)",
            Encoding::Utf16BeNoBom => "UTF-16 BE (no BOM)",
            Encoding::Utf32LeNoBom => "UTF-32 LE (no BOM)",
            Encoding::Utf32BeNoBom => "UTF-32 BE (no BOM)",
            Encoding::Windows1252 => "Windows-1252",
        }
    }

    fn bom(self) -> &'static [u8] {
        match self {
            Encoding::Utf8Bom => &[0xEF, 0xBB, 0xBF],
            Encoding::Utf16Le => &[0xFF, 0xFE],
            Encoding::Utf16Be => &[0xFE, 0xFF],
            Encoding::Utf32Le => &[0xFF, 0xFE, 0x00, 0x00],
            Encoding::Utf32Be => &[0x00, 0x00, 0xFE, 0xFF],
            Encoding::Utf8
            | Encoding::Windows1252
            | Encoding::Utf16LeNoBom
            | Encoding::Utf16BeNoBom
            | Encoding::Utf32LeNoBom
            | Encoding::Utf32BeNoBom => &[],
        }
    }

    fn is_utf16_le(self) -> bool {
        matches!(self, Encoding::Utf16Le | Encoding::Utf16LeNoBom)
    }
    fn is_utf16_be(self) -> bool {
        matches!(self, Encoding::Utf16Be | Encoding::Utf16BeNoBom)
    }
    fn is_utf32_le(self) -> bool {
        matches!(self, Encoding::Utf32Le | Encoding::Utf32LeNoBom)
    }
    fn is_utf32_be(self) -> bool {
        matches!(self, Encoding::Utf32Be | Encoding::Utf32BeNoBom)
    }
}

/// Dominant line ending found in a file. The editor normalises to
/// LF in memory and writes the detected ending back on save.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LineEnding {
    Lf,
    CrLf,
    /// Old Mac OS classic; detected, preserved on save.
    Cr,
    /// More than one kind present; saves as the majority kind.
    Mixed,
}

impl LineEnding {
    pub fn label(self) -> &'static str {
        match self {
            LineEnding::Lf => "LF",
            LineEnding::CrLf => "CRLF",
            LineEnding::Cr => "CR",
            LineEnding::Mixed => "Mixed EOL",
        }
    }

    /// The byte sequence written for each `\n` on save. `Mixed`
    /// resolves to the majority ending recorded at detection time
    /// via [`detect_line_ending`]'s companion counts; callers that
    /// only have the enum get LF (documented, deterministic).
    pub fn as_str(self) -> &'static str {
        match self {
            LineEnding::CrLf => "\r\n",
            LineEnding::Cr => "\r",
            LineEnding::Lf | LineEnding::Mixed => "\n",
        }
    }
}

/// Count (CRLF, lone LF, lone CR) in decoded text.
pub fn line_ending_counts(text: &str) -> (usize, usize, usize) {
    let b = text.as_bytes();
    let (mut crlf, mut lf, mut cr) = (0, 0, 0);
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\r' if b.get(i + 1) == Some(&b'\n') => {
                crlf += 1;
                i += 2;
            }
            b'\r' => {
                cr += 1;
                i += 1;
            }
            b'\n' => {
                lf += 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
    (crlf, lf, cr)
}

/// Classify line endings. No newline at all defaults to LF (the
/// editor's in-memory form; nothing to preserve).
pub fn detect_line_ending(text: &str) -> LineEnding {
    let (crlf, lf, cr) = line_ending_counts(text);
    let kinds = [crlf > 0, lf > 0, cr > 0].iter().filter(|&&k| k).count();
    if kinds > 1 {
        return LineEnding::Mixed;
    }
    if crlf > 0 {
        LineEnding::CrLf
    } else if cr > 0 {
        LineEnding::Cr
    } else {
        LineEnding::Lf
    }
}

/// Majority ending, for saving a `Mixed` file in its dominant form.
pub fn majority_line_ending(text: &str) -> LineEnding {
    let (crlf, lf, cr) = line_ending_counts(text);
    if crlf >= lf && crlf >= cr && crlf > 0 {
        LineEnding::CrLf
    } else if cr > lf {
        LineEnding::Cr
    } else {
        LineEnding::Lf
    }
}

/// Result of decoding raw file bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decoded {
    pub text: String,
    pub encoding: Encoding,
    pub line_ending: LineEnding,
    /// Majority ending kind, for saving a `Mixed` file in its
    /// dominant form (equals `line_ending` unless Mixed).
    pub majority_line_ending: LineEnding,
    /// True when bytes had to be repaired (invalid sequences,
    /// unpaired surrogates, truncated units) — surfaced so the UI
    /// can warn instead of pretending the open was clean.
    pub had_errors: bool,
}

/// Detect + decode. Never fails: worst case is Windows-1252, which
/// maps every byte.
pub fn decode(bytes: &[u8]) -> Decoded {
    let (bom_encoding, body) = sniff_bom(bytes);
    // BOM-less UTF-16/32 ASCII is technically valid UTF-8 (full of
    // NULs), so the NUL-pattern heuristics must run before the
    // UTF-8 acceptance test. UTF-32 first: its pattern is stricter.
    let encoding = match bom_encoding {
        Some(enc) => enc,
        None => match sniff_bomless_utf32(bytes).or_else(|| sniff_bomless_utf16(bytes)) {
            Some(enc) => enc,
            None if std::str::from_utf8(bytes).is_ok() => Encoding::Utf8,
            None if mostly_valid_utf8(bytes) => Encoding::Utf8,
            None => Encoding::Windows1252,
        },
    };
    let (text, mut had_errors) = decode_body(body, encoding);
    // A BOM-less UTF-16/32 sniff samples only the head; a long
    // run of plain ASCII later in the file contradicts it
    // (real UTF-16 ASCII has a NUL every other byte), so the
    // decode must not report clean.
    if matches!(
        encoding,
        Encoding::Utf16LeNoBom
            | Encoding::Utf16BeNoBom
            | Encoding::Utf32LeNoBom
            | Encoding::Utf32BeNoBom
    ) {
        // The sniff sampled only the head (8 KiB). A tail with
        // almost no NUL bytes contradicts UTF-16/32 (ASCII/
        // Latin-1 units are half NUL; UTF-32 BMP units are
        // half NUL too) — e.g. a UTF-8 non-ASCII tail after an
        // ASCII UTF-16-looking head decoded to garbage and
        // reported clean. This only sets the warning flag; a
        // genuine CJK-heavy UTF-16 tail may warn falsely.
        if bytes.len() > 8192 {
            let tail = &bytes[8192..];
            if tail.len() >= 1024 {
                let nuls = tail.iter().filter(|&&b| b == 0).count();
                let utf32 = matches!(encoding, Encoding::Utf32LeNoBom | Encoding::Utf32BeNoBom);
                if (utf32 && nuls * 4 < tail.len()) || (!utf32 && nuls * 16 < tail.len()) {
                    had_errors = true;
                }
            }
        }
        let mut run = 0usize;
        for &b in bytes {
            if matches!(b, 0x09 | 0x0a | 0x0d | 0x20..=0x7e) {
                run += 1;
                if run >= 128 {
                    had_errors = true;
                    break;
                }
            } else {
                run = 0;
            }
        }
    }
    let line_ending = detect_line_ending(&text);
    let majority_line_ending = majority_line_ending(&text);
    Decoded {
        text,
        encoding,
        line_ending,
        majority_line_ending,
        had_errors,
    }
}

fn sniff_bom(bytes: &[u8]) -> (Option<Encoding>, &[u8]) {
    // UTF-32 BOMs must be checked before UTF-16LE (FF FE prefix).
    if bytes.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) {
        (Some(Encoding::Utf32Le), &bytes[4..])
    } else if bytes.starts_with(&[0x00, 0x00, 0xFE, 0xFF]) {
        (Some(Encoding::Utf32Be), &bytes[4..])
    } else if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        (Some(Encoding::Utf8Bom), &bytes[3..])
    } else if bytes.starts_with(&[0xFF, 0xFE]) {
        (Some(Encoding::Utf16Le), &bytes[2..])
    } else if bytes.starts_with(&[0xFE, 0xFF]) {
        (Some(Encoding::Utf16Be), &bytes[2..])
    } else {
        (None, bytes)
    }
}

/// BOM-less UTF-32 heuristic: BMP text has two NUL bytes per quad
/// (the high half), on the right for LE and on the left for BE,
/// while the low half is not both NUL (that would be U+0000).
/// Require a clear majority over a sample so binary data and
/// UTF-16 (whose quads have a non-NUL third/first byte) are not
/// misclaimed. A truncated final quad is tolerated here and
/// reported as a decode error, not a reason to reject the file.
fn sniff_bomless_utf32(bytes: &[u8]) -> Option<Encoding> {
    if bytes.len() < 8 {
        return None;
    }
    let sample = &bytes[..bytes.len().min(8192)];
    let quads = sample.len() / 4;
    let le = (0..quads)
        .filter(|&i| {
            let q = &sample[4 * i..4 * i + 4];
            q[2] == 0 && q[3] == 0 && (q[0] != 0 || q[1] != 0)
        })
        .count();
    let be = (0..quads)
        .filter(|&i| {
            let q = &sample[4 * i..4 * i + 4];
            q[0] == 0 && q[1] == 0 && (q[2] != 0 || q[3] != 0)
        })
        .count();
    if le * 5 >= quads * 3 && le > be * 4 {
        Some(Encoding::Utf32LeNoBom)
    } else if be * 5 >= quads * 3 && be > le * 4 {
        Some(Encoding::Utf32BeNoBom)
    } else {
        None
    }
}

/// BOM-less UTF-16 heuristic: in ASCII/Latin-1-heavy UTF-16LE
/// every odd byte is NUL and even bytes are not; BE is the mirror.
/// Require a clear majority over a sample so binary data is not
/// misclaimed. Short files (2+ pairs) and a truncated final byte
/// are accepted when the pattern is unambiguous; the truncation
/// surfaces via `had_errors`.
fn sniff_bomless_utf16(bytes: &[u8]) -> Option<Encoding> {
    if bytes.len() < 4 {
        return None;
    }
    let sample = &bytes[..bytes.len().min(8192)];
    let pairs = sample.len() / 2;
    let le = (0..pairs)
        .filter(|&i| sample[2 * i] != 0 && sample[2 * i + 1] == 0)
        .count();
    let be = (0..pairs)
        .filter(|&i| sample[2 * i] == 0 && sample[2 * i + 1] != 0)
        .count();
    // At least 60% of pairs must look like ASCII UTF-16 units.
    if le * 5 >= pairs * 3 && le > be * 4 {
        Some(Encoding::Utf16LeNoBom)
    } else if be * 5 >= pairs * 3 && be > le * 4 {
        Some(Encoding::Utf16BeNoBom)
    } else {
        None
    }
}

/// True when the bytes contain at least two valid multi-byte UTF-8
/// sequences and no more invalid sequences than valid ones: a
/// UTF-8 file with a few damaged bytes, not a legacy single-byte
/// file (whose accented bytes are all invalid UTF-8 and which
/// therefore has zero valid multi-byte sequences, unless it
/// happens to contain a byte pair that parses as one — hence the
/// two-sequence floor).
fn mostly_valid_utf8(bytes: &[u8]) -> bool {
    let (mut valid_multi, mut invalid) = (0usize, 0usize);
    let mut rest = bytes;
    loop {
        match std::str::from_utf8(rest) {
            Ok(text) => {
                valid_multi += text.chars().filter(|c| c.len_utf8() > 1).count();
                break;
            }
            Err(e) => {
                let up_to = e.valid_up_to();
                // The valid prefix is known-good UTF-8.
                if let Ok(text) = std::str::from_utf8(&rest[..up_to]) {
                    valid_multi += text.chars().filter(|c| c.len_utf8() > 1).count();
                }
                invalid += 1;
                match e.error_len() {
                    Some(n) => rest = &rest[up_to + n..],
                    // Incomplete sequence at end of input.
                    None => break,
                }
            }
        }
    }
    valid_multi >= 2 && invalid <= valid_multi
}

/// Decode `bytes` as `enc`, returning (text, had_errors) in one
/// pass. Invalid units become U+FFFD — including a truncated
/// final UTF-16/32 unit, which used to vanish silently.
fn decode_body(bytes: &[u8], enc: Encoding) -> (String, bool) {
    match enc {
        Encoding::Utf8 | Encoding::Utf8Bom => match std::str::from_utf8(bytes) {
            Ok(text) => (text.to_string(), false),
            Err(_) => (String::from_utf8_lossy(bytes).into_owned(), true),
        },
        _ if enc.is_utf16_le() || enc.is_utf16_be() => {
            let le = enc.is_utf16_le();
            let units = bytes.chunks_exact(2).map(move |c| {
                if le {
                    u16::from_le_bytes([c[0], c[1]])
                } else {
                    u16::from_be_bytes([c[0], c[1]])
                }
            });
            let mut had_errors = bytes.len() % 2 != 0;
            let mut text = String::with_capacity(bytes.len() / 2);
            for r in char::decode_utf16(units) {
                match r {
                    Ok(c) => text.push(c),
                    Err(_) => {
                        had_errors = true;
                        text.push(char::REPLACEMENT_CHARACTER);
                    }
                }
            }
            if bytes.len() % 2 != 0 {
                text.push(char::REPLACEMENT_CHARACTER);
            }
            (text, had_errors)
        }
        _ if enc.is_utf32_le() || enc.is_utf32_be() => {
            let le = enc.is_utf32_le();
            let mut had_errors = bytes.len() % 4 != 0;
            let mut text = String::with_capacity(bytes.len() / 4);
            for c in bytes.chunks_exact(4) {
                let v = if le {
                    u32::from_le_bytes([c[0], c[1], c[2], c[3]])
                } else {
                    u32::from_be_bytes([c[0], c[1], c[2], c[3]])
                };
                match char::from_u32(v) {
                    Some(ch) => text.push(ch),
                    None => {
                        had_errors = true;
                        text.push(char::REPLACEMENT_CHARACTER);
                    }
                }
            }
            if bytes.len() % 4 != 0 {
                text.push(char::REPLACEMENT_CHARACTER);
            }
            (text, had_errors)
        }
        Encoding::Windows1252 => (bytes.iter().map(|&b| cp1252_char(b)).collect(), false),
        // The UTF-16/32 arms above cover every remaining variant.
        _ => unreachable!("unhandled encoding {enc:?}"),
    }
}

/// Windows-1252 byte -> char. 0x80..=0x9F use the CP1252 printable
/// mappings; the five undefined slots map to the C1 control itself
/// (WHATWG behaviour), so round-tripping is lossless.
fn cp1252_char(b: u8) -> char {
    const HIGH: [char; 32] = [
        '\u{20AC}', '\u{0081}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}',
        '\u{2021}', '\u{02C6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{008D}',
        '\u{017D}', '\u{008F}', '\u{0090}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}',
        '\u{2022}', '\u{2013}', '\u{2014}', '\u{02DC}', '\u{2122}', '\u{0161}', '\u{203A}',
        '\u{0153}', '\u{009D}', '\u{017E}', '\u{0178}',
    ];
    match b {
        0x80..=0x9F => HIGH[(b - 0x80) as usize],
        _ => b as char,
    }
}

fn cp1252_byte(c: char) -> Option<u8> {
    if (c as u32) < 0x80 || (0xA0..=0xFF).contains(&(c as u32)) {
        return Some(c as u8);
    }
    (0x80u8..=0x9F).find(|&b| cp1252_char(b) == c)
}

/// Encode `text` (LF line endings, in-memory form) back to bytes
/// in `enc` with `eol` line endings. Returns (bytes, lossy_count)
/// where lossy_count is characters replaced by `?` (Windows-1252
/// only). An existing CRLF in `text` counts as one newline and is
/// written as `eol` — never doubled into CR+CRLF; a lone CR is
/// content and passes through untouched.
pub fn encode(text: &str, enc: Encoding, eol: LineEnding) -> (Vec<u8>, usize) {
    let bom = enc.bom();
    let capacity = bom.len()
        + if enc.is_utf32_le() || enc.is_utf32_be() {
            text.len().saturating_mul(4)
        } else if enc.is_utf16_le() || enc.is_utf16_be() {
            text.len().saturating_mul(2)
        } else {
            text.len()
        };
    let mut out = Vec::with_capacity(capacity);
    out.extend_from_slice(bom);
    let mut lossy = 0usize;
    let eol = eol.as_str();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        // Normalise each newline (LF or CRLF) to the target ending
        // inline, without materialising an expanded copy.
        let piece: &str = match c {
            '\n' => eol,
            '\r' if chars.peek() == Some(&'\n') => {
                chars.next();
                eol
            }
            _ => {
                push_encoded(&mut out, enc, c, &mut lossy);
                continue;
            }
        };
        for c in piece.chars() {
            push_encoded(&mut out, enc, c, &mut lossy);
        }
    }
    (out, lossy)
}

fn push_encoded(out: &mut Vec<u8>, enc: Encoding, c: char, lossy: &mut usize) {
    match enc {
        Encoding::Utf8 | Encoding::Utf8Bom => {
            let mut buf = [0u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
        }
        _ if enc.is_utf16_le() || enc.is_utf16_be() => {
            let le = enc.is_utf16_le();
            let mut buf = [0u16; 2];
            for unit in c.encode_utf16(&mut buf) {
                out.extend_from_slice(&if le {
                    unit.to_le_bytes()
                } else {
                    unit.to_be_bytes()
                });
            }
        }
        _ if enc.is_utf32_le() || enc.is_utf32_be() => {
            out.extend_from_slice(&if enc.is_utf32_le() {
                (c as u32).to_le_bytes()
            } else {
                (c as u32).to_be_bytes()
            });
        }
        Encoding::Windows1252 => match cp1252_byte(c) {
            Some(b) => out.push(b),
            None => {
                out.push(b'?');
                *lossy += 1;
            }
        },
        _ => unreachable!("unhandled encoding {enc:?}"),
    }
}

/// Heuristic binary check on *decoded* text: NUL or a high share
/// of C0 controls / DEL (tab/newline/CR/FF excepted) means "not
/// text", regardless of which encoding claimed it. C1 controls
/// (U+0080..=U+009F) do not count: the undefined Windows-1252
/// slots decode to them losslessly, so their presence is legacy
/// text evidence, not binary evidence.
pub fn looks_binary(text: &str) -> bool {
    let (mut total, mut controls) = (0usize, 0usize);
    for c in text.chars() {
        if c == '\0' {
            return true;
        }
        total += 1;
        if (c.is_control() && (c as u32) < 0x80 && !matches!(c, '\t' | '\n' | '\r' | '\u{000C}'))
            || c == '\u{007F}'
        {
            controls += 1;
        }
    }
    total > 0 && controls * 10 > total
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf8_and_bom() {
        let d = decode("héllo\n".as_bytes());
        assert_eq!(d.encoding, Encoding::Utf8);
        assert_eq!(d.text, "héllo\n");
        assert!(!d.had_errors);
        let d = decode(&[0xEF, 0xBB, 0xBF, b'a', b'\n']);
        assert_eq!(d.encoding, Encoding::Utf8Bom);
        assert_eq!(d.text, "a\n");
        // Round-trip keeps the BOM.
        let (bytes, lossy) = encode("a\n", Encoding::Utf8Bom, LineEnding::Lf);
        assert_eq!(bytes, [0xEF, 0xBB, 0xBF, b'a', b'\n']);
        assert_eq!(lossy, 0);
    }

    #[test]
    fn utf16le_powershell_style_round_trip() {
        // What PowerShell 5.1 `Out-File` writes: UTF-16LE + BOM + CRLF.
        let (bytes, lossy) = encode("Get-ChildItem\n🦀\n", Encoding::Utf16Le, LineEnding::CrLf);
        assert_eq!(lossy, 0);
        assert_eq!(&bytes[..2], &[0xFF, 0xFE]);
        let d = decode(&bytes);
        assert_eq!(d.encoding, Encoding::Utf16Le);
        assert_eq!(d.text, "Get-ChildItem\r\n🦀\r\n");
        assert_eq!(d.line_ending, LineEnding::CrLf);
        assert!(!d.had_errors);
    }

    #[test]
    fn utf16be_and_utf32_boms_not_confused() {
        let (bytes, _) = encode("ab\n", Encoding::Utf16Be, LineEnding::Lf);
        assert_eq!(decode(&bytes).encoding, Encoding::Utf16Be);
        assert_eq!(decode(&bytes).text, "ab\n");
        // FF FE 00 00 is UTF-32LE, not UTF-16LE + NUL.
        let (bytes, _) = encode("ab\n", Encoding::Utf32Le, LineEnding::Lf);
        let d = decode(&bytes);
        assert_eq!(d.encoding, Encoding::Utf32Le);
        assert_eq!(d.text, "ab\n");
        let (bytes, _) = encode("ab\n", Encoding::Utf32Be, LineEnding::Lf);
        assert_eq!(decode(&bytes).encoding, Encoding::Utf32Be);
    }

    #[test]
    fn bomless_utf16_heuristic_and_windows1252_fallback() {
        // BOM-less UTF-16LE ASCII.
        let mut bytes = Vec::new();
        for c in "hello world\nsecond line\n".chars() {
            bytes.extend_from_slice(&(c as u16).to_le_bytes());
        }
        let d = decode(&bytes);
        assert_eq!(d.encoding, Encoding::Utf16LeNoBom);
        assert_eq!(d.text, "hello world\nsecond line\n");
        // Saving must not silently add a BOM the file never had.
        let (back, lossy) = encode(&d.text, d.encoding, LineEnding::Lf);
        assert_eq!(back, bytes);
        assert_eq!(lossy, 0);
        // Legacy Windows text: smart quotes + é in CP1252, invalid UTF-8.
        let d = decode(&[0x93, b'c', b'a', b'f', 0xE9, 0x94, b'\n']);
        assert_eq!(d.encoding, Encoding::Windows1252);
        assert_eq!(d.text, "\u{201C}café\u{201D}\n");
        // Round-trip is byte-identical.
        let (back, lossy) = encode(&d.text, Encoding::Windows1252, LineEnding::Lf);
        assert_eq!(back, [0x93, b'c', b'a', b'f', 0xE9, 0x94, b'\n']);
        assert_eq!(lossy, 0);
        // Unrepresentable char is counted, not silently dropped.
        let (back, lossy) = encode("🦀", Encoding::Windows1252, LineEnding::Lf);
        assert_eq!(back, b"?");
        assert_eq!(lossy, 1);
    }

    #[test]
    fn damaged_input_reports_errors() {
        // Unpaired high surrogate in UTF-16LE.
        let d = decode(&[0xFF, 0xFE, 0x00, 0xD8, 0x61, 0x00]);
        assert_eq!(d.encoding, Encoding::Utf16Le);
        assert!(d.had_errors);
        assert!(d.text.contains(char::REPLACEMENT_CHARACTER));
        // Invalid UTF-8 behind a UTF-8 BOM.
        let d = decode(&[0xEF, 0xBB, 0xBF, 0xFF, 0x41]);
        assert!(d.had_errors);
        // Odd trailing byte in UTF-16.
        let d = decode(&[0xFF, 0xFE, 0x61, 0x00, 0x62]);
        assert!(d.had_errors);
    }

    #[test]
    fn line_endings_classified() {
        assert_eq!(detect_line_ending("a\nb\n"), LineEnding::Lf);
        assert_eq!(detect_line_ending("a\r\nb\r\n"), LineEnding::CrLf);
        assert_eq!(detect_line_ending("a\rb\r"), LineEnding::Cr);
        assert_eq!(detect_line_ending("a\r\nb\n"), LineEnding::Mixed);
        assert_eq!(detect_line_ending("no newline"), LineEnding::Lf);
        assert_eq!(majority_line_ending("a\r\nb\r\nc\n"), LineEnding::CrLf);
        assert_eq!(line_ending_counts("a\r\nb\nc\rd"), (1, 1, 1));
    }

    #[test]
    fn binary_detection_on_decoded_text() {
        assert!(looks_binary("a\0b"));
        assert!(looks_binary("\u{1}\u{2}\u{3}\u{4}text"));
        assert!(!looks_binary("plain\ttext\nwith lines\r\n"));
        assert!(!looks_binary(""));
    }

    #[test]
    fn bomless_utf32_detected_and_round_trips_without_bom() {
        for (enc, le) in [
            (Encoding::Utf32LeNoBom, true),
            (Encoding::Utf32BeNoBom, false),
        ] {
            let mut bytes = Vec::new();
            for c in "héllo\n🦀\n".chars() {
                bytes.extend_from_slice(&if le {
                    (c as u32).to_le_bytes()
                } else {
                    (c as u32).to_be_bytes()
                });
            }
            let d = decode(&bytes);
            assert_eq!(d.encoding, enc);
            assert_eq!(d.text, "héllo\n🦀\n");
            assert!(!d.had_errors);
            assert!(!looks_binary(&d.text));
            let (back, lossy) = encode(&d.text, d.encoding, LineEnding::Lf);
            assert_eq!(back, bytes);
            assert_eq!(lossy, 0);
        }
        // Truncated final quad: replacement char + error, not a
        // silent drop and not a binary rejection.
        let mut bytes = Vec::new();
        for c in "hello\n".chars() {
            bytes.extend_from_slice(&(c as u32).to_le_bytes());
        }
        bytes.extend_from_slice(&[0x61, 0x00]);
        let d = decode(&bytes);
        assert_eq!(d.encoding, Encoding::Utf32LeNoBom);
        assert!(d.had_errors);
        assert!(d.text.ends_with(char::REPLACEMENT_CHARACTER));
    }

    #[test]
    fn short_and_truncated_bomless_utf16() {
        // Two pairs is enough when the pattern is unambiguous.
        let d = decode(&[b'h', 0, b'i', 0]);
        assert_eq!(d.encoding, Encoding::Utf16LeNoBom);
        assert_eq!(d.text, "hi");
        let d = decode(&[0, b'h', 0, b'i', 0, b'\n']);
        assert_eq!(d.encoding, Encoding::Utf16BeNoBom);
        assert_eq!(d.text, "hi\n");
        // Odd trailing byte: UTF-16 with an error, not "binary".
        let mut bytes = Vec::new();
        for c in "hello\n".chars() {
            bytes.extend_from_slice(&(c as u16).to_le_bytes());
        }
        bytes.push(0x62);
        let d = decode(&bytes);
        assert_eq!(d.encoding, Encoding::Utf16LeNoBom);
        assert!(d.had_errors);
        assert_eq!(d.text, "hello\n\u{FFFD}");
    }

    #[test]
    fn mostly_utf8_with_damage_is_not_cp1252_mojibake() {
        // Valid UTF-8 accents plus one damaged byte.
        let mut bytes = "café résumé naïve\n".as_bytes().to_vec();
        bytes.extend_from_slice(&[0xFF, b'\n']);
        let d = decode(&bytes);
        assert_eq!(d.encoding, Encoding::Utf8);
        assert!(d.had_errors);
        assert!(d.text.starts_with("café résumé naïve\n"));
        assert!(d.text.contains(char::REPLACEMENT_CHARACTER));
        // The same words in Windows-1252 have no valid multi-byte
        // sequences and stay Windows-1252, cleanly.
        let cp1252: Vec<u8> = "caf\u{E9} r\u{E9}sum\u{E9} na\u{EF}ve\n"
            .chars()
            .map(|c| c as u8)
            .collect();
        let d = decode(&cp1252);
        assert_eq!(d.encoding, Encoding::Windows1252);
        assert_eq!(d.text, "café résumé naïve\n");
        assert!(!d.had_errors);
        // A lone damaged byte in ASCII is still legacy fallback,
        // not claimed as UTF-8.
        let d = decode(b"price 5\xA3 only\n");
        assert_eq!(d.encoding, Encoding::Windows1252);
    }

    #[test]
    fn encode_never_doubles_crlf_and_keeps_lone_cr() {
        // Existing CRLF counts as one newline whatever the target.
        assert_eq!(
            encode("a\r\nb\r\n", Encoding::Utf8, LineEnding::CrLf).0,
            b"a\r\nb\r\n"
        );
        assert_eq!(
            encode("a\r\nb\n", Encoding::Utf8, LineEnding::Lf).0,
            b"a\nb\n"
        );
        assert_eq!(
            encode("a\r\nb\n", Encoding::Utf8, LineEnding::Cr).0,
            b"a\rb\r"
        );
        // Lone CR is content and passes through.
        assert_eq!(
            encode("a\rb\n", Encoding::Utf8, LineEnding::CrLf).0,
            b"a\rb\r\n"
        );
        // Same through UTF-16LE+BOM.
        let (bytes, _) = encode("a\r\n", Encoding::Utf16Le, LineEnding::CrLf);
        assert_eq!(decode(&bytes).text, "a\r\n");
    }

    #[test]
    fn truncated_units_become_replacement_not_silence() {
        // UTF-16LE+BOM, odd trailing byte.
        let d = decode(&[0xFF, 0xFE, 0x61, 0x00, 0x62]);
        assert!(d.had_errors);
        assert_eq!(d.text, "a\u{FFFD}");
        // UTF-32BE+BOM, two trailing bytes.
        let d = decode(&[0x00, 0x00, 0xFE, 0xFF, 0, 0, 0, 0x61, 0, 0x62]);
        assert_eq!(d.encoding, Encoding::Utf32Be);
        assert!(d.had_errors);
        assert_eq!(d.text, "a\u{FFFD}");
        // Invalid UTF-32 scalar (surrogate value).
        let d = decode(&[0xFF, 0xFE, 0x00, 0x00, 0x00, 0xD8, 0x00, 0x00]);
        assert!(d.had_errors);
        assert_eq!(d.text, "\u{FFFD}");
    }

    #[test]
    fn binary_check_ignores_c1_but_counts_del() {
        // Undefined CP1252 slots decode to C1 controls losslessly;
        // a legacy file using them is text, not binary.
        assert!(!looks_binary("\u{81}\u{8D}\u{8F}\u{90}\u{9D}text"));
        let d = decode(&[0x81, 0x8D, b'a', b'b', b'\n']);
        assert_eq!(d.encoding, Encoding::Windows1252);
        assert!(!looks_binary(&d.text));
        let (back, lossy) = encode(&d.text, Encoding::Windows1252, LineEnding::Lf);
        assert_eq!(back, [0x81, 0x8D, b'a', b'b', b'\n']);
        assert_eq!(lossy, 0);
        assert!(looks_binary("\u{7F}\u{7F}\u{7F}\u{7F}text"));
    }
    #[test]
    fn proof4_sniff_contradicted_by_tail_is_not_clean() {
        let mut bytes = b"a\0".repeat(4096);
        bytes.extend_from_slice(&b"hello world\n".repeat(10_000));
        let d = decode(&bytes);
        assert!(
            d.had_errors,
            "ASCII tail contradicts UTF-16 sniff: {:?}",
            d.encoding
        );
    }

    #[test]
    fn proof10_bomless_utf16_nonascii_tail_not_clean_and_mixed_majority() {
        // The BOM-less sniff samples the head; the contradiction
        // guard only flagged a long plain-ASCII tail. A UTF-8
        // non-ASCII tail contradicts UTF-16 just as much and
        // decoded to garbage reported as a clean open.
        let mut bytes = b"a\0".repeat(4096);
        bytes.extend_from_slice("\u{e9}".repeat(10_000).as_bytes());
        let d = decode(&bytes);
        assert!(d.had_errors, "tail contradiction reported clean");

        // Mixed endings: the majority kind must survive decode
        // so saving does not flip a CRLF-majority file to LF.
        let d = decode(b"a\r\nb\r\nc\n");
        assert_eq!(d.line_ending, LineEnding::Mixed);
        assert_eq!(d.majority_line_ending, LineEnding::CrLf);
        let (out, _) = encode(&d.text, d.encoding, d.majority_line_ending);
        assert_eq!(out, b"a\r\nb\r\nc\r\n");
    }
}
