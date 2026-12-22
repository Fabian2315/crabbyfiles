//! Multi-byte charset decoding for mail bodies and RFC 2047
//! encoded-words: Shift_JIS (Windows-31J), EUC-JP, ISO-2022-JP,
//! GBK/GB2312, GB18030, Big5-HKSCS, EUC-KR/Windows-949,
//! ISO-2022-KR, and ISO-2022-CN(-EXT).
//!
//! Before this module every multi-byte charset fell back to
//! lossy UTF-8 in [`crate::decode_charset`], so Japanese,
//! Chinese, and Korean mail rendered as replacement-character
//! soup. Mapping tables live in [`super::charset_mb_tables`]
//! (generated, sorted, binary-searched); this module is the
//! byte-level state machines around them.
//!
//! Error policy, uniform across encodings: an invalid or
//! truncated sequence yields one U+FFFD and decoding resyncs
//! one byte later, so a single corrupt byte never swallows the
//! rest of a body. A lead byte followed by an out-of-range
//! trail byte yields U+FFFD for the lead only and the trail
//! byte is reprocessed on its own. Nothing here allocates
//! beyond the output string, and output length is bounded by
//! input length in characters (Big5's four two-scalar
//! sequences aside).

use crate::charset_mb_tables::{
    BIG5, CNS11643_P1, CNS11643_P2, CNS11643_P3, CNS11643_P4, CNS11643_P5, CNS11643_P6,
    CNS11643_P7, CP932_EXTRA, CP949, GB18030_RANGES, GBK, JIS_X0208, JIS_X0212,
};

const REPLACEMENT: char = '\u{fffd}';

/// Look up a two-byte code in a packed sorted table
/// (`(code << 16) | scalar`).
fn lookup(table: &[u32], code: u16) -> Option<char> {
    let key = u32::from(code) << 16;
    let idx = table
        .binary_search_by(|entry| (entry & 0xFFFF_0000).cmp(&key))
        .ok()?;
    char::from_u32(table[idx] & 0xFFFF)
}

/// JIS X 0208 lookup by ku/ten (both 1..=94).
fn jis_x0208(ku: u8, ten: u8) -> Option<char> {
    if !(1..=94).contains(&ku) || !(1..=94).contains(&ten) {
        return None;
    }
    lookup(
        JIS_X0208,
        (u16::from(ku + 0xA0) << 8) | u16::from(ten + 0xA0),
    )
}

/// JIS X 0212 lookup by ku/ten (both 1..=94).
fn jis_x0212(ku: u8, ten: u8) -> Option<char> {
    if !(1..=94).contains(&ku) || !(1..=94).contains(&ten) {
        return None;
    }
    lookup(
        JIS_X0212,
        (u16::from(ku + 0xA0) << 8) | u16::from(ten + 0xA0),
    )
}

/// Halfwidth katakana byte (0xA1..=0xDF) to U+FF61..=U+FF9F.
fn halfwidth_katakana(byte: u8) -> Option<char> {
    (0xA1..=0xDF)
        .contains(&byte)
        .then(|| char::from_u32(0xFF61 + u32::from(byte - 0xA1)).unwrap_or(REPLACEMENT))
}

/// Shift_JIS / Windows-31J (CP932) decoding. Single bytes:
/// ASCII (0x5C is backslash, 0x7E tilde, as in Windows-31J),
/// 0x80 as U+0080, halfwidth katakana 0xA1..=0xDF. Double
/// bytes convert to JIS X 0208 ku/ten, with the CP932
/// NEC/IBM extension table checked first (it also carries
/// the user-defined gaiji range as private-use scalars,
/// matching other mail clients).
pub fn decode_shift_jis(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        match b {
            0x00..=0x7F => {
                out.push(b as char);
                i += 1;
            }
            0x80 => {
                out.push('\u{0080}');
                i += 1;
            }
            0xA1..=0xDF => {
                out.push(halfwidth_katakana(b).unwrap_or(REPLACEMENT));
                i += 1;
            }
            0x81..=0x9F | 0xE0..=0xFC => {
                let Some(&trail) = bytes.get(i + 1) else {
                    out.push(REPLACEMENT);
                    break;
                };
                if !(0x40..=0xFC).contains(&trail) || trail == 0x7F {
                    out.push(REPLACEMENT);
                    i += 1;
                    continue;
                }
                let code = (u16::from(b) << 8) | u16::from(trail);
                let ku = if b <= 0x9F {
                    (b - 0x81) * 2 + 1
                } else {
                    (b - 0xC1) * 2 + 1
                };
                let (ku, ten) = if trail < 0x9F {
                    (ku, trail - 0x3F - u8::from(trail > 0x7F))
                } else {
                    (ku + 1, trail - 0x9E)
                };
                let ch = lookup(CP932_EXTRA, code)
                    .or_else(|| jis_x0208(ku, ten))
                    .unwrap_or(REPLACEMENT);
                out.push(ch);
                i += 2;
            }
            // 0xFD..=0xFF have no Windows-31J meaning.
            _ => {
                out.push(REPLACEMENT);
                i += 1;
            }
        }
    }
    out
}

/// EUC-JP decoding: ASCII, 0x8E + halfwidth katakana,
/// 0x8F + JIS X 0212 pair, and JIS X 0208 pairs
/// (both bytes 0xA1..=0xFE).
pub fn decode_euc_jp(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        match b {
            0x00..=0x7F => {
                out.push(b as char);
                i += 1;
            }
            0x8E => match bytes.get(i + 1) {
                Some(&trail) if (0xA1..=0xDF).contains(&trail) => {
                    out.push(halfwidth_katakana(trail).unwrap_or(REPLACEMENT));
                    i += 2;
                }
                _ => {
                    out.push(REPLACEMENT);
                    i += 1;
                }
            },
            0x8F => match (bytes.get(i + 1), bytes.get(i + 2)) {
                (Some(&b2), Some(&b3))
                    if (0xA1..=0xFE).contains(&b2) && (0xA1..=0xFE).contains(&b3) =>
                {
                    out.push(jis_x0212(b2 - 0xA0, b3 - 0xA0).unwrap_or(REPLACEMENT));
                    i += 3;
                }
                _ => {
                    out.push(REPLACEMENT);
                    i += 1;
                }
            },
            0xA1..=0xFE => match bytes.get(i + 1) {
                Some(&trail) if (0xA1..=0xFE).contains(&trail) => {
                    out.push(jis_x0208(b - 0xA0, trail - 0xA0).unwrap_or(REPLACEMENT));
                    i += 2;
                }
                _ => {
                    out.push(REPLACEMENT);
                    i += 1;
                }
            },
            // 0x80..=0x8D, 0x90..=0xA0, 0xFF.
            _ => {
                out.push(REPLACEMENT);
                i += 1;
            }
        }
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Iso2022JpState {
    Ascii,
    /// ESC ( J: JIS X 0201 Romaji (0x5C yen, 0x7E overline).
    Romaji,
    /// ESC ( I: JIS X 0201 halfwidth katakana (bytes 0x21..=0x5F).
    Halfwidth,
    /// ESC $ @ / ESC $ B: JIS X 0208 pairs (bytes 0x21..=0x7E).
    X0208,
    /// ESC $ ( D: JIS X 0212 pairs (bytes 0x21..=0x7E).
    X0212,
}

/// ISO-2022-JP decoding, the stateful encoding still common
/// in Japanese mail. Unknown or truncated escape sequences
/// yield one U+FFFD for the whole sequence; a pair byte
/// outside 0x21..=0x7E in a two-byte state yields U+FFFD
/// and is reprocessed (so an ESC starting the next sequence
/// is never swallowed). State resets are the sender's job:
/// a body that ends in a two-byte state simply ends.
pub fn decode_iso2022_jp(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    let mut state = Iso2022JpState::Ascii;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == 0x1B {
            // Escape sequences: ESC ( X, ESC $ X, ESC $ ( X.
            let rest = &bytes[i + 1..];
            let (next, consumed) = match rest {
                [b'(', b'B', ..] => (Some(Iso2022JpState::Ascii), 3),
                [b'(', b'J', ..] => (Some(Iso2022JpState::Romaji), 3),
                [b'(', b'I', ..] => (Some(Iso2022JpState::Halfwidth), 3),
                [b'$', b'@', ..] | [b'$', b'B', ..] => (Some(Iso2022JpState::X0208), 3),
                [b'$', b'(', b'D', ..] => (Some(Iso2022JpState::X0212), 4),
                // Unknown but well-shaped escape (e.g. JIS X
                // 0213 ESC $ ( Q): one replacement for the
                // whole sequence, state unchanged.
                [b'$', b'(', _, ..] => (None, 4),
                [b'(', _, ..] | [b'$', _, ..] => (None, 3),
                _ => (None, 1),
            };
            match next {
                Some(s) => {
                    state = s;
                    i += consumed;
                }
                None => {
                    out.push(REPLACEMENT);
                    i += consumed;
                }
            }
            continue;
        }
        match state {
            Iso2022JpState::Ascii | Iso2022JpState::Romaji => {
                if b < 0x80 {
                    out.push(match (state, b) {
                        (Iso2022JpState::Romaji, 0x5C) => '\u{00a5}',
                        (Iso2022JpState::Romaji, 0x7E) => '\u{203e}',
                        _ => b as char,
                    });
                } else {
                    out.push(REPLACEMENT);
                }
                i += 1;
            }
            Iso2022JpState::Halfwidth => {
                if (0x21..=0x5F).contains(&b) {
                    out.push(halfwidth_katakana(b + 0x80).unwrap_or(REPLACEMENT));
                } else if b < 0x20 || b == 0x7F {
                    out.push(b as char);
                } else {
                    out.push(REPLACEMENT);
                }
                i += 1;
            }
            Iso2022JpState::X0208 | Iso2022JpState::X0212 => {
                if b < 0x21 || b == 0x7F {
                    // Controls (incl. CR/LF) pass through; the
                    // pair state survives them.
                    out.push(b as char);
                    i += 1;
                    continue;
                }
                match bytes.get(i + 1) {
                    Some(&trail)
                        if (0x21..=0x7E).contains(&b) && (0x21..=0x7E).contains(&trail) =>
                    {
                        let ch = if state == Iso2022JpState::X0208 {
                            jis_x0208(b - 0x20, trail - 0x20)
                        } else {
                            jis_x0212(b - 0x20, trail - 0x20)
                        };
                        out.push(ch.unwrap_or(REPLACEMENT));
                        i += 2;
                    }
                    _ => {
                        out.push(REPLACEMENT);
                        i += 1;
                    }
                }
            }
        }
    }
    out
}

/// Shared two-byte decoder for the table-driven encodings
/// (GBK, Big5, Windows-949): ASCII single bytes, lead bytes
/// 0x81..=0xFE with an encoding-specific trail range, and
/// the uniform resync policy. `special` handles the few
/// sequences that map to two scalars (Big5-HKSCS).
fn decode_two_byte(
    bytes: &[u8],
    table: &[u32],
    trail_ok: fn(u8) -> bool,
    special: fn(u16) -> Option<&'static str>,
) -> String {
    decode_two_byte_with(bytes, |code| lookup(table, code), trail_ok, special)
}

fn decode_two_byte_with(
    bytes: &[u8],
    lookup_code: impl Fn(u16) -> Option<char>,
    trail_ok: fn(u8) -> bool,
    special: fn(u16) -> Option<&'static str>,
) -> String {
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b < 0x80 {
            out.push(b as char);
            i += 1;
            continue;
        }
        if !(0x81..=0xFE).contains(&b) {
            // 0x80 and 0xFF: no lead-byte meaning here.
            out.push(REPLACEMENT);
            i += 1;
            continue;
        }
        match bytes.get(i + 1) {
            Some(&trail) if trail_ok(trail) => {
                let code = (u16::from(b) << 8) | u16::from(trail);
                if let Some(text) = special(code) {
                    out.push_str(text);
                } else {
                    out.push(lookup_code(code).unwrap_or(REPLACEMENT));
                }
                i += 2;
            }
            _ => {
                out.push(REPLACEMENT);
                i += 1;
            }
        }
    }
    out
}

/// GBK decoding (the GB2312/EUC-CN superset mail actually
/// carries; the `gb2312` label decodes as GBK, as in WHATWG).
pub fn decode_gbk(bytes: &[u8]) -> String {
    decode_two_byte(
        bytes,
        GBK,
        |t| (0x40..=0xFE).contains(&t) && t != 0x7F,
        |_| None,
    )
}

/// Big5-HKSCS decoding, including its four sequences that
/// map to a base letter plus a combining mark.
pub fn decode_big5(bytes: &[u8]) -> String {
    decode_two_byte_with(
        bytes,
        |code| {
            let key = u64::from(code) << 32;
            BIG5.binary_search_by(|entry| (entry & 0xFFFF_FFFF_0000_0000).cmp(&key))
                .ok()
                .and_then(|idx| char::from_u32((BIG5[idx] & 0xFFFF_FFFF) as u32))
        },
        |t| (0x40..=0x7E).contains(&t) || (0xA1..=0xFE).contains(&t),
        |code| match code {
            0x8862 => Some("\u{00ca}\u{0304}"),
            0x8864 => Some("\u{00ca}\u{030c}"),
            0x88A3 => Some("\u{00ea}\u{0304}"),
            0x88A5 => Some("\u{00ea}\u{030c}"),
            _ => None,
        },
    )
}

/// Windows-949 decoding (the EUC-KR / KS X 1001 superset;
/// the `euc-kr` label decodes as Windows-949, as in WHATWG).
pub fn decode_windows_949(bytes: &[u8]) -> String {
    decode_two_byte(
        bytes,
        CP949,
        |t| (0x41..=0xFE).contains(&t) && t != 0x7F,
        |_| None,
    )
}

/// GB18030 decoding: ASCII, the GBK two-byte plane, and the
/// four-byte plane (`0x81..=0xFE, 0x30..=0x39, 0x81..=0xFE,
/// 0x30..=0x39`) resolved through the generated pointer
/// runs, which cover the astral planes GBK cannot reach.
/// A lead byte whose second byte is a digit but whose
/// four-byte tail is malformed resyncs one byte at a time.
pub fn decode_gb18030(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b < 0x80 {
            out.push(b as char);
            i += 1;
            continue;
        }
        if !(0x81..=0xFE).contains(&b) {
            out.push(REPLACEMENT);
            i += 1;
            continue;
        }
        match bytes.get(i + 1) {
            Some(&b2) if (0x30..=0x39).contains(&b2) => {
                // Four-byte plane candidate.
                match (bytes.get(i + 2), bytes.get(i + 3)) {
                    (Some(&b3), Some(&b4))
                        if (0x81..=0xFE).contains(&b3) && (0x30..=0x39).contains(&b4) =>
                    {
                        let pointer = ((u32::from(b - 0x81) * 10 + u32::from(b2 - 0x30)) * 126
                            + u32::from(b3 - 0x81))
                            * 10
                            + u32::from(b4 - 0x30);
                        let ch = GB18030_RANGES
                            .binary_search_by(|&(start, end, _)| {
                                if pointer < start {
                                    std::cmp::Ordering::Greater
                                } else if pointer > end {
                                    std::cmp::Ordering::Less
                                } else {
                                    std::cmp::Ordering::Equal
                                }
                            })
                            .ok()
                            .and_then(|idx| {
                                let (_, _, offset) = GB18030_RANGES[idx];
                                u32::try_from(i64::from(pointer) + i64::from(offset)).ok()
                            })
                            .and_then(char::from_u32)
                            .unwrap_or(REPLACEMENT);
                        out.push(ch);
                        i += 4;
                    }
                    _ => {
                        out.push(REPLACEMENT);
                        i += 1;
                    }
                }
            }
            Some(&trail) if (0x40..=0xFE).contains(&trail) && trail != 0x7F => {
                let code = (u16::from(b) << 8) | u16::from(trail);
                out.push(lookup(GBK, code).unwrap_or(REPLACEMENT));
                i += 2;
            }
            _ => {
                out.push(REPLACEMENT);
                i += 1;
            }
        }
    }
    out
}

/// ISO-2022-KR decoding: `ESC $ ) C` designates KS X 1001,
/// SO (0x0E) shifts into it (pair bytes arrive with the
/// high bit stripped, so +0x80 gives the EUC-KR code), SI
/// (0x0F) shifts back to ASCII. Undesignated SO/SI and
/// unknown escapes yield U+FFFD and resync.
pub fn decode_iso2022_kr(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    let mut designated = false;
    let mut shifted = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        match b {
            0x1B => {
                if bytes[i + 1..].starts_with(b"$)C") {
                    designated = true;
                    i += 4;
                } else {
                    out.push(REPLACEMENT);
                    i += 1;
                }
            }
            0x0E if designated => {
                shifted = true;
                i += 1;
            }
            0x0E => {
                // SO with no KS X 1001 designation: not a shift.
                out.push(REPLACEMENT);
                i += 1;
            }
            0x0F => {
                shifted = false;
                i += 1;
            }
            _ if shifted => match bytes.get(i + 1) {
                Some(&trail) if (0x21..=0x7E).contains(&b) && (0x21..=0x7E).contains(&trail) => {
                    let code = (u16::from(b + 0x80) << 8) | u16::from(trail + 0x80);
                    out.push(lookup(CP949, code).unwrap_or(REPLACEMENT));
                    i += 2;
                }
                _ => {
                    if b < 0x20 || b == 0x7F {
                        out.push(b as char);
                    } else {
                        out.push(REPLACEMENT);
                    }
                    i += 1;
                }
            },
            _ => {
                if b < 0x80 {
                    out.push(b as char);
                } else {
                    out.push(REPLACEMENT);
                }
                i += 1;
            }
        }
    }
    out
}

/// Which two-byte set is designated into a shift slot.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CnSet {
    Gb2312,
    CnsPlane(u8),
    /// Designation recognised (e.g. ISO-IR-165 `ESC $ ) E`)
    /// but no mapping table: pairs decode as U+FFFD so the
    /// state machine stays in sync instead of mangling bytes.
    Unsupported,
}

fn cn_lookup(set: CnSet, ku: u8, ten: u8) -> Option<char> {
    match set {
        CnSet::Gb2312 => {
            // GB2312-80 is the EUC-CN subset of the GBK table
            // (pair bytes +0x80), except two punctuation codes
            // where GBK follows GB18030 instead: pin the strict
            // GB2312 scalars for those.
            match (ku, ten) {
                (0x21, 0x24) => Some('\u{30fb}'),
                (0x21, 0x2a) => Some('\u{2015}'),
                _ => lookup(GBK, (u16::from(ku + 0x80) << 8) | u16::from(ten + 0x80)),
            }
        }
        CnSet::CnsPlane(plane) => {
            let table: &[u64] = match plane {
                1 => CNS11643_P1,
                2 => CNS11643_P2,
                3 => CNS11643_P3,
                4 => CNS11643_P4,
                5 => CNS11643_P5,
                6 => CNS11643_P6,
                _ => CNS11643_P7,
            };
            let key = u64::from((u16::from(ku) << 8) | u16::from(ten)) << 32;
            table
                .binary_search_by(|entry| (entry & 0xFFFF_FFFF_0000_0000).cmp(&key))
                .ok()
                .and_then(|idx| char::from_u32((table[idx] & 0xFFFF_FFFF) as u32))
        }
        CnSet::Unsupported => None,
    }
}

/// ISO-2022-CN decoding (RFC 1922), including the
/// ISO-2022-CN-EXT designations: `ESC $ ) A` designates
/// GB2312-80 and `ESC $ ) G` CNS 11643 plane 1 into G1
/// (invoked by SO 0x0E, released by SI 0x0F); `ESC $ * H`
/// designates CNS plane 2 into G2 (single-shift SS2,
/// `ESC N`); `ESC $ + I`..`ESC $ + M` designate CNS planes
/// 3-7 into G3 (single-shift SS3, `ESC O`). `ESC ( B` /
/// `ESC ( J` return G0 to ASCII. ISO-IR-165 (`ESC $ ) E`)
/// and other recognised-but-unmapped designations keep the
/// state machine in sync and decode pairs as U+FFFD.
/// Undesignated SO/SS2/SS3 and unknown escapes yield U+FFFD
/// and resync one byte later, as in the other decoders.
pub fn decode_iso2022_cn(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    let mut g1: Option<CnSet> = None;
    let mut g2: Option<CnSet> = None;
    let mut g3: Option<CnSet> = None;
    let mut shifted = false;
    let mut i = 0;
    // Decode one pair at `i` from `set`; returns bytes consumed.
    fn pair(bytes: &[u8], i: usize, set: CnSet, out: &mut String) -> usize {
        let b = bytes[i];
        match bytes.get(i + 1) {
            Some(&trail) if (0x21..=0x7E).contains(&b) && (0x21..=0x7E).contains(&trail) => {
                out.push(cn_lookup(set, b, trail).unwrap_or(REPLACEMENT));
                2
            }
            _ => {
                if b < 0x20 || b == 0x7F {
                    out.push(b as char);
                } else {
                    out.push(REPLACEMENT);
                }
                1
            }
        }
    }
    while i < bytes.len() {
        let b = bytes[i];
        match b {
            0x1B => {
                let rest = &bytes[i + 1..];
                if rest.starts_with(b"(B") || rest.starts_with(b"(J") {
                    shifted = false;
                    i += 3;
                } else if rest.starts_with(b"$)A") {
                    g1 = Some(CnSet::Gb2312);
                    i += 4;
                } else if rest.starts_with(b"$)G") {
                    g1 = Some(CnSet::CnsPlane(1));
                    i += 4;
                } else if rest.starts_with(b"$*H") {
                    g2 = Some(CnSet::CnsPlane(2));
                    i += 4;
                } else if rest.len() >= 3
                    && rest[0] == b'$'
                    && rest[1] == b'+'
                    && (b'I'..=b'M').contains(&rest[2])
                {
                    g3 = Some(CnSet::CnsPlane(rest[2] - b'I' + 3));
                    i += 4;
                } else if rest.len() >= 3
                    && rest[0] == b'$'
                    && matches!(rest[1], b')' | b'*' | b'+')
                    && (0x40..=0x7E).contains(&rest[2])
                {
                    // Recognised designation form, unmapped set
                    // (ISO-IR-165, CNS planes beyond 7, ...):
                    // record it so shifts stay in sync.
                    match rest[1] {
                        b')' => g1 = Some(CnSet::Unsupported),
                        b'*' => g2 = Some(CnSet::Unsupported),
                        _ => g3 = Some(CnSet::Unsupported),
                    }
                    i += 4;
                } else if rest.starts_with(b"N") || rest.starts_with(b"O") {
                    let set = if rest[0] == b'N' { g2 } else { g3 };
                    match set {
                        Some(set) if i + 2 < bytes.len() => {
                            i += 2 + pair(bytes, i + 2, set, &mut out);
                        }
                        _ => {
                            // Single-shift with nothing designated
                            // (or truncated): one replacement,
                            // following bytes stay visible.
                            out.push(REPLACEMENT);
                            i += 2;
                        }
                    }
                } else {
                    out.push(REPLACEMENT);
                    i += 1;
                }
            }
            0x0E if g1.is_some() => {
                shifted = true;
                i += 1;
            }
            0x0E => {
                out.push(REPLACEMENT);
                i += 1;
            }
            0x0F => {
                shifted = false;
                i += 1;
            }
            _ if shifted => {
                i += pair(bytes, i, g1.unwrap_or(CnSet::Unsupported), &mut out);
            }
            _ => {
                if b < 0x80 {
                    out.push(b as char);
                } else {
                    out.push(REPLACEMENT);
                }
                i += 1;
            }
        }
    }
    out
}

/// Charset labels this module decodes, after the caller's
/// normalisation (lowercase, `_` folded to `-`, language and
/// version suffixes stripped). Returns `None` for labels
/// owned elsewhere so the caller keeps its existing fallback.
pub fn decode_multi_byte(bytes: &[u8], normalized_label: &str) -> Option<String> {
    Some(match normalized_label {
        "shift-jis" | "sjis" | "windows-31j" | "cp932" | "ms932" | "x-sjis" | "csshiftjis"
        | "ms-kanji" | "shift-jisx0213" => decode_shift_jis(bytes),
        "euc-jp" | "x-euc-jp" | "cseucpkdfmtjapanese" => decode_euc_jp(bytes),
        "iso-2022-jp" | "csiso2022jp" | "iso-2022-jp-2" => decode_iso2022_jp(bytes),
        "gbk" | "gb2312" | "gb-2312" | "gb-2312-80" | "euc-cn" | "x-gbk" | "csgb2312"
        | "chinese" | "iso-ir-58" => decode_gbk(bytes),
        "gb18030" => decode_gb18030(bytes),
        "big5" | "big5-hkscs" | "cn-big5" | "csbig5" | "x-x-big5" => decode_big5(bytes),
        "euc-kr" | "windows-949" | "cp949" | "ks-c-5601-1987" | "ksc5601" | "ksc-5601"
        | "csksc56011987" | "korean" => decode_windows_949(bytes),
        "iso-2022-kr" | "csiso2022kr" => decode_iso2022_kr(bytes),
        "iso-2022-cn" | "csiso2022cn" | "iso-2022-cn-ext" | "csiso2022cnext" => {
            decode_iso2022_cn(bytes)
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shift_jis_words_and_extensions() {
        // こんにちは、世界 in Shift_JIS.
        assert_eq!(
            decode_shift_jis(&[
                0x82, 0xB1, 0x82, 0xF1, 0x82, 0xC9, 0x82, 0xBF, 0x82, 0xCD, 0x81, 0x41, 0x90, 0xA2,
                0x8A, 0x45
            ]),
            "こんにちは、世界"
        );
        // CP932 NEC special: 0x8740 is ①, absent from JIS X 0208.
        assert_eq!(decode_shift_jis(&[0x87, 0x40]), "①");
        // Halfwidth katakana and ASCII punctuation stay literal.
        assert_eq!(decode_shift_jis(&[0xB1, b'\\', b'~']), "ｱ\\~");
        assert_eq!(decode_shift_jis(&[0x80]), "\u{0080}");
    }

    #[test]
    fn euc_jp_and_iso2022_jp_agree() {
        // あいうえお in EUC-JP.
        assert_eq!(
            decode_euc_jp(&[0xA4, 0xA2, 0xA4, 0xA4, 0xA4, 0xA6, 0xA4, 0xA8, 0xA4, 0xAA]),
            "あいうえお"
        );
        // 0x8E halfwidth, 0x8F JIS X 0212 (0x8F 0xB0 0xA1 is a
        // 0212-only kanji; assert it decodes to one scalar and
        // is not the replacement character).
        assert_eq!(decode_euc_jp(&[0x8E, 0xB1]), "ｱ");
        let x0212 = decode_euc_jp(&[0x8F, 0xB0, 0xA1]);
        assert_eq!(x0212.chars().count(), 1);
        assert_ne!(x0212, "\u{fffd}");
        // ISO-2022-JP: ESC $ B ... ESC ( B, plus Romaji yen.
        assert_eq!(decode_iso2022_jp(b"\x1b$B$3$s$K$A$O\x1b(B!"), "こんにちは!");
        assert_eq!(decode_iso2022_jp(b"\x1b(J\\~\x1b(B\\~"), "¥‾\\~");
        // ESC ( I halfwidth katakana.
        assert_eq!(decode_iso2022_jp(b"\x1b(I1\x1b(B"), "ｱ");
        // ESC $ ( D JIS X 0212 agrees with the EUC-JP form.
        assert_eq!(decode_iso2022_jp(b"\x1b$(D0!\x1b(B"), x0212);
    }

    #[test]
    fn chinese_and_korean_words() {
        // 中文邮件 in GBK.
        assert_eq!(
            decode_gbk(&[0xD6, 0xD0, 0xCE, 0xC4, 0xD3, 0xCA, 0xBC, 0xFE]),
            "中文邮件"
        );
        // 繁體中文 in Big5.
        assert_eq!(
            decode_big5(&[0xC1, 0x63, 0xC5, 0xE9, 0xA4, 0xA4, 0xA4, 0xE5]),
            "繁體中文"
        );
        // Big5-HKSCS two-scalar sequence.
        assert_eq!(decode_big5(&[0x88, 0x62]), "\u{00ca}\u{0304}");
        // 한국어 in Windows-949/EUC-KR.
        assert_eq!(
            decode_windows_949(&[0xC7, 0xD1, 0xB1, 0xB9, 0xBE, 0xEE]),
            "한국어"
        );
        // ISO-2022-KR: designate, SO, pairs with stripped
        // high bits, SI.
        assert_eq!(decode_iso2022_kr(b"\x1b$)C\x0eGQ\x0f!"), "한!");
    }

    #[test]
    fn gb18030_four_byte_plane() {
        // U+0080, U+10000, U+10FFFF, and a BMP char only the
        // four-byte plane reaches in this form (U+FE10).
        assert_eq!(decode_gb18030(&[0x81, 0x30, 0x81, 0x30]), "\u{0080}");
        assert_eq!(decode_gb18030(&[0x90, 0x30, 0x81, 0x30]), "\u{10000}");
        assert_eq!(decode_gb18030(&[0xE3, 0x32, 0x9A, 0x35]), "\u{10ffff}");
        assert_eq!(decode_gb18030(&[0x84, 0x31, 0x82, 0x36]), "\u{fe10}");
        // Two-byte plane still decodes through the GBK table.
        assert_eq!(decode_gb18030(&[0xD6, 0xD0]), "中");
    }

    #[test]
    fn hostile_bytes_resync_not_swallow() {
        // Truncated lead at end: one replacement, prior text kept.
        assert_eq!(decode_shift_jis(&[b'a', 0x82]), "a\u{fffd}");
        // Lead + ASCII trail: lead replaced, ASCII reprocessed.
        assert_eq!(decode_shift_jis(&[0x82, b' ']), "\u{fffd} ");
        assert_eq!(decode_gbk(&[0xD6, b' ', 0xD6, 0xD0]), "\u{fffd} 中");
        assert_eq!(decode_big5(&[0xFF, 0x80, b'x']), "\u{fffd}\u{fffd}x");
        assert_eq!(decode_windows_949(&[0x81]), "\u{fffd}");
        // EUC-JP stray bytes.
        assert_eq!(decode_euc_jp(&[0xFF, 0x8E, b'a']), "\u{fffd}\u{fffd}a");
        // GB18030 malformed four-byte tail resyncs per byte:
        // 0x81 replaced, then "0" ASCII, then 0x81 0x30 is a
        // fresh truncated four-byte candidate at end.
        assert_eq!(decode_gb18030(&[0x81, b'0', 0x81]), "\u{fffd}0\u{fffd}");
        // ISO-2022-JP: unknown escape, then ESC inside a pair
        // state must start the next sequence, not be eaten.
        assert_eq!(decode_iso2022_jp(b"\x1b(Xa"), "\u{fffd}a");
        assert_eq!(decode_iso2022_jp(b"\x1b$B$\"\x1b(Bok"), "あok");
        assert_eq!(decode_iso2022_jp(b"\x1b$B$\x1b(Bx"), "\u{fffd}x");
        // ISO-2022-KR without designation: SO is not a shift.
        assert_eq!(decode_iso2022_kr(b"\x0eGQ"), "\u{fffd}GQ");
        // Empty input is empty everywhere.
        for label in [
            "shift-jis",
            "euc-jp",
            "iso-2022-jp",
            "gbk",
            "gb18030",
            "big5",
            "euc-kr",
            "iso-2022-kr",
        ] {
            assert_eq!(decode_multi_byte(b"", label).as_deref(), Some(""));
        }
        assert_eq!(decode_multi_byte(b"x", "utf-8"), None);
    }

    #[test]
    fn wired_into_decode_charset_and_encoded_words() {
        // Label spellings as they arrive in real headers.
        assert_eq!(crate::decode_charset(&[0x82, 0xA0], "Shift_JIS"), "あ");
        assert_eq!(
            crate::decode_charset(&[0x82, 0xA0], "\"windows-31j\""),
            "あ"
        );
        assert_eq!(crate::decode_charset(&[0xD6, 0xD0], "gb2312"), "中");
        assert_eq!(crate::decode_charset(&[0xC7, 0xD1], "KS_C_5601-1987"), "한");
        assert_eq!(
            crate::decode_charset(b"\x1b$B$\"\x1b(B", "ISO-2022-JP*ja"),
            "あ"
        );
        // RFC 2047 encoded-word subjects in multi-byte charsets.
        assert_eq!(
            crate::decode_header_value("=?Shift_JIS?B?grGC8YLJgr+CzQ==?="),
            "こんにちは"
        );
        assert_eq!(crate::decode_header_value("=?GBK?B?1tDOxA==?="), "中文");
    }

    #[test]
    fn iso2022_cn_gb2312_and_cns_plane1() {
        // 简体中文, GB2312 designated into G1, SO/SI shifts.
        assert_eq!(decode_iso2022_cn(b"\x1b$)A\x0e<rLeVPND\x0f"), "简体中文");
        // 繁體中文: GB2312 segment, then CNS plane 1 redesignated
        // mid-shift (designation does not reset the SO state).
        assert_eq!(
            decode_iso2022_cn(b"\x1b$)A\x0e71\x1b$)G|UDcEF\x0f"),
            "繁體中文"
        );
        // ASCII around a shifted segment, ESC ( B return.
        assert_eq!(
            decode_iso2022_cn(b"\x1b$)A\x0eVPND\x0f test 123\x1b(B!"),
            "中文 test 123!"
        );
        // Strict GB2312 punctuation where GBK diverges.
        assert_eq!(decode_iso2022_cn(b"\x1b$)A\x0e!$!*\x0f"), "・―");
    }

    #[test]
    fn iso2022_cn_single_shifts_and_ext_planes() {
        // CNS plane 2 via ESC $ * H + SS2 (ESC N).
        assert_eq!(decode_iso2022_cn(b"\x1b$*H\x1bN\"#"), "卍");
        // CNS plane 3 via ESC $ + I + SS3 (ESC O).
        assert_eq!(decode_iso2022_cn(b"\x1b$+I\x1bO\"#"), "匃");
        // CNS plane 7 reaches astral scalars.
        assert_eq!(decode_iso2022_cn(b"\x1b$+M\x1bO\"#"), "\u{21882}");
        // Single-shift does not disturb the G1 shift state.
        assert_eq!(
            decode_iso2022_cn(b"\x1b$)A\x1b$*H\x0eVP\x1bN\"#ND\x0f"),
            "中卍文"
        );
    }

    #[test]
    fn iso2022_cn_hostile_and_unsupported() {
        // Undesignated SO / SS2 are not shifts.
        assert_eq!(decode_iso2022_cn(b"\x0eVP"), "\u{fffd}VP");
        assert_eq!(decode_iso2022_cn(b"\x1bN\"#"), "\u{fffd}\"#");
        // ISO-IR-165 designation recognised, pairs unmapped but
        // consumed in sync; following ASCII intact.
        assert_eq!(decode_iso2022_cn(b"\x1b$)E\x0e\"#\x0fok"), "\u{fffd}ok");
        // Unknown escape resyncs one byte; truncated pair and
        // invalid trail yield one replacement each.
        assert_eq!(decode_iso2022_cn(b"\x1bXa"), "\u{fffd}Xa");
        assert_eq!(decode_iso2022_cn(b"\x1b$)A\x0eV"), "\u{fffd}");
        assert_eq!(
            decode_iso2022_cn(b"\x1b$)A\x0eV\x01P\x0f"),
            "\u{fffd}\u{1}\u{fffd}"
        );
        // High bytes outside a shift are replacements.
        assert_eq!(decode_iso2022_cn(&[0xD6, 0xD0]), "\u{fffd}\u{fffd}");
        // Labels wired through decode_charset.
        assert_eq!(
            crate::decode_charset(b"\x1b$)A\x0eVPND\x0f", "ISO-2022-CN"),
            "中文"
        );
        assert_eq!(
            crate::decode_charset(b"\x1b$*H\x1bN\"#", "iso-2022-cn-ext"),
            "卍"
        );
    }

    #[test]
    fn tables_are_sorted_and_in_range() {
        for table in [JIS_X0208, JIS_X0212, CP932_EXTRA, GBK, CP949] {
            assert!(table.windows(2).all(|w| w[0] >> 16 < w[1] >> 16));
            assert!(table.iter().all(|e| char::from_u32(e & 0xFFFF).is_some()));
        }
        assert!(BIG5.windows(2).all(|w| w[0] >> 32 < w[1] >> 32));
        assert!(BIG5
            .iter()
            .all(|e| char::from_u32((e & 0xFFFF_FFFF) as u32).is_some()));
        for table in [
            CNS11643_P1,
            CNS11643_P2,
            CNS11643_P3,
            CNS11643_P4,
            CNS11643_P5,
            CNS11643_P6,
            CNS11643_P7,
        ] {
            assert!(table.windows(2).all(|w| w[0] >> 32 < w[1] >> 32));
            assert!(table
                .iter()
                .all(|e| char::from_u32((e & 0xFFFF_FFFF) as u32).is_some()));
        }
        // HKSCS astral-plane scalar survives the u64 packing.
        assert_eq!(decode_big5(&[0x87, 0x45]), "\u{27267}");
        assert!(GB18030_RANGES.windows(2).all(|w| w[0].1 < w[1].0));
        assert!(GB18030_RANGES.iter().all(|&(s, e, _)| s <= e));
    }
}
