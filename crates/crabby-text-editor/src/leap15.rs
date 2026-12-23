//! Leap-15 depth: six subsystems earlier leaps did not grow.
//!
//! The crate already had grapheme stepping (`grapheme.rs`), spell
//! suggestions by linear scan (`spell.rs`, `phonetic.rs`), Myers /
//! patience / histogram diffs, readability (`analysis.rs`) and a
//! Unicode *safety* audit (`unicode_audit.rs`). What it did not
//! have, and what this module adds as pure logic:
//!
//! 1. **Unicode normalization** — NFC / NFD / NFKC / NFKD over a
//!    bounded decomposition table (Latin-1, Latin Extended-A,
//!    common Latin Extended Additional, Greek and Cyrillic
//!    precomposed letters, canonical singletons) plus the full
//!    algorithmic Hangul decomposition/composition, canonical
//!    ordering by combining class, and a compatibility table
//!    (ligatures, fullwidth forms, circled digits, fractions,
//!    Roman numerals). Honest scope: characters outside the table
//!    are treated as already-normalized starters, so e.g. a
//!    precomposed Vietnamese syllable outside the table will not
//!    decompose. Nothing here claims full UCD coverage.
//! 2. **UAX #29 word segmentation** — word boundaries (WB rules)
//!    over a bounded class table, complementing the grapheme
//!    stepping in `grapheme.rs`: `don't`, `3.14`, `a.b`,
//!    Katakana runs, Hebrew quotes, regional-indicator pairs and
//!    ZWJ emoji sequences segment the way double-click and
//!    Ctrl+Arrow expect.
//! 3. **Display-width layout** — `column.rs` already measures
//!    a char for block selection with a basic wide table; this
//!    adds what it does not have: the East Asian Ambiguous
//!    policy, a fuller emoji/zero-width table, and width-aware
//!    truncate / pad / column alignment / audit that never
//!    split a grapheme cluster.
//! 4. **Aho-Corasick multi-pattern search** — find every
//!    occurrence (including overlaps) of up to 1,024 patterns in
//!    one linear pass, with ASCII case-insensitive and whole-word
//!    options and a leftmost-longest replace plan. Single-pattern
//!    and regex search already existed; many-pattern did not.
//! 5. **Wire codecs** — RFC 3492 punycode encode/decode with
//!    checked arithmetic, IDNA label/domain encode-decode-lite
//!    (`xn--`), percent-encoding, base64 (standard + URL-safe)
//!    and hex, all strict about malformed input.
//! 6. **Spell indexes** — a BK-tree (metric tree over Levenshtein
//!    distance, reusing `phonetic::edit_distance`) and a
//!    SymSpell-style deletion-variant index, so suggestion lookup
//!    stops being a linear dictionary scan. Both report how many
//!    nodes/entries they actually visited.
//!
//! Hostile-input rules, matching the rest of the crate: every
//! scan, table, pattern set and result list is capped; offsets
//! that land inside a scalar are snapped to a char boundary;
//! arithmetic that hostile input can inflate (punycode bias
//! adaptation, width sums, match counts) is checked or
//! saturating; and no input — huge, multibyte, `i64::MIN`
//! deltas, lone combining marks, truncated base64 — can panic.

use std::collections::{HashMap, HashSet, VecDeque};

/// Cap on chars processed by one normalization / segmentation /
/// width call. Beyond it, transforms return the input unchanged
/// and reports set `truncated`.
pub const MAX_LEAP15_CHARS: usize = 1_000_000;
/// Cap on segments stored by one word-segmentation report.
pub const MAX_WORD_SEGMENTS: usize = 100_000;
/// Cap on patterns in one Aho-Corasick automaton.
pub const MAX_AC_PATTERNS: usize = 1_024;
/// Cap on total pattern bytes in one Aho-Corasick automaton.
pub const MAX_AC_PATTERN_BYTES: usize = 64 * 1024;
/// Cap on matches stored by one Aho-Corasick search (the total
/// count stays exact).
pub const MAX_AC_MATCHES: usize = 100_000;
/// Cap on bytes fed to one codec call.
pub const MAX_CODEC_BYTES: usize = 1024 * 1024;
/// Cap on words in one spell index.
pub const MAX_INDEX_WORDS: usize = 200_000;
/// Cap on word length (chars) in the spell indexes. Kept below
/// `phonetic::MAX_WORD_CHARS` so `edit_distance` never truncates
/// and stays a true metric, which the BK-tree pruning relies on.
pub const MAX_INDEX_WORD_CHARS: usize = 32;
/// Cap on hits stored by one spell-index search.
pub const MAX_INDEX_HITS: usize = 1_000;
/// Cap on total (variant -> word) entries in one
/// [`DeleteIndex`]: the per-word variant cap times the word
/// cap was an unbounded product (200k 32-char words at depth
/// 3 would store ~800M entries).
pub const MAX_INDEX_ENTRIES: usize = 1_000_000;
/// Cap on bytes one [`AhoCorasick::replace_all`] may emit:
/// match count times replacement length was unbounded.
pub const MAX_AC_REPLACE_BYTES: usize = 16 * 1024 * 1024;
/// Cap on total bytes [`align_columns_width`] may emit by
/// padding; column widths are scaled down past it.
pub const MAX_ALIGN_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

fn snap_down(text: &str, mut offset: usize) -> usize {
    offset = offset.min(text.len());
    while offset > 0 && !text.is_char_boundary(offset) {
        offset -= 1;
    }
    offset
}

fn snap_up(text: &str, mut offset: usize) -> usize {
    offset = offset.min(text.len());
    while offset < text.len() && !text.is_char_boundary(offset) {
        offset += 1;
    }
    offset
}

// =====================================================================
// 1. Unicode normalization (bounded tables + algorithmic Hangul)
// =====================================================================

/// Which normalization form to produce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NormForm {
    Nfc,
    Nfd,
    Nfkc,
    Nfkd,
}

impl NormForm {
    pub fn name(self) -> &'static str {
        match self {
            NormForm::Nfc => "NFC",
            NormForm::Nfd => "NFD",
            NormForm::Nfkc => "NFKC",
            NormForm::Nfkd => "NFKD",
        }
    }
    fn compat(self) -> bool {
        matches!(self, NormForm::Nfkc | NormForm::Nfkd)
    }
    fn compose(self) -> bool {
        matches!(self, NormForm::Nfc | NormForm::Nfkc)
    }
}

/// Canonical combining class, bounded table: the Combining
/// Diacritical Marks block in detail, plus the other combining
/// blocks an editor realistically meets. Anything else is a
/// starter (class 0). Values follow the UCD for the ranges
/// listed; exotic blocks are approximated as 230 (above) and
/// documented as such in the module header.
pub fn combining_class(c: char) -> u8 {
    let cp = c as u32;
    match cp {
        0x0300..=0x0314 => 230,
        0x0315 => 232,
        0x0316..=0x0319 => 220,
        0x031A => 232,
        0x031B => 216,
        0x031C..=0x0320 => 220,
        0x0321..=0x0322 => 202,
        0x0323..=0x0326 => 220,
        0x0327..=0x0328 => 202,
        0x0329..=0x0333 => 220,
        0x0334..=0x0338 => 1,
        0x0339..=0x033C => 220,
        0x033D..=0x0344 => 230,
        0x0345 => 240,
        0x0346..=0x034A => 230,
        0x034B..=0x034C => 230,
        0x034D..=0x034E => 220,
        0x034F => 0, // combining grapheme joiner
        0x0350..=0x0357 => 230,
        0x0358 => 232,
        0x0359..=0x035A => 220,
        0x035B => 230,
        0x035C..=0x0362 => 233,
        0x0363..=0x036F => 230,
        0x0483..=0x0487 => 230,
        0x0488..=0x0489 => 220,
        0x0591..=0x05BD => 230,
        0x05BF => 230,
        0x05C1..=0x05C2 => 230,
        0x05C4..=0x05C7 => 230,
        0x0610..=0x061A => 230,
        0x064B..=0x065F => 230,
        0x0670 => 230,
        0x06D6..=0x06DC => 230,
        0x0E31 => 230,
        0x0E34..=0x0E3A => 230,
        0x0E47..=0x0E4E => 230,
        0x1AB0..=0x1ABE => 230,
        0x1B00..=0x1B03 => 230,
        0x1DC0..=0x1DFF => 230,
        0x20D0..=0x20F0 => 230,
        0x3099..=0x309A => 8,
        0xFE00..=0xFE0F => 0, // variation selectors are starters for ordering
        0xFE20..=0xFE2F => 230,
        _ => 0,
    }
}

/// Hangul syllable decomposition constants (UAX: SBase etc.).
const HANGUL_SBASE: u32 = 0xAC00;
const HANGUL_LBASE: u32 = 0x1100;
const HANGUL_VBASE: u32 = 0x1161;
const HANGUL_TBASE: u32 = 0x11A7;
const HANGUL_LCOUNT: u32 = 19;
const HANGUL_VCOUNT: u32 = 21;
const HANGUL_TCOUNT: u32 = 28;
const HANGUL_NCOUNT: u32 = HANGUL_VCOUNT * HANGUL_TCOUNT;
const HANGUL_SCOUNT: u32 = HANGUL_LCOUNT * HANGUL_NCOUNT;

fn is_hangul_syllable(c: char) -> bool {
    (HANGUL_SBASE..HANGUL_SBASE + HANGUL_SCOUNT).contains(&(c as u32))
}

/// Canonical decomposition of one char from the bounded table,
/// or `None` when the char is a starter in this table. Hangul
/// is handled by the caller (algorithmic).
fn canonical_decomp(c: char) -> Option<&'static str> {
    Some(match c {
        // Latin-1 letters.
        '\u{00C0}' => "A\u{0300}",
        '\u{00C1}' => "A\u{0301}",
        '\u{00C2}' => "A\u{0302}",
        '\u{00C3}' => "A\u{0303}",
        '\u{00C4}' => "A\u{0308}",
        '\u{00C5}' => "A\u{030A}",
        '\u{00C7}' => "C\u{0327}",
        '\u{00C8}' => "E\u{0300}",
        '\u{00C9}' => "E\u{0301}",
        '\u{00CA}' => "E\u{0302}",
        '\u{00CB}' => "E\u{0308}",
        '\u{00CC}' => "I\u{0300}",
        '\u{00CD}' => "I\u{0301}",
        '\u{00CE}' => "I\u{0302}",
        '\u{00CF}' => "I\u{0308}",
        '\u{00D1}' => "N\u{0303}",
        '\u{00D2}' => "O\u{0300}",
        '\u{00D3}' => "O\u{0301}",
        '\u{00D4}' => "O\u{0302}",
        '\u{00D5}' => "O\u{0303}",
        '\u{00D6}' => "O\u{0308}",
        '\u{00D9}' => "U\u{0300}",
        '\u{00DA}' => "U\u{0301}",
        '\u{00DB}' => "U\u{0302}",
        '\u{00DC}' => "U\u{0308}",
        '\u{00DD}' => "Y\u{0301}",
        '\u{00E0}' => "a\u{0300}",
        '\u{00E1}' => "a\u{0301}",
        '\u{00E2}' => "a\u{0302}",
        '\u{00E3}' => "a\u{0303}",
        '\u{00E4}' => "a\u{0308}",
        '\u{00E5}' => "a\u{030A}",
        '\u{00E7}' => "c\u{0327}",
        '\u{00E8}' => "e\u{0300}",
        '\u{00E9}' => "e\u{0301}",
        '\u{00EA}' => "e\u{0302}",
        '\u{00EB}' => "e\u{0308}",
        '\u{00EC}' => "i\u{0300}",
        '\u{00ED}' => "i\u{0301}",
        '\u{00EE}' => "i\u{0302}",
        '\u{00EF}' => "i\u{0308}",
        '\u{00F1}' => "n\u{0303}",
        '\u{00F2}' => "o\u{0300}",
        '\u{00F3}' => "o\u{0301}",
        '\u{00F4}' => "o\u{0302}",
        '\u{00F5}' => "o\u{0303}",
        '\u{00F6}' => "o\u{0308}",
        '\u{00F9}' => "u\u{0300}",
        '\u{00FA}' => "u\u{0301}",
        '\u{00FB}' => "u\u{0302}",
        '\u{00FC}' => "u\u{0308}",
        '\u{00FD}' => "y\u{0301}",
        '\u{00FF}' => "y\u{0308}",
        // Latin Extended-A.
        '\u{0100}' => "A\u{0304}",
        '\u{0101}' => "a\u{0304}",
        '\u{0102}' => "A\u{0306}",
        '\u{0103}' => "a\u{0306}",
        '\u{0104}' => "A\u{0328}",
        '\u{0105}' => "a\u{0328}",
        '\u{0106}' => "C\u{0301}",
        '\u{0107}' => "c\u{0301}",
        '\u{0108}' => "C\u{0302}",
        '\u{0109}' => "c\u{0302}",
        '\u{010A}' => "C\u{0307}",
        '\u{010B}' => "c\u{0307}",
        '\u{010C}' => "C\u{030C}",
        '\u{010D}' => "c\u{030C}",
        '\u{010E}' => "D\u{030C}",
        '\u{010F}' => "d\u{030C}",
        '\u{0112}' => "E\u{0304}",
        '\u{0113}' => "e\u{0304}",
        '\u{0114}' => "E\u{0306}",
        '\u{0115}' => "e\u{0306}",
        '\u{0116}' => "E\u{0307}",
        '\u{0117}' => "e\u{0307}",
        '\u{0118}' => "E\u{0328}",
        '\u{0119}' => "e\u{0328}",
        '\u{011A}' => "E\u{030C}",
        '\u{011B}' => "e\u{030C}",
        '\u{011C}' => "G\u{0302}",
        '\u{011D}' => "g\u{0302}",
        '\u{011E}' => "G\u{0306}",
        '\u{011F}' => "g\u{0306}",
        '\u{0120}' => "G\u{0307}",
        '\u{0121}' => "g\u{0307}",
        '\u{0122}' => "G\u{0327}",
        '\u{0123}' => "g\u{0327}",
        '\u{0124}' => "H\u{0302}",
        '\u{0125}' => "h\u{0302}",
        '\u{0128}' => "I\u{0303}",
        '\u{0129}' => "i\u{0303}",
        '\u{012A}' => "I\u{0304}",
        '\u{012B}' => "i\u{0304}",
        '\u{012C}' => "I\u{0306}",
        '\u{012D}' => "i\u{0306}",
        '\u{012E}' => "I\u{0328}",
        '\u{012F}' => "i\u{0328}",
        '\u{0130}' => "I\u{0307}",
        '\u{0134}' => "J\u{0302}",
        '\u{0135}' => "j\u{0302}",
        '\u{0136}' => "K\u{0327}",
        '\u{0137}' => "k\u{0327}",
        '\u{0139}' => "L\u{0301}",
        '\u{013A}' => "l\u{0301}",
        '\u{013B}' => "L\u{0327}",
        '\u{013C}' => "l\u{0327}",
        '\u{013D}' => "L\u{030C}",
        '\u{013E}' => "l\u{030C}",
        '\u{0143}' => "N\u{0301}",
        '\u{0144}' => "n\u{0301}",
        '\u{0145}' => "N\u{0327}",
        '\u{0146}' => "n\u{0327}",
        '\u{0147}' => "N\u{030C}",
        '\u{0148}' => "n\u{030C}",
        '\u{014C}' => "O\u{0304}",
        '\u{014D}' => "o\u{0304}",
        '\u{014E}' => "O\u{0306}",
        '\u{014F}' => "o\u{0306}",
        '\u{0150}' => "O\u{030B}",
        '\u{0151}' => "o\u{030B}",
        '\u{0154}' => "R\u{0301}",
        '\u{0155}' => "r\u{0301}",
        '\u{0156}' => "R\u{0327}",
        '\u{0157}' => "r\u{0327}",
        '\u{0158}' => "R\u{030C}",
        '\u{0159}' => "r\u{030C}",
        '\u{015A}' => "S\u{0301}",
        '\u{015B}' => "s\u{0301}",
        '\u{015C}' => "S\u{0302}",
        '\u{015D}' => "s\u{0302}",
        '\u{015E}' => "S\u{0327}",
        '\u{015F}' => "s\u{0327}",
        '\u{0160}' => "S\u{030C}",
        '\u{0161}' => "s\u{030C}",
        '\u{0162}' => "T\u{0327}",
        '\u{0163}' => "t\u{0327}",
        '\u{0164}' => "T\u{030C}",
        '\u{0165}' => "t\u{030C}",
        '\u{0168}' => "U\u{0303}",
        '\u{0169}' => "u\u{0303}",
        '\u{016A}' => "U\u{0304}",
        '\u{016B}' => "u\u{0304}",
        '\u{016C}' => "U\u{0306}",
        '\u{016D}' => "u\u{0306}",
        '\u{016E}' => "U\u{030A}",
        '\u{016F}' => "u\u{030A}",
        '\u{0170}' => "U\u{030B}",
        '\u{0171}' => "u\u{030B}",
        '\u{0172}' => "U\u{0328}",
        '\u{0173}' => "u\u{0328}",
        '\u{0174}' => "W\u{0302}",
        '\u{0175}' => "w\u{0302}",
        '\u{0176}' => "Y\u{0302}",
        '\u{0177}' => "y\u{0302}",
        '\u{0178}' => "Y\u{0308}",
        '\u{0179}' => "Z\u{0301}",
        '\u{017A}' => "z\u{0301}",
        '\u{017B}' => "Z\u{0307}",
        '\u{017C}' => "z\u{0307}",
        '\u{017D}' => "Z\u{030C}",
        '\u{017E}' => "z\u{030C}",
        '\u{01CD}' => "A\u{030C}",
        '\u{01CE}' => "a\u{030C}",
        '\u{01CF}' => "I\u{030C}",
        '\u{01D0}' => "i\u{030C}",
        '\u{01D1}' => "O\u{030C}",
        '\u{01D2}' => "o\u{030C}",
        '\u{01D3}' => "U\u{030C}",
        '\u{01D4}' => "u\u{030C}",
        '\u{01D5}' => "\u{00DC}\u{0304}",
        '\u{01D6}' => "\u{00FC}\u{0304}",
        '\u{01D7}' => "\u{00DC}\u{0301}",
        '\u{01D8}' => "\u{00FC}\u{0301}",
        '\u{01D9}' => "\u{00DC}\u{030C}",
        '\u{01DA}' => "\u{00FC}\u{030C}",
        '\u{01DB}' => "\u{00DC}\u{0300}",
        '\u{01DC}' => "\u{00FC}\u{0300}",
        '\u{01DE}' => "A\u{0308}\u{0304}",
        '\u{01DF}' => "a\u{0308}\u{0304}",
        '\u{01E0}' => "A\u{0307}\u{0304}",
        '\u{01E1}' => "a\u{0307}\u{0304}",
        '\u{01E6}' => "G\u{030C}",
        '\u{01E7}' => "g\u{030C}",
        '\u{01E8}' => "K\u{030C}",
        '\u{01E9}' => "k\u{030C}",
        '\u{01EA}' => "O\u{0328}",
        '\u{01EB}' => "o\u{0328}",
        '\u{01EC}' => "O\u{0328}\u{0304}",
        '\u{01ED}' => "o\u{0328}\u{0304}",
        '\u{01F0}' => "J\u{030C}",
        '\u{01F1}' => "D\u{017D}",
        '\u{01F4}' => "G\u{0301}",
        '\u{01F5}' => "g\u{0301}",
        '\u{01F8}' => "N\u{0300}",
        '\u{01F9}' => "n\u{0300}",
        '\u{01FA}' => "A\u{030A}\u{0301}",
        '\u{01FB}' => "a\u{030A}\u{0301}",
        '\u{01FC}' => "\u{00C6}\u{0301}",
        '\u{01FD}' => "\u{00E6}\u{0301}",
        '\u{01FE}' => "\u{00D8}\u{0301}",
        '\u{01FF}' => "\u{00F8}\u{0301}",
        '\u{0200}' => "A\u{030F}",
        '\u{0201}' => "a\u{030F}",
        '\u{0202}' => "A\u{0311}",
        '\u{0203}' => "a\u{0311}",
        '\u{0204}' => "E\u{030F}",
        '\u{0205}' => "e\u{030F}",
        '\u{0206}' => "E\u{0311}",
        '\u{0207}' => "e\u{0311}",
        '\u{0208}' => "I\u{030F}",
        '\u{0209}' => "i\u{030F}",
        '\u{020A}' => "I\u{0311}",
        '\u{020B}' => "i\u{0311}",
        '\u{020C}' => "O\u{030F}",
        '\u{020D}' => "o\u{030F}",
        '\u{020E}' => "O\u{0311}",
        '\u{020F}' => "o\u{0311}",
        '\u{0210}' => "R\u{030F}",
        '\u{0211}' => "r\u{030F}",
        '\u{0212}' => "R\u{0311}",
        '\u{0213}' => "r\u{0311}",
        '\u{0214}' => "U\u{030F}",
        '\u{0215}' => "u\u{030F}",
        '\u{0216}' => "U\u{0311}",
        '\u{0217}' => "u\u{0311}",
        '\u{0218}' => "S\u{0326}",
        '\u{0219}' => "s\u{0326}",
        '\u{021A}' => "T\u{0326}",
        '\u{021B}' => "t\u{0326}",
        '\u{021E}' => "H\u{030C}",
        '\u{021F}' => "h\u{030C}",
        '\u{0226}' => "A\u{0307}",
        '\u{0227}' => "a\u{0307}",
        '\u{0228}' => "E\u{0327}",
        '\u{0229}' => "e\u{0327}",
        '\u{022A}' => "O\u{0308}\u{0304}",
        '\u{022B}' => "o\u{0308}\u{0304}",
        '\u{022C}' => "O\u{0303}\u{0304}",
        '\u{022D}' => "o\u{0303}\u{0304}",
        '\u{022E}' => "O\u{0307}",
        '\u{022F}' => "o\u{0307}",
        '\u{0230}' => "O\u{0307}\u{0304}",
        '\u{0231}' => "o\u{0307}\u{0304}",
        '\u{0232}' => "Y\u{0304}",
        '\u{0233}' => "y\u{0304}",
        '\u{01C4}' => "D\u{017D}",
        '\u{01C5}' => "D\u{017E}",
        '\u{01C6}' => "d\u{017E}",
        '\u{01C7}' => "LJ",
        '\u{01C8}' => "Lj",
        '\u{01C9}' => "lj",
        '\u{01CA}' => "NJ",
        '\u{01CB}' => "Nj",
        '\u{01CC}' => "nj",
        // Greek precomposed.
        '\u{0386}' => "\u{0391}\u{0301}",
        '\u{0388}' => "\u{0395}\u{0301}",
        '\u{0389}' => "\u{0397}\u{0301}",
        '\u{038A}' => "\u{0399}\u{0301}",
        '\u{038C}' => "\u{039F}\u{0301}",
        '\u{038E}' => "\u{03A5}\u{0301}",
        '\u{038F}' => "\u{03A9}\u{0301}",
        '\u{0390}' => "\u{03B9}\u{0308}\u{0301}",
        '\u{03AA}' => "\u{0399}\u{0308}",
        '\u{03AB}' => "\u{03A5}\u{0308}",
        '\u{03AC}' => "\u{03B1}\u{0301}",
        '\u{03AD}' => "\u{03B5}\u{0301}",
        '\u{03AE}' => "\u{03B7}\u{0301}",
        '\u{03AF}' => "\u{03B9}\u{0301}",
        '\u{03B0}' => "\u{03C5}\u{0308}\u{0301}",
        '\u{03CA}' => "\u{03B9}\u{0308}",
        '\u{03CB}' => "\u{03C5}\u{0308}",
        '\u{03CC}' => "\u{03BF}\u{0301}",
        '\u{03CD}' => "\u{03C5}\u{0301}",
        '\u{03CE}' => "\u{03C9}\u{0301}",
        // Cyrillic precomposed.
        '\u{0400}' => "\u{0415}\u{0300}",
        '\u{0401}' => "\u{0415}\u{0308}",
        '\u{0403}' => "\u{0413}\u{0301}",
        '\u{0407}' => "\u{0406}\u{0308}",
        '\u{040C}' => "\u{041A}\u{0301}",
        '\u{040D}' => "\u{0418}\u{0300}",
        '\u{040E}' => "\u{0423}\u{0306}",
        '\u{0419}' => "\u{0418}\u{0306}",
        '\u{0439}' => "\u{0438}\u{0306}",
        '\u{0450}' => "\u{0435}\u{0300}",
        '\u{0451}' => "\u{0435}\u{0308}",
        '\u{0453}' => "\u{0433}\u{0301}",
        '\u{0457}' => "\u{0456}\u{0308}",
        '\u{045C}' => "\u{043A}\u{0301}",
        '\u{045D}' => "\u{0438}\u{0300}",
        '\u{045E}' => "\u{0443}\u{0306}",
        // Canonical singletons / excluded-from-composition forms.
        '\u{0340}' => "\u{0300}",
        '\u{0341}' => "\u{0301}",
        '\u{0343}' => "\u{0313}",
        '\u{0344}' => "\u{0308}\u{0301}",
        '\u{2126}' => "\u{03A9}",
        '\u{212B}' => "\u{00C5}",
        // Latin Extended Additional (common, verified pairs).
        '\u{1E00}' => "A\u{0325}",
        '\u{1E01}' => "a\u{0325}",
        '\u{1E02}' => "B\u{0307}",
        '\u{1E03}' => "b\u{0307}",
        '\u{1E04}' => "B\u{0323}",
        '\u{1E05}' => "b\u{0323}",
        '\u{1E06}' => "B\u{0331}",
        '\u{1E07}' => "b\u{0331}",
        '\u{1E08}' => "C\u{0327}\u{0301}",
        '\u{1E09}' => "c\u{0327}\u{0301}",
        '\u{1E0A}' => "D\u{0307}",
        '\u{1E0B}' => "d\u{0307}",
        '\u{1E0C}' => "D\u{0323}",
        '\u{1E0D}' => "d\u{0323}",
        '\u{1E0E}' => "D\u{0331}",
        '\u{1E0F}' => "d\u{0331}",
        '\u{1E10}' => "D\u{0327}",
        '\u{1E11}' => "d\u{0327}",
        '\u{1E12}' => "D\u{032D}",
        '\u{1E13}' => "d\u{032D}",
        '\u{1E14}' => "E\u{0304}\u{0300}",
        '\u{1E15}' => "e\u{0304}\u{0300}",
        '\u{1E16}' => "E\u{0304}\u{0301}",
        '\u{1E17}' => "e\u{0304}\u{0301}",
        '\u{1E18}' => "E\u{032D}",
        '\u{1E19}' => "e\u{032D}",
        '\u{1E1A}' => "E\u{0330}",
        '\u{1E1B}' => "e\u{0330}",
        '\u{1E1C}' => "E\u{0327}\u{0306}",
        '\u{1E1D}' => "e\u{0327}\u{0306}",
        '\u{1E1E}' => "F\u{0307}",
        '\u{1E1F}' => "f\u{0307}",
        '\u{1E20}' => "G\u{0304}",
        '\u{1E21}' => "g\u{0304}",
        '\u{1E22}' => "H\u{0307}",
        '\u{1E23}' => "h\u{0307}",
        '\u{1E24}' => "H\u{0323}",
        '\u{1E25}' => "h\u{0323}",
        '\u{1E26}' => "H\u{0308}",
        '\u{1E27}' => "h\u{0308}",
        '\u{1E28}' => "H\u{0327}",
        '\u{1E29}' => "h\u{0327}",
        '\u{1E2A}' => "H\u{032E}",
        '\u{1E2B}' => "h\u{032E}",
        '\u{1E2C}' => "I\u{0330}",
        '\u{1E2D}' => "i\u{0330}",
        '\u{1E2E}' => "I\u{0308}\u{0301}",
        '\u{1E2F}' => "i\u{0308}\u{0301}",
        '\u{1E30}' => "K\u{0301}",
        '\u{1E31}' => "k\u{0301}",
        '\u{1E32}' => "K\u{0323}",
        '\u{1E33}' => "k\u{0323}",
        '\u{1E34}' => "K\u{0331}",
        '\u{1E35}' => "k\u{0331}",
        '\u{1E36}' => "L\u{0323}",
        '\u{1E37}' => "l\u{0323}",
        '\u{1E38}' => "L\u{0323}\u{0304}",
        '\u{1E39}' => "l\u{0323}\u{0304}",
        '\u{1E3A}' => "L\u{0331}",
        '\u{1E3B}' => "l\u{0331}",
        '\u{1E3C}' => "L\u{032D}",
        '\u{1E3D}' => "l\u{032D}",
        '\u{1E3E}' => "M\u{0301}",
        '\u{1E3F}' => "m\u{0301}",
        '\u{1E40}' => "M\u{0307}",
        '\u{1E41}' => "m\u{0307}",
        '\u{1E42}' => "M\u{0323}",
        '\u{1E43}' => "m\u{0323}",
        '\u{1E44}' => "N\u{0307}",
        '\u{1E45}' => "n\u{0307}",
        '\u{1E46}' => "N\u{0323}",
        '\u{1E47}' => "n\u{0323}",
        '\u{1E48}' => "N\u{0331}",
        '\u{1E49}' => "n\u{0331}",
        '\u{1E4A}' => "N\u{032D}",
        '\u{1E4B}' => "n\u{032D}",
        '\u{1E4C}' => "O\u{0303}\u{0301}",
        '\u{1E4D}' => "o\u{0303}\u{0301}",
        '\u{1E4E}' => "O\u{0303}\u{0308}",
        '\u{1E4F}' => "o\u{0303}\u{0308}",
        '\u{1E50}' => "O\u{0304}\u{0300}",
        '\u{1E51}' => "o\u{0304}\u{0300}",
        '\u{1E52}' => "O\u{0304}\u{0301}",
        '\u{1E53}' => "o\u{0304}\u{0301}",
        '\u{1E54}' => "P\u{0301}",
        '\u{1E55}' => "p\u{0301}",
        '\u{1E56}' => "P\u{0307}",
        '\u{1E57}' => "p\u{0307}",
        '\u{1E58}' => "R\u{0307}",
        '\u{1E59}' => "r\u{0307}",
        '\u{1E5A}' => "R\u{0323}",
        '\u{1E5B}' => "r\u{0323}",
        '\u{1E5C}' => "R\u{0323}\u{0304}",
        '\u{1E5D}' => "r\u{0323}\u{0304}",
        '\u{1E5E}' => "R\u{0331}",
        '\u{1E5F}' => "r\u{0331}",
        '\u{1E60}' => "S\u{0307}",
        '\u{1E61}' => "s\u{0307}",
        '\u{1E62}' => "S\u{0323}",
        '\u{1E63}' => "s\u{0323}",
        '\u{1E6A}' => "T\u{0307}",
        '\u{1E6B}' => "t\u{0307}",
        '\u{1E6C}' => "T\u{0323}",
        '\u{1E6D}' => "t\u{0323}",
        '\u{1E6E}' => "T\u{0331}",
        '\u{1E6F}' => "t\u{0331}",
        '\u{1E70}' => "T\u{032D}",
        '\u{1E71}' => "t\u{032D}",
        '\u{1E72}' => "U\u{0324}",
        '\u{1E73}' => "u\u{0324}",
        '\u{1E74}' => "U\u{0330}",
        '\u{1E75}' => "u\u{0330}",
        '\u{1E76}' => "U\u{032D}",
        '\u{1E77}' => "u\u{032D}",
        '\u{1E78}' => "U\u{0303}\u{0301}",
        '\u{1E79}' => "u\u{0303}\u{0301}",
        '\u{1E7A}' => "U\u{0304}\u{0308}",
        '\u{1E7B}' => "u\u{0304}\u{0308}",
        '\u{1E7C}' => "V\u{0303}",
        '\u{1E7D}' => "v\u{0303}",
        '\u{1E7E}' => "V\u{0323}",
        '\u{1E7F}' => "v\u{0323}",
        '\u{1E80}' => "W\u{0300}",
        '\u{1E81}' => "w\u{0300}",
        '\u{1E82}' => "W\u{0301}",
        '\u{1E83}' => "w\u{0301}",
        '\u{1E84}' => "W\u{0308}",
        '\u{1E85}' => "w\u{0308}",
        '\u{1E86}' => "W\u{0307}",
        '\u{1E87}' => "w\u{0307}",
        '\u{1E88}' => "W\u{0323}",
        '\u{1E89}' => "w\u{0323}",
        '\u{1E8A}' => "X\u{0307}",
        '\u{1E8B}' => "x\u{0307}",
        '\u{1E8C}' => "X\u{0308}",
        '\u{1E8D}' => "x\u{0308}",
        '\u{1E8E}' => "Y\u{0307}",
        '\u{1E8F}' => "y\u{0307}",
        '\u{1E90}' => "Z\u{0302}",
        '\u{1E91}' => "z\u{0302}",
        '\u{1E92}' => "Z\u{0323}",
        '\u{1E93}' => "z\u{0323}",
        '\u{1E94}' => "Z\u{0331}",
        '\u{1E95}' => "z\u{0331}",
        '\u{1EA0}' => "A\u{0323}",
        '\u{1EA1}' => "a\u{0323}",
        '\u{1EA2}' => "A\u{0309}",
        '\u{1EA3}' => "a\u{0309}",
        '\u{1EB8}' => "E\u{0323}",
        '\u{1EB9}' => "e\u{0323}",
        '\u{1EBA}' => "E\u{0309}",
        '\u{1EBB}' => "e\u{0309}",
        '\u{1ECA}' => "I\u{0323}",
        '\u{1ECB}' => "i\u{0323}",
        '\u{1ECC}' => "O\u{0323}",
        '\u{1ECD}' => "o\u{0323}",
        '\u{1ECE}' => "O\u{0309}",
        '\u{1ECF}' => "o\u{0309}",
        '\u{1EE4}' => "U\u{0323}",
        '\u{1EE5}' => "u\u{0323}",
        '\u{1EE6}' => "U\u{0309}",
        '\u{1EE7}' => "u\u{0309}",
        '\u{1EF2}' => "Y\u{0300}",
        '\u{1EF3}' => "y\u{0300}",
        '\u{1EF4}' => "Y\u{0323}",
        '\u{1EF5}' => "y\u{0323}",
        '\u{1EF6}' => "Y\u{0309}",
        '\u{1EF7}' => "y\u{0309}",
        '\u{1EF8}' => "Y\u{0303}",
        '\u{1EF9}' => "y\u{0303}",
        _ => return None,
    })
}

/// Compatibility decomposition (NFKD/NFKC only), bounded table.
fn compat_decomp(c: char) -> Option<&'static str> {
    Some(match c {
        '\u{00A0}' => " ",
        '\u{00AA}' => "a",
        '\u{00B2}' => "2",
        '\u{00B3}' => "3",
        '\u{00B5}' => "\u{03BC}",
        '\u{00B9}' => "1",
        '\u{00BA}' => "o",
        '\u{00BC}' => "1\u{2044}4",
        '\u{00BD}' => "1\u{2044}2",
        '\u{00BE}' => "3\u{2044}4",
        '\u{0132}' => "IJ",
        '\u{0133}' => "ij",
        '\u{0149}' => "\u{02BC}n",
        '\u{017F}' => "s",
        '\u{01F2}' => "Dz",
        '\u{01F3}' => "dz",
        '\u{1F88}'..='\u{1F8F}' => return None,
        '\u{2000}'..='\u{200A}' => " ",
        '\u{202F}' => " ",
        '\u{205F}' => " ",
        '\u{3000}' => " ",
        '\u{2026}' => "...",
        '\u{203C}' => "!!",
        '\u{2047}' => "??",
        '\u{2048}' => "?!",
        '\u{2049}' => "!?",
        '\u{2070}' => "0",
        '\u{2074}' => "4",
        '\u{2075}' => "5",
        '\u{2076}' => "6",
        '\u{2077}' => "7",
        '\u{2078}' => "8",
        '\u{2079}' => "9",
        '\u{2080}' => "0",
        '\u{2081}' => "1",
        '\u{2082}' => "2",
        '\u{2083}' => "3",
        '\u{2084}' => "4",
        '\u{2085}' => "5",
        '\u{2086}' => "6",
        '\u{2087}' => "7",
        '\u{2088}' => "8",
        '\u{2089}' => "9",
        '\u{2103}' => "\u{00B0}C",
        '\u{2109}' => "\u{00B0}F",
        '\u{2116}' => "No",
        '\u{2122}' => "TM",
        '\u{2160}' => "I",
        '\u{2161}' => "II",
        '\u{2162}' => "III",
        '\u{2163}' => "IV",
        '\u{2164}' => "V",
        '\u{2165}' => "VI",
        '\u{2166}' => "VII",
        '\u{2167}' => "VIII",
        '\u{2168}' => "IX",
        '\u{2169}' => "X",
        '\u{216A}' => "XI",
        '\u{216B}' => "XII",
        '\u{2170}' => "i",
        '\u{2171}' => "ii",
        '\u{2172}' => "iii",
        '\u{2173}' => "iv",
        '\u{2174}' => "v",
        '\u{2175}' => "vi",
        '\u{2176}' => "vii",
        '\u{2177}' => "viii",
        '\u{2178}' => "ix",
        '\u{2179}' => "x",
        '\u{217A}' => "xi",
        '\u{217B}' => "xii",
        '\u{2460}' => "1",
        '\u{2461}' => "2",
        '\u{2462}' => "3",
        '\u{2463}' => "4",
        '\u{2464}' => "5",
        '\u{2465}' => "6",
        '\u{2466}' => "7",
        '\u{2467}' => "8",
        '\u{2468}' => "9",
        '\u{2469}' => "10",
        '\u{246A}' => "11",
        '\u{246B}' => "12",
        '\u{246C}' => "13",
        '\u{246D}' => "14",
        '\u{246E}' => "15",
        '\u{246F}' => "16",
        '\u{2470}' => "17",
        '\u{2471}' => "18",
        '\u{2472}' => "19",
        '\u{2473}' => "20",
        '\u{FB00}' => "ff",
        '\u{FB01}' => "fi",
        '\u{FB02}' => "fl",
        '\u{FB03}' => "ffi",
        '\u{FB04}' => "ffl",
        '\u{FB05}' => "st",
        '\u{FB06}' => "st",
        _ => return None,
    })
}

fn decompose_char(c: char, compat: bool, out: &mut Vec<char>, depth: usize) {
    if depth > 8 {
        out.push(c);
        return;
    }
    if is_hangul_syllable(c) {
        let s = c as u32 - HANGUL_SBASE;
        let l = HANGUL_LBASE + s / HANGUL_NCOUNT;
        let v = HANGUL_VBASE + (s % HANGUL_NCOUNT) / HANGUL_TCOUNT;
        let t = HANGUL_TBASE + s % HANGUL_TCOUNT;
        if let Some(ch) = char::from_u32(l) {
            out.push(ch);
        }
        if let Some(ch) = char::from_u32(v) {
            out.push(ch);
        }
        if t != HANGUL_TBASE {
            if let Some(ch) = char::from_u32(t) {
                out.push(ch);
            }
        }
        return;
    }
    // Fullwidth ASCII forms decompose algorithmically.
    if compat && ('\u{FF01}'..='\u{FF5E}').contains(&c) {
        out.push(char::from_u32(c as u32 - 0xFEE0).unwrap_or(c));
        return;
    }
    if let Some(d) = canonical_decomp(c) {
        for ch in d.chars() {
            decompose_char(ch, compat, out, depth + 1);
        }
        return;
    }
    if compat {
        if let Some(d) = compat_decomp(c) {
            for ch in d.chars() {
                decompose_char(ch, compat, out, depth + 1);
            }
            return;
        }
    }
    out.push(c);
}

/// Stable canonical ordering: bubble each combining char left
/// past higher-class combining chars (never past a starter).
fn canonical_order(chars: &mut [char]) {
    // Stable-sort each maximal run of combining chars by class.
    // (Bubble insertion would be quadratic on a hostile run of
    // e.g. 50k class-230 marks followed by 50k class-220 marks.)
    let mut i = 0;
    while i < chars.len() {
        if combining_class(chars[i]) == 0 {
            i += 1;
            continue;
        }
        let start = i;
        while i < chars.len() && combining_class(chars[i]) != 0 {
            i += 1;
        }
        chars[start..i].sort_by_key(|&c| combining_class(c));
    }
}

/// Primary composite for `starter + mark`, if one exists in the
/// bounded table (or algorithmic Hangul). Composition-excluded
/// singletons (U+0340 etc.) never recompose because their
/// decomposition is a single mark, not a starter+mark pair.
fn primary_composite(starter: char, mark: char) -> Option<char> {
    // Hangul L + V, and LV + T.
    let (s, m) = (starter as u32, mark as u32);
    if (HANGUL_LBASE..HANGUL_LBASE + HANGUL_LCOUNT).contains(&s)
        && (HANGUL_VBASE..HANGUL_VBASE + HANGUL_VCOUNT).contains(&m)
    {
        let l = s - HANGUL_LBASE;
        let v = m - HANGUL_VBASE;
        return char::from_u32(HANGUL_SBASE + (l * HANGUL_VCOUNT + v) * HANGUL_TCOUNT);
    }
    if is_hangul_syllable(starter)
        && (s - HANGUL_SBASE) % HANGUL_TCOUNT == 0
        && (HANGUL_TBASE + 1..HANGUL_TBASE + HANGUL_TCOUNT).contains(&m)
    {
        return char::from_u32(s + (m - HANGUL_TBASE));
    }
    // Reverse lookup over the bounded table. The table is a
    // match, so probe candidate composites by scanning the
    // codepoint ranges the table covers. That scan is ~2k
    // probes per composition attempt; cache it.
    use std::sync::OnceLock;
    static CACHE: OnceLock<HashMap<(char, char), char>> = OnceLock::new();
    let map = CACHE.get_or_init(|| {
        let mut map = HashMap::new();
        let ranges: &[(u32, u32)] = &[
            (0x00C0, 0x0240),
            (0x0386, 0x03D0),
            (0x0400, 0x0460),
            (0x1E00, 0x1F00),
        ];
        for &(lo, hi) in ranges {
            for cp in lo..hi {
                let Some(ch) = char::from_u32(cp) else {
                    continue;
                };
                let Some(d) = canonical_decomp(ch) else {
                    continue;
                };
                let mut it = d.chars();
                let (Some(a), Some(b), None) = (it.next(), it.next(), it.next()) else {
                    continue;
                };
                if combining_class(b) != 0 {
                    map.entry((a, b)).or_insert(ch);
                }
            }
        }
        // Second pass: three-char decompositions compose in two
        // steps, e.g. C + U+0327 + U+0301 -> U+00C7 + U+0301 ->
        // U+1E08, so register (composite(a,b), c) -> ch.
        let mut triples = Vec::new();
        for &(lo, hi) in ranges {
            for cp in lo..hi {
                let Some(ch) = char::from_u32(cp) else {
                    continue;
                };
                let Some(d) = canonical_decomp(ch) else {
                    continue;
                };
                let v: Vec<char> = d.chars().collect();
                if v.len() == 3 {
                    triples.push((v[0], v[1], v[2], ch));
                }
            }
        }
        for (a, b, c, ch) in triples {
            if let Some(&ab) = map.get(&(a, b)) {
                map.entry((ab, c)).or_insert(ch);
            }
        }
        map
    });
    map.get(&(starter, mark)).copied()
}

fn compose(chars: Vec<char>) -> Vec<char> {
    let mut out: Vec<char> = Vec::with_capacity(chars.len());
    let mut starter_idx: Option<usize> = None;
    let mut last_cc: u8 = 0;
    for c in chars {
        let cc = combining_class(c);
        if let Some(si) = starter_idx {
            // Blocked if an intervening mark has class 0 (it
            // would be the starter) or class >= this mark's.
            let blocked = last_cc != 0 && last_cc >= cc && cc != 0;
            if !blocked {
                if let Some(comp) = primary_composite(out[si], c) {
                    out[si] = comp;
                    // last_cc unchanged: the mark was absorbed.
                    continue;
                }
            }
        }
        if cc == 0 {
            starter_idx = Some(out.len());
            last_cc = 0;
        } else {
            last_cc = cc;
        }
        out.push(c);
    }
    out
}

/// Normalize `text` to `form`. Inputs over
/// [`MAX_LEAP15_CHARS`] chars are returned unchanged (callers
/// that need the truncation signal use
/// [`normalization_report`]).
pub fn normalize(text: &str, form: NormForm) -> String {
    if text.chars().take(MAX_LEAP15_CHARS + 1).count() > MAX_LEAP15_CHARS {
        return text.to_string();
    }
    let mut chars: Vec<char> = Vec::with_capacity(text.len());
    for c in text.chars() {
        decompose_char(c, form.compat(), &mut chars, 0);
    }
    canonical_order(&mut chars);
    if form.compose() {
        chars = compose(chars);
    }
    chars.into_iter().collect()
}

pub fn to_nfc(text: &str) -> String {
    normalize(text, NormForm::Nfc)
}
pub fn to_nfd(text: &str) -> String {
    normalize(text, NormForm::Nfd)
}
pub fn to_nfkc(text: &str) -> String {
    normalize(text, NormForm::Nfkc)
}
pub fn to_nfkd(text: &str) -> String {
    normalize(text, NormForm::Nfkd)
}

pub fn is_normalized(text: &str, form: NormForm) -> bool {
    // Over the cap normalize() returns its input unchanged,
    // so every over-cap string claimed to be normalized in
    // every form. Fail closed (proof14).
    text.chars().take(MAX_LEAP15_CHARS + 1).count() <= MAX_LEAP15_CHARS
        && normalize(text, form) == text
}

/// Streaming decomposed-normal-form comparison (proof16):
/// `normalize` returns over-cap input unchanged, so
/// equivalence of long strings compared the raw forms and
/// reported canonically identical text as different.
/// Decompose segment by segment instead — a segment is a
/// starter plus its following combining marks, and
/// canonical ordering never moves marks across a starter,
/// so segment-wise decomposition equals whole-string NFD/
/// NFKD without materialising either side.
fn decomposed_equivalent(a: &str, b: &str, compat: bool) -> bool {
    // Proof19: no cap at all — a segment (starter plus
    // every following combining mark) was collected,
    // decomposed and sorted whole, and the comparison
    // streamed unbounded input. Bound both: total chars
    // and one segment's mark run, failing closed (false)
    // past either; exact equality is still handled by
    // the callers. The total cap is 1 Mi chars rather
    // than MAX_LEAP15_CHARS because proof16 pins
    // equivalence just past that cap (streaming does not
    // materialise either side, so it can afford slightly
    // more than `normalize`), while proof19 pins
    // fail-closed at 1.5M chars.
    const MAX_EQUIVALENCE_CHARS: usize = 1_048_576;
    const MAX_SEGMENT_CHARS: usize = 4_096;
    if a.chars().take(MAX_EQUIVALENCE_CHARS + 1).count() > MAX_EQUIVALENCE_CHARS
        || b.chars().take(MAX_EQUIVALENCE_CHARS + 1).count() > MAX_EQUIVALENCE_CHARS
    {
        return false;
    }
    struct Stream<'a> {
        chars: std::iter::Peekable<std::str::Chars<'a>>,
        buffer: std::collections::VecDeque<char>,
        compat: bool,
        failed: bool,
    }
    impl Stream<'_> {
        fn next_char(&mut self) -> Option<char> {
            while self.buffer.is_empty() {
                let first = self.chars.next()?;
                let mut segment = vec![first];
                while let Some(&c) = self.chars.peek() {
                    if combining_class(c) == 0 {
                        break;
                    }
                    if segment.len() >= MAX_SEGMENT_CHARS {
                        // Hostile mark run: refuse the whole
                        // comparison instead of collecting,
                        // decomposing and sorting it.
                        self.failed = true;
                        return None;
                    }
                    segment.push(c);
                    self.chars.next();
                }
                let mut decomposed = Vec::new();
                for c in segment {
                    decompose_char(c, self.compat, &mut decomposed, 0);
                }
                canonical_order(&mut decomposed);
                self.buffer.extend(decomposed);
            }
            self.buffer.pop_front()
        }
    }
    let mut sa = Stream {
        chars: a.chars().peekable(),
        buffer: Default::default(),
        compat,
        failed: false,
    };
    let mut sb = Stream {
        chars: b.chars().peekable(),
        buffer: Default::default(),
        compat,
        failed: false,
    };
    loop {
        match (sa.next_char(), sb.next_char()) {
            (None, None) => return !sa.failed && !sb.failed,
            (x, y) if x == y && x.is_some() => {}
            _ => return false,
        }
    }
}

/// Canonically equivalent (same NFD) within the bounded table.
pub fn canonically_equivalent(a: &str, b: &str) -> bool {
    a == b || decomposed_equivalent(a, b, false)
}

/// Compatibility equivalent (same NFKD) within the bounded table.
pub fn compatibly_equivalent(a: &str, b: &str) -> bool {
    a == b || decomposed_equivalent(a, b, true)
}

/// Counts-only normalization audit of a text.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NormalizationReport {
    pub chars: usize,
    pub combining_marks: usize,
    pub precomposed: usize,
    pub hangul_syllables: usize,
    pub compat_chars: usize,
    pub is_nfc: bool,
    pub is_nfd: bool,
    pub truncated: bool,
}

impl NormalizationReport {
    pub fn summary(&self) -> String {
        format!(
            "{} chars, {} combining, {} precomposed, {} hangul, {} compat, nfc={}, nfd={}",
            self.chars,
            self.combining_marks,
            self.precomposed,
            self.hangul_syllables,
            self.compat_chars,
            self.is_nfc,
            self.is_nfd
        )
    }
}

pub fn normalization_report(text: &str) -> NormalizationReport {
    let truncated = text.chars().take(MAX_LEAP15_CHARS + 1).count() > MAX_LEAP15_CHARS;
    let mut r = NormalizationReport {
        truncated,
        ..Default::default()
    };
    for c in text.chars().take(MAX_LEAP15_CHARS) {
        r.chars += 1;
        if combining_class(c) != 0 {
            r.combining_marks += 1;
        }
        if canonical_decomp(c).is_some() {
            r.precomposed += 1;
        }
        if is_hangul_syllable(c) {
            r.hangul_syllables += 1;
        }
        if compat_decomp(c).is_some() || ('\u{FF01}'..='\u{FF5E}').contains(&c) {
            r.compat_chars += 1;
        }
    }
    if !truncated {
        r.is_nfc = is_normalized(text, NormForm::Nfc);
        r.is_nfd = is_normalized(text, NormForm::Nfd);
    }
    r
}

// =====================================================================
// 2. UAX #29 word segmentation (bounded class table)
// =====================================================================

/// Word-break class of a char (bounded UAX #29 table).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WordClass {
    Cr,
    Lf,
    Newline,
    Control,
    Extend,
    Zwj,
    RegionalIndicator,
    Katakana,
    HebrewLetter,
    ALetter,
    Numeric,
    MidLetter,
    MidNum,
    MidNumLet,
    ExtendNumLet,
    SingleQuote,
    DoubleQuote,
    WSegSpace,
    ExtendedPictographic,
    Other,
}

pub fn word_class(c: char) -> WordClass {
    let cp = c as u32;
    match c {
        '\r' => return WordClass::Cr,
        '\n' => return WordClass::Lf,
        '\u{000B}' | '\u{000C}' | '\u{0085}' | '\u{2028}' | '\u{2029}' => {
            return WordClass::Newline
        }
        '\u{200D}' => return WordClass::Zwj,
        '\'' => return WordClass::SingleQuote,
        '"' => return WordClass::DoubleQuote,
        ' ' | '\t' => return WordClass::WSegSpace,
        _ => {}
    }
    if cp < 0x20 || (0x7F..0xA0).contains(&cp) {
        return WordClass::Control;
    }
    if (0x1F1E6..=0x1F1FF).contains(&cp) {
        return WordClass::RegionalIndicator;
    }
    // Extend: combining marks, ZWNJ, variation selectors, emoji
    // modifiers, tag characters.
    if combining_class(c) != 0
        || c == '\u{200C}'
        || (0xFE00..=0xFE0F).contains(&cp)
        || (0x1F3FB..=0x1F3FF).contains(&cp)
        || (0xE0020..=0xE007F).contains(&cp)
        || (0x0300..=0x036F).contains(&cp)
    {
        return WordClass::Extend;
    }
    if (0x30A0..=0x30FF).contains(&cp)
        || (0x31F0..=0x31FF).contains(&cp)
        || (0xFF66..=0xFF9D).contains(&cp)
    {
        return WordClass::Katakana;
    }
    if (0x05D0..=0x05EA).contains(&cp)
        || (0x05F0..=0x05F2).contains(&cp)
        || (0xFB1D..=0xFB36).contains(&cp)
        || (0xFB38..=0xFB3C).contains(&cp)
        || cp == 0xFB3E
        || (0xFB40..=0xFB41).contains(&cp)
        || (0xFB43..=0xFB44).contains(&cp)
        || (0xFB46..=0xFBB1).contains(&cp)
        || (0xFBD3..=0xFD3D).contains(&cp)
    {
        return WordClass::HebrewLetter;
    }
    // Extended_Pictographic, bounded to the main emoji blocks.
    if (0x1F000..=0x1FAFF).contains(&cp)
        || (0x2600..=0x27BF).contains(&cp)
        || cp == 0x00A9
        || cp == 0x00AE
        || cp == 0x203C
        || cp == 0x2049
        || cp == 0x2122
        || cp == 0x2139
    {
        return WordClass::ExtendedPictographic;
    }
    match c {
        // MidLetter: colon-like joiners between letters.
        '\u{00B7}' | '\u{0387}' | '\u{05F3}' | '\u{FE55}' | '\u{FF1A}' | ':' => {
            return WordClass::MidLetter
        }
        // MidNum: separators between digits.
        ';' | ',' | '/' | '\u{FF1B}' | '\u{FF0C}' | '\u{FF0F}' => return WordClass::MidNum,
        // MidNumLet: joins letters or digits (don't, 3.14, a.b).
        '.' | '\u{2019}' | '\u{FF0E}' | '\u{FE52}' | '\u{FF07}' => return WordClass::MidNumLet,
        '_' | '\u{203F}' | '\u{2040}' | '\u{2054}' | '\u{FE33}' | '\u{FE34}' | '\u{FE4D}'
        | '\u{FE4E}' | '\u{FE4F}' | '\u{FF3F}' => return WordClass::ExtendNumLet,
        _ => {}
    }
    if c.is_ascii_digit() || (c.is_numeric() && !c.is_alphabetic()) {
        return WordClass::Numeric;
    }
    if c.is_alphabetic() {
        return WordClass::ALetter;
    }
    WordClass::Other
}

fn is_ah_letter(w: WordClass) -> bool {
    matches!(w, WordClass::ALetter | WordClass::HebrewLetter)
}

/// Decide whether a word break exists between class positions
/// `i-1` and `i` in `classes` (WB rules; Extend/ZWJ are
/// transparent except where a rule names them). `ri_run` is the
/// number of consecutive Regional_Indicators ending at `i-1`
/// (counting only RI chars, ignoring Extend between them is
/// not attempted — bounded table honesty).
fn word_break_before(classes: &[WordClass], i: usize, ri_run: usize) -> bool {
    use WordClass::*;
    let left = classes[i - 1];
    let right = classes[i];
    // WB3: CR x LF.
    if left == Cr && right == Lf {
        return false;
    }
    // WB3a / WB3b: break after/before newlines and controls.
    if matches!(left, Cr | Lf | Newline | Control) {
        return true;
    }
    if matches!(right, Cr | Lf | Newline | Control) {
        return true;
    }
    // WB3c: ZWJ x Extended_Pictographic.
    if left == Zwj && right == ExtendedPictographic {
        return false;
    }
    // WB3d: WSegSpace x WSegSpace.
    if left == WSegSpace && right == WSegSpace {
        return false;
    }
    // WB4: x (Extend | ZWJ).
    if matches!(right, Extend | Zwj) {
        return false;
    }
    // Effective neighbours, skipping Extend/ZWJ (WB4).
    let mut li = i - 1;
    while li > 0 && matches!(classes[li], Extend | Zwj) {
        li -= 1;
    }
    let l = classes[li];
    let mut ri = i;
    while ri + 1 < classes.len() && matches!(classes[ri], Extend | Zwj) {
        ri += 1;
    }
    let r = classes[ri];
    // The char immediately left of the next real char, for the
    // three-char rules (WB6/WB7 etc. look through one mid char).
    let mid_left = if li > 0 {
        let mut j = li - 1;
        while j > 0 && matches!(classes[j], Extend | Zwj) {
            j -= 1;
        }
        Some(classes[j])
    } else {
        None
    };
    let mid_right = if ri + 1 < classes.len() {
        let mut j = ri + 1;
        while j + 1 < classes.len() && matches!(classes[j], Extend | Zwj) {
            j += 1;
        }
        Some(classes[j])
    } else {
        None
    };

    // WB5: AHLetter x AHLetter.
    if is_ah_letter(l) && is_ah_letter(r) {
        return false;
    }
    // WB6: AHLetter x (MidLetter | MidNumLetQ) AHLetter, where
    // MidNumLetQ = MidNumLet + SingleQuote (don't).
    if is_ah_letter(l)
        && matches!(r, MidLetter | MidNumLet | SingleQuote)
        && mid_right.is_some_and(is_ah_letter)
    {
        return false;
    }
    // WB7: AHLetter (MidLetter | MidNumLetQ) x AHLetter.
    if matches!(l, MidLetter | MidNumLet | SingleQuote)
        && is_ah_letter(r)
        && mid_left.is_some_and(is_ah_letter)
    {
        return false;
    }
    // WB7a: HebrewLetter x SingleQuote.
    if l == HebrewLetter && r == SingleQuote {
        return false;
    }
    // WB7b: HebrewLetter x DoubleQuote HebrewLetter.
    if l == HebrewLetter && r == DoubleQuote && mid_right == Some(HebrewLetter) {
        return false;
    }
    // WB7c: HebrewLetter DoubleQuote x HebrewLetter.
    if l == DoubleQuote && r == HebrewLetter && mid_left == Some(HebrewLetter) {
        return false;
    }
    // WB8: Numeric x Numeric.
    if l == Numeric && r == Numeric {
        return false;
    }
    // WB9: AHLetter x Numeric. WB10: Numeric x AHLetter.
    if (is_ah_letter(l) && r == Numeric) || (l == Numeric && is_ah_letter(r)) {
        return false;
    }
    // WB11: Numeric (MidNum | MidNumLet) x Numeric.
    if matches!(l, MidNum | MidNumLet) && r == Numeric && mid_left == Some(Numeric) {
        return false;
    }
    // WB12: Numeric x (MidNum | MidNumLet) Numeric.
    if l == Numeric && matches!(r, MidNum | MidNumLet) && mid_right == Some(Numeric) {
        return false;
    }
    // WB13: Katakana x Katakana.
    if l == Katakana && r == Katakana {
        return false;
    }
    // WB13a: (AHLetter|Numeric|Katakana|ExtendNumLet) x ExtendNumLet.
    if (is_ah_letter(l) || matches!(l, Numeric | Katakana | ExtendNumLet)) && r == ExtendNumLet {
        return false;
    }
    // WB13b: ExtendNumLet x (AHLetter|Numeric|Katakana).
    if l == ExtendNumLet && (is_ah_letter(r) || matches!(r, Numeric | Katakana)) {
        return false;
    }
    // WB15/WB16: RI pairs — no break inside an even-count run.
    if l == RegionalIndicator && r == RegionalIndicator && ri_run % 2 == 1 {
        return false;
    }
    // WB999: break everywhere else.
    true
}

/// What a word segment mostly is, for double-click / counting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SegmentKind {
    Word,
    Number,
    Katakana,
    Space,
    Newline,
    Punctuation,
    Other,
}

/// One UAX #29 word segment (byte offsets, char boundaries).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WordSegment {
    pub start: usize,
    pub end: usize,
    pub kind: SegmentKind,
}

/// Word-segmentation report: capped segment list, exact totals.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WordSegReport {
    pub segments: Vec<WordSegment>,
    pub total_segments: usize,
    pub words: usize,
    pub numbers: usize,
    pub truncated: bool,
}

impl WordSegReport {
    pub fn summary(&self) -> String {
        format!(
            "{} segments, {} words, {} numbers",
            self.total_segments, self.words, self.numbers
        )
    }
}

fn segment_kind(classes: &[WordClass]) -> SegmentKind {
    use WordClass::*;
    let mut kind = SegmentKind::Other;
    for &w in classes {
        match w {
            ALetter | HebrewLetter => return SegmentKind::Word,
            Katakana => kind = SegmentKind::Katakana,
            Numeric => {
                if kind == SegmentKind::Other {
                    kind = SegmentKind::Number;
                }
            }
            Cr | Lf | Newline => return SegmentKind::Newline,
            WSegSpace => {
                if kind == SegmentKind::Other {
                    kind = SegmentKind::Space;
                }
            }
            Extend | Zwj => {}
            _ => {
                if kind == SegmentKind::Other {
                    kind = SegmentKind::Punctuation;
                }
            }
        }
    }
    kind
}

pub fn word_segment_report(text: &str) -> WordSegReport {
    word_segment_report_capped(text, MAX_WORD_SEGMENTS)
}

fn word_segment_report_capped(text: &str, store_cap: usize) -> WordSegReport {
    let mut offsets: Vec<usize> = Vec::new();
    let mut classes: Vec<WordClass> = Vec::new();
    let mut truncated = false;
    for (off, c) in text.char_indices() {
        if classes.len() >= MAX_LEAP15_CHARS {
            truncated = true;
            break;
        }
        offsets.push(off);
        classes.push(word_class(c));
    }
    let mut report = WordSegReport {
        truncated,
        ..Default::default()
    };
    if classes.is_empty() {
        return report;
    }
    let mut seg_start = 0usize; // char index
    let mut ri_run = 0usize;
    let finish = |report: &mut WordSegReport, from: usize, to: usize| {
        // to is exclusive char index; byte end from offsets/text.
        let start = offsets[from];
        let end = if to < offsets.len() {
            offsets[to]
        } else if truncated {
            offsets[to - 1]
                + text[offsets[to - 1]..]
                    .chars()
                    .next()
                    .map_or(0, |c| c.len_utf8())
        } else {
            text.len()
        };
        let kind = segment_kind(&classes[from..to]);
        report.total_segments += 1;
        match kind {
            SegmentKind::Word | SegmentKind::Katakana => report.words += 1,
            SegmentKind::Number => report.numbers += 1,
            _ => {}
        }
        if report.segments.len() < store_cap {
            report.segments.push(WordSegment { start, end, kind });
        } else {
            report.truncated = true;
        }
    };
    for i in 1..classes.len() {
        if classes[i - 1] == WordClass::RegionalIndicator {
            ri_run += 1;
        } else if classes[i - 1] != WordClass::Extend {
            ri_run = 0;
        }
        if word_break_before(&classes, i, ri_run) {
            finish(&mut report, seg_start, i);
            seg_start = i;
        }
    }
    finish(&mut report, seg_start, classes.len());
    report
}

/// All word segments (capped at [`MAX_WORD_SEGMENTS`]).
pub fn segment_words(text: &str) -> Vec<WordSegment> {
    word_segment_report(text).segments
}

/// All word-boundary byte offsets, including 0 and `text.len()`
/// for non-empty text.
pub fn word_boundaries(text: &str) -> Vec<usize> {
    // All boundaries (proof20: deriving from the capped
    // segment list silently ended the text at 100k
    // segments). Storage is bounded by the 1M-char scan.
    let report = word_segment_report_capped(text, usize::MAX);
    let mut out: Vec<usize> = report.segments.iter().map(|s| s.start).collect();
    if let Some(last) = report.segments.last() {
        out.push(last.end);
    }
    out
}

/// Next word boundary strictly after `offset` (snapped into the
/// text). `None` at end of text.
pub fn next_word_boundary(text: &str, offset: usize) -> Option<usize> {
    let offset = snap_up(text, offset);
    word_boundaries(text).into_iter().find(|&b| b > offset)
}

/// Previous word boundary strictly before `offset`.
pub fn prev_word_boundary(text: &str, offset: usize) -> Option<usize> {
    let offset = snap_down(text, offset);
    word_boundaries(text)
        .into_iter()
        .rev()
        .find(|&b| b < offset)
}

/// The word/number segment containing `offset` (double-click
/// selection). An offset exactly on a boundary selects the
/// segment starting there, except at end of text where it
/// selects the last segment. Punctuation/space segments return
/// `None`.
pub fn word_at(text: &str, offset: usize) -> Option<(usize, usize)> {
    let offset = snap_down(text, offset);
    let report = word_segment_report_capped(text, usize::MAX);
    for seg in &report.segments {
        let inside = offset >= seg.start
            && (offset < seg.end || (offset == seg.end && seg.end == text.len()));
        if inside {
            return match seg.kind {
                SegmentKind::Word | SegmentKind::Number | SegmentKind::Katakana => {
                    Some((seg.start, seg.end))
                }
                _ => None,
            };
        }
    }
    None
}

/// Count of word + number segments (editor "word count").
pub fn count_words_uax29(text: &str) -> usize {
    let r = word_segment_report(text);
    r.words + r.numbers
}

// =====================================================================
// 3. Display width (East Asian Width, bounded) + width-aware layout
// =====================================================================

/// How East Asian Ambiguous characters measure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AmbiguousWidth {
    Narrow,
    Wide,
}

fn in_ranges(cp: u32, ranges: &[(u32, u32)]) -> bool {
    ranges.iter().any(|&(lo, hi)| (lo..=hi).contains(&cp))
}

/// Zero-width: combining marks, format controls, variation
/// selectors, ZWJ/ZWNJ, Hangul Jamo medial vowels/jongseong.
fn is_zero_width(c: char) -> bool {
    let cp = c as u32;
    combining_class(c) != 0
        || (0x0300..=0x036F).contains(&cp)
        || (0x0483..=0x0489).contains(&cp)
        || (0x0591..=0x05BD).contains(&cp)
        || cp == 0x05BF
        || (0x05C1..=0x05C2).contains(&cp)
        || (0x05C4..=0x05C7).contains(&cp)
        || (0x0610..=0x061A).contains(&cp)
        || (0x064B..=0x065F).contains(&cp)
        || cp == 0x0670
        || (0x06D6..=0x06DC).contains(&cp)
        || (0x0E31..=0x0E3A).contains(&cp)
        || (0x0E47..=0x0E4E).contains(&cp)
        || (0x1160..=0x11FF).contains(&cp)
        || (0x1AB0..=0x1ABE).contains(&cp)
        || (0x1DC0..=0x1DFF).contains(&cp)
        || (0x200B..=0x200F).contains(&cp)
        || (0x202A..=0x202E).contains(&cp)
        || (0x2060..=0x2064).contains(&cp)
        || (0x20D0..=0x20F0).contains(&cp)
        || (0x3099..=0x309A).contains(&cp)
        || (0xFE00..=0xFE0F).contains(&cp)
        || (0xFE20..=0xFE2F).contains(&cp)
        || cp == 0xFEFF
        || (0xFFF0..=0xFFF8).contains(&cp)
        || (0x1F3FB..=0x1F3FF).contains(&cp)
        || (0xE0020..=0xE007F).contains(&cp)
        || (0xE0100..=0xE01EF).contains(&cp)
}

/// East Asian Wide + Fullwidth ranges (bounded table), plus the
/// emoji blocks terminals render double-width.
const WIDE_RANGES: &[(u32, u32)] = &[
    (0x1100, 0x115F),
    (0x2329, 0x232A),
    (0x2E80, 0x303E),
    (0x3041, 0x33FF),
    (0x3400, 0x4DBF),
    (0x4E00, 0x9FFF),
    (0xA000, 0xA4C6),
    (0xA960, 0xA97C),
    (0xAC00, 0xD7A3),
    (0xF900, 0xFAFF),
    (0xFE10, 0xFE19),
    (0xFE30, 0xFE52),
    (0xFE54, 0xFE66),
    (0xFE68, 0xFE6B),
    (0xFF00, 0xFF60),
    (0xFFE0, 0xFFE6),
    (0x16FE0, 0x16FE4),
    (0x17000, 0x187F7),
    (0x18800, 0x18CD5),
    (0x1B000, 0x1B152),
    (0x1B164, 0x1B167),
    (0x1B170, 0x1B2FB),
    (0x1F004, 0x1F004),
    (0x1F0CF, 0x1F0CF),
    (0x1F18E, 0x1F18E),
    (0x1F191, 0x1F19A),
    (0x1F200, 0x1F320),
    (0x1F32D, 0x1F335),
    (0x1F337, 0x1F37C),
    (0x1F37E, 0x1F393),
    (0x1F3A0, 0x1F3CA),
    (0x1F3CF, 0x1F3D3),
    (0x1F3E0, 0x1F3F0),
    (0x1F3F4, 0x1F3F4),
    (0x1F3F8, 0x1F43E),
    (0x1F440, 0x1F440),
    (0x1F442, 0x1F4FC),
    (0x1F4FF, 0x1F53D),
    (0x1F54B, 0x1F54E),
    (0x1F550, 0x1F567),
    (0x1F57A, 0x1F57A),
    (0x1F595, 0x1F596),
    (0x1F5A4, 0x1F64F),
    (0x1F680, 0x1F6C5),
    (0x1F6CC, 0x1F6CC),
    (0x1F6D0, 0x1F6D2),
    (0x1F6D5, 0x1F6D7),
    (0x1F6DC, 0x1F6DF),
    (0x1F6EB, 0x1F6EC),
    (0x1F6F4, 0x1F6FC),
    (0x1F7E0, 0x1F7EB),
    (0x1F7F0, 0x1F7F0),
    (0x1F90C, 0x1F93A),
    (0x1F93C, 0x1F945),
    (0x1F947, 0x1F9FF),
    (0x1FA70, 0x1FA74),
    (0x1FA78, 0x1FA7C),
    (0x1FA80, 0x1FA86),
    (0x1FA90, 0x1FAAC),
    (0x1FAB0, 0x1FABA),
    (0x1FAC0, 0x1FAC5),
    (0x1FAD0, 0x1FAD9),
    (0x1FAE0, 0x1FAE7),
    (0x1FAF0, 0x1FAF6),
    (0x20000, 0x2FFFD),
    (0x30000, 0x3FFFD),
];

/// East Asian Ambiguous ranges (bounded): Greek, Cyrillic,
/// general punctuation, math symbols.
const AMBIGUOUS_RANGES: &[(u32, u32)] = &[
    (0x00A1, 0x00A1),
    (0x00A4, 0x00A4),
    (0x00A7, 0x00A8),
    (0x00AA, 0x00AA),
    (0x00AE, 0x00B0),
    (0x00B5, 0x00B7),
    (0x00BC, 0x00BE),
    (0x00C6, 0x00C6),
    (0x00D0, 0x00D0),
    (0x00D7, 0x00D8),
    (0x00DE, 0x00E1),
    (0x00E6, 0x00E6),
    (0x00E8, 0x00EA),
    (0x00EC, 0x00ED),
    (0x00F0, 0x00F0),
    (0x00F2, 0x00F3),
    (0x00F7, 0x00FA),
    (0x00FC, 0x00FC),
    (0x00FE, 0x00FE),
    (0x0101, 0x0101),
    (0x0111, 0x0111),
    (0x0113, 0x0113),
    (0x011B, 0x011B),
    (0x0126, 0x0127),
    (0x012B, 0x012B),
    (0x0131, 0x0133),
    (0x0138, 0x0138),
    (0x013F, 0x0142),
    (0x0144, 0x0144),
    (0x0148, 0x014B),
    (0x014D, 0x014D),
    (0x0152, 0x0153),
    (0x0166, 0x0167),
    (0x016B, 0x016B),
    (0x01CE, 0x01CE),
    (0x01D0, 0x01D0),
    (0x01D2, 0x01D2),
    (0x01D4, 0x01D4),
    (0x01D6, 0x01D6),
    (0x01D8, 0x01D8),
    (0x01DA, 0x01DA),
    (0x01DC, 0x01DC),
    (0x0251, 0x0251),
    (0x0261, 0x0261),
    (0x02C4, 0x02C4),
    (0x02C7, 0x02C7),
    (0x02C9, 0x02CB),
    (0x02CD, 0x02CD),
    (0x02D0, 0x02D0),
    (0x02D8, 0x02DB),
    (0x02DD, 0x02DD),
    (0x02DF, 0x02DF),
    (0x0391, 0x03A1),
    (0x03A3, 0x03A9),
    (0x03B1, 0x03C1),
    (0x03C3, 0x03C9),
    (0x0401, 0x0401),
    (0x0410, 0x044F),
    (0x0451, 0x0451),
    (0x2010, 0x2010),
    (0x2013, 0x2016),
    (0x2018, 0x2019),
    (0x201C, 0x201D),
    (0x2020, 0x2022),
    (0x2024, 0x2027),
    (0x2030, 0x203A),
    (0x203C, 0x203C),
    (0x203E, 0x203E),
    (0x2074, 0x2074),
    (0x207F, 0x207F),
    (0x20AC, 0x20AC),
    (0x2103, 0x2103),
    (0x2105, 0x2105),
    (0x2109, 0x2109),
    (0x2113, 0x2113),
    (0x2116, 0x2116),
    (0x2121, 0x2122),
    (0x2126, 0x2126),
    (0x212B, 0x212B),
    (0x213B, 0x213B),
    (0x2153, 0x2154),
    (0x215B, 0x215E),
    (0x2160, 0x216B),
    (0x2170, 0x217B),
    (0x2189, 0x2189),
    (0x2190, 0x2199),
    (0x21A9, 0x21AA),
    (0x21B6, 0x21B7),
    (0x21BA, 0x21BB),
    (0x21C4, 0x21C4),
    (0x21C6, 0x21C6),
    (0x21CC, 0x21CC),
    (0x21D2, 0x21D2),
    (0x21D4, 0x21D4),
    (0x21E7, 0x21E7),
    (0x21EA, 0x21EA),
    (0x2200, 0x22FF),
    (0x2300, 0x23FF),
    (0x2460, 0x24E9),
    (0x24EB, 0x254B),
    (0x2550, 0x2573),
    (0x2580, 0x258F),
    (0x2592, 0x2595),
    (0x25A0, 0x25A1),
    (0x25A3, 0x25A9),
    (0x25B2, 0x25B3),
    (0x25B6, 0x25B7),
    (0x25BC, 0x25BD),
    (0x25C0, 0x25C1),
    (0x25C6, 0x25C8),
    (0x25CB, 0x25CB),
    (0x25CE, 0x25D1),
    (0x25E2, 0x25E5),
    (0x25EF, 0x25EF),
    (0x2605, 0x2606),
    (0x2609, 0x2609),
    (0x260E, 0x260E),
    (0x2610, 0x2612),
    (0x2614, 0x2615),
    (0x2618, 0x2618),
    (0x261C, 0x261C),
    (0x261D, 0x261D),
    (0x2620, 0x2620),
    (0x2622, 0x2623),
    (0x2626, 0x2626),
    (0x262A, 0x262A),
    (0x262E, 0x262F),
    (0x2638, 0x263A),
    (0x2640, 0x2640),
    (0x2642, 0x2642),
    (0x2648, 0x2653),
    (0x265F, 0x2660),
    (0x2661, 0x2661),
    (0x2663, 0x2665),
    (0x2667, 0x266A),
    (0x266C, 0x266D),
    (0x266F, 0x266F),
    (0x267B, 0x267B),
    (0x267E, 0x267F),
    (0x2692, 0x2697),
    (0x2699, 0x2699),
    (0x269B, 0x269C),
    (0x26A0, 0x26A1),
    (0x26AA, 0x26AB),
    (0x26B0, 0x26B1),
    (0x26BD, 0x26BE),
    (0x26C4, 0x26C5),
    (0x26C8, 0x26C8),
    (0x26CE, 0x26CF),
    (0x26D1, 0x26D1),
    (0x26D3, 0x26D4),
    (0x26E9, 0x26E9),
    (0x26EA, 0x26EA),
    (0x26F0, 0x26F5),
    (0x26F7, 0x26FA),
    (0x26FD, 0x26FD),
    (0x2702, 0x2702),
    (0x2705, 0x2705),
    (0x2708, 0x270D),
    (0x270F, 0x270F),
    (0x2712, 0x2712),
    (0x2714, 0x2714),
    (0x2716, 0x2716),
    (0x271D, 0x271D),
    (0x2721, 0x2721),
    (0x2728, 0x2728),
    (0x2733, 0x2734),
    (0x2744, 0x2744),
    (0x2747, 0x2747),
    (0x274C, 0x274C),
    (0x274E, 0x274E),
    (0x2753, 0x2755),
    (0x2757, 0x2757),
    (0x2763, 0x2764),
    (0x2795, 0x2797),
    (0x27A1, 0x27A1),
    (0x27B0, 0x27B0),
    (0x27BF, 0x27BF),
    (0x2B1B, 0x2B1C),
    (0x2B50, 0x2B50),
    (0x2B55, 0x2B55),
    (0xFFFD, 0xFFFD),
];

/// Display width of one char: 0, 1 or 2, with an explicit
/// ambiguous-width policy (`column::char_width` is the
/// narrow-ambiguous, basic-table version used by block
/// selection). Control chars measure
/// 0 (wcwidth's -1 has no column meaning in an editor);
/// tab is the caller's tab-stop problem, measured 0 here.
pub fn display_char_width(c: char, ambiguous: AmbiguousWidth) -> usize {
    let cp = c as u32;
    if cp == 0 {
        return 0;
    }
    if cp < 0x20 || (0x7F..0xA0).contains(&cp) {
        return 0;
    }
    if is_zero_width(c) {
        return 0;
    }
    if in_ranges(cp, WIDE_RANGES) {
        return 2;
    }
    if ambiguous == AmbiguousWidth::Wide && in_ranges(cp, AMBIGUOUS_RANGES) {
        return 2;
    }
    1
}

/// Display width of a string (no tab expansion; see
/// [`width_with_tabs`]). Saturating, capped scan.
pub fn string_width(text: &str, ambiguous: AmbiguousWidth) -> usize {
    text.chars().take(MAX_LEAP15_CHARS).fold(0usize, |acc, c| {
        acc.saturating_add(display_char_width(c, ambiguous))
    })
}

/// Width of `text` starting at column `start_col`, expanding
/// tabs to the next multiple of `tab_width` (clamped 1..=64)
/// and resetting the column at newlines. Returns the widest
/// line width seen.
pub fn width_with_tabs(text: &str, tab_width: usize, ambiguous: AmbiguousWidth) -> usize {
    let tab = tab_width.clamp(1, 64);
    let mut col = 0usize;
    let mut widest = 0usize;
    for c in text.chars().take(MAX_LEAP15_CHARS) {
        match c {
            '\n' | '\r' => {
                widest = widest.max(col);
                col = 0;
            }
            '\t' => {
                col = col.saturating_add(tab - (col % tab));
            }
            _ => col = col.saturating_add(display_char_width(c, ambiguous)),
        }
    }
    widest.max(col)
}

/// Expand tabs to spaces at tab stops. Refuses when the
/// expansion would exceed [`MAX_LEAP15_CHARS`] bytes
/// (proof18: the documented output cap did not exist, so
/// 1M tabs at width 64 produced 64 MB).
pub fn expand_tabs(
    text: &str,
    tab_width: usize,
    ambiguous: AmbiguousWidth,
) -> Result<String, String> {
    let tab = tab_width.clamp(1, 64);
    let mut out = String::with_capacity(text.len().min(MAX_LEAP15_CHARS));
    let mut col = 0usize;
    for c in text.chars() {
        match c {
            '\t' => {
                let n = tab - (col % tab);
                if out.len().saturating_add(n) > MAX_LEAP15_CHARS {
                    return Err("expanded text exceeds cap".to_string());
                }
                for _ in 0..n {
                    out.push(' ');
                }
                col = col.saturating_add(n);
            }
            '\n' | '\r' => {
                if out.len() >= MAX_LEAP15_CHARS {
                    return Err("expanded text exceeds cap".to_string());
                }
                out.push(c);
                col = 0;
            }
            _ => {
                if out.len().saturating_add(c.len_utf8()) > MAX_LEAP15_CHARS {
                    return Err("expanded text exceeds cap".to_string());
                }
                out.push(c);
                col = col.saturating_add(display_char_width(c, ambiguous));
            }
        }
    }
    Ok(out)
}

/// Exact width, stopping as soon as `limit` is exceeded
/// (string_width's capped scan hides wide chars past 1M
/// zero-width marks).
fn width_up_to(text: &str, limit: usize, ambiguous: AmbiguousWidth) -> usize {
    let mut w = 0usize;
    for c in text.chars() {
        w = w.saturating_add(display_char_width(c, ambiguous));
        if w > limit {
            break;
        }
    }
    w
}

/// Truncate to at most `max_width` columns, appending
/// `ellipsis` (measured in columns) when truncation happens.
/// Never splits a grapheme cluster: a cluster that would
/// straddle the limit is dropped whole. If `max_width` cannot
/// even hold the ellipsis, returns as much of the ellipsis as
/// fits (cluster-safe), possibly empty.
pub fn truncate_to_width(
    text: &str,
    max_width: usize,
    ellipsis: &str,
    ambiguous: AmbiguousWidth,
) -> String {
    // Exact width up to the limit (proof16: string_width's
    // capped scan hid wide chars past 1M zero-width marks,
    // returning over-limit text untruncated). Stops as
    // soon as the limit is exceeded.
    if width_up_to(text, max_width, ambiguous) <= max_width {
        return text.to_string();
    }
    // Byte-bound the ellipsis (proof20: a zero-width-bloat
    // ellipsis was appended whole, >1 MB for max_width 5).
    // Long zero-width runs compress to 64 chars; width is
    // unchanged.
    let bounded_ellipsis;
    let ellipsis = if ellipsis.len() > 8_192 {
        let mut out = String::new();
        let mut zero_run = 0usize;
        for c in ellipsis.chars() {
            if display_char_width(c, ambiguous) == 0 {
                zero_run += 1;
                if zero_run > 64 {
                    continue;
                }
            } else {
                zero_run = 0;
            }
            if out.len() + c.len_utf8() > 8_192 {
                break;
            }
            out.push(c);
        }
        bounded_ellipsis = out;
        &bounded_ellipsis
    } else {
        ellipsis
    };
    let ell_w = width_up_to(ellipsis, max_width, ambiguous);
    if ell_w > max_width {
        // Fit a prefix of the ellipsis itself.
        let mut out = String::new();
        let mut w = 0usize;
        let mut off = 0usize;
        while off < ellipsis.len() {
            let next = crate::grapheme::next_grapheme(ellipsis, off);
            let cw = string_width(&ellipsis[off..next], ambiguous);
            if w.saturating_add(cw) > max_width {
                break;
            }
            out.push_str(&ellipsis[off..next]);
            w += cw;
            off = next;
        }
        return out;
    }
    let budget = max_width - ell_w;
    let mut out = String::new();
    let mut w = 0usize;
    let mut off = 0usize;
    while off < text.len() {
        let next = crate::grapheme::next_grapheme(text, off);
        if next == off {
            break;
        }
        let cw = string_width(&text[off..next], ambiguous);
        if w.saturating_add(cw) > budget {
            break;
        }
        // Zero-width bloat guard: a hostile run of marks
        // is one huge cluster of width 0; copying it made
        // the "truncated" output as large as the input.
        if out.len() + (next - off) > budget.saturating_mul(8) + 8192 {
            break;
        }
        out.push_str(&text[off..next]);
        w += cw;
        off = next;
    }
    out.push_str(ellipsis);
    out
}

/// Horizontal alignment for padding / columns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Align {
    Left,
    Right,
    Center,
}

/// Pad `text` with `fill` (assumed width 1; a wide/zero fill is
/// replaced by space) to exactly `width` columns. Text already
/// at/over width is returned unchanged (never truncated here).
/// `width` is clamped to [`MAX_LEAP15_CHARS`]: an unclamped
/// hostile width overflowed the capacity arithmetic and then
/// allocated without bound.
pub fn pad_to_width(
    text: &str,
    width: usize,
    align: Align,
    fill: char,
    ambiguous: AmbiguousWidth,
) -> String {
    let width = width.min(MAX_LEAP15_CHARS);
    // Exact width up to the limit (proof20: capped scan
    // measured 1M marks + wide text as width 0 and padded
    // already-over-width text).
    let w = width_up_to(text, width, ambiguous);
    if w >= width {
        return text.to_string();
    }
    let fill = if display_char_width(fill, ambiguous) == 1 {
        fill
    } else {
        ' '
    };
    let pad = width - w;
    let (left, right) = match align {
        Align::Left => (0, pad),
        Align::Right => (pad, 0),
        Align::Center => (pad / 2, pad - pad / 2),
    };
    let mut out = String::with_capacity(text.len() + pad);
    for _ in 0..left {
        out.push(fill);
    }
    out.push_str(text);
    for _ in 0..right {
        out.push(fill);
    }
    out
}

/// Align rows of cells into columns measured by display width
/// (so CJK cells line up), joined by `separator`. Rows may be
/// ragged; missing cells render empty. Caps: 10k rows, 64 cols.
pub fn align_columns_width(
    rows: &[Vec<String>],
    aligns: &[Align],
    separator: &str,
    ambiguous: AmbiguousWidth,
) -> Vec<String> {
    let rows = &rows[..rows.len().min(10_000)];
    let cols = rows.iter().map(|r| r.len()).max().unwrap_or(0).min(64);
    let mut widths = vec![0usize; cols];
    for row in rows {
        for (i, cell) in row.iter().take(cols).enumerate() {
            widths[i] = widths[i].max(string_width(cell, ambiguous));
        }
    }
    // Padding budget: one hostile wide cell otherwise pads
    // every missing/short cell in its column for every row
    // (rows x cols x width output from a small input). Cap
    // each column's pad width so total padded output stays
    // bounded; cells themselves are never truncated. The
    // separator gets the other half of the budget
    // (proof16: rows x cols joins of a huge separator
    // amplified a tiny input past the cap unchecked).
    let mut separator = separator;
    if !rows.is_empty() && cols > 0 {
        let per_col = (MAX_ALIGN_OUTPUT_BYTES / 2 / rows.len() / cols).max(1);
        for w in &mut widths {
            *w = (*w).min(per_col);
        }
        if cols > 1 {
            let joins = rows.len().saturating_mul(cols - 1);
            let per_join = MAX_ALIGN_OUTPUT_BYTES / 2 / joins.max(1);
            if separator.len() > per_join {
                let mut end = per_join;
                while end > 0 && !separator.is_char_boundary(end) {
                    end -= 1;
                }
                separator = &separator[..end];
            }
        }
    }
    rows.iter()
        .map(|row| {
            let mut cells: Vec<String> = Vec::with_capacity(cols);
            for i in 0..cols {
                let cell = row.get(i).map_or("", |s| s.as_str());
                // Last column is not right-padded (trailing
                // whitespace in output helps nobody) unless it
                // is right/center aligned.
                let align = aligns.get(i).copied().unwrap_or(Align::Left);
                if i + 1 == cols && align == Align::Left {
                    cells.push(cell.to_string());
                } else {
                    cells.push(pad_to_width(cell, widths[i], align, ' ', ambiguous));
                }
            }
            cells.join(separator)
        })
        .collect()
}

/// Counts-only display-width audit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WidthReport {
    pub lines: usize,
    pub max_width: usize,
    pub wide_chars: usize,
    pub zero_width_chars: usize,
    pub ambiguous_chars: usize,
    pub tabs: usize,
    pub truncated: bool,
}

impl WidthReport {
    pub fn summary(&self) -> String {
        format!(
            "{} lines, max width {}, {} wide, {} zero-width, {} tabs",
            self.lines, self.max_width, self.wide_chars, self.zero_width_chars, self.tabs
        )
    }
}

pub fn width_report(text: &str, tab_width: usize) -> WidthReport {
    let mut r = WidthReport::default();
    let mut seen_any = false;
    for c in text.chars().take(MAX_LEAP15_CHARS) {
        seen_any = true;
        match c {
            '\n' => r.lines += 1,
            '\t' => r.tabs += 1,
            _ => {
                let w = display_char_width(c, AmbiguousWidth::Narrow);
                if w == 2 {
                    r.wide_chars += 1;
                } else if w == 0 && !c.is_control() {
                    r.zero_width_chars += 1;
                }
                if in_ranges(c as u32, AMBIGUOUS_RANGES) {
                    r.ambiguous_chars += 1;
                }
            }
        }
    }
    if seen_any && !text.ends_with('\n') {
        r.lines += 1;
    }
    r.truncated = text.chars().take(MAX_LEAP15_CHARS + 1).count() > MAX_LEAP15_CHARS;
    r.max_width = width_with_tabs(text, tab_width, AmbiguousWidth::Narrow);
    r
}

// =====================================================================
// 4. Aho-Corasick multi-pattern search
// =====================================================================

/// Options for [`AhoCorasick::build`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AcOptions {
    /// Fold ASCII letters only (documented: non-ASCII matching
    /// stays exact, so offsets never shift under folding).
    pub ascii_case_insensitive: bool,
    /// Only report matches not flanked by word chars
    /// (alphanumeric or `_`).
    pub whole_word: bool,
}

/// One match: pattern index + byte span (char boundaries).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcMatch {
    pub pattern: usize,
    pub start: usize,
    pub end: usize,
}

/// Search outcome: capped matches, exact total.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AcReport {
    pub matches: Vec<AcMatch>,
    pub total: usize,
    pub per_pattern: Vec<usize>,
    pub truncated: bool,
}

impl AcReport {
    pub fn summary(&self) -> String {
        format!(
            "{} matches across {} patterns",
            self.total,
            self.per_pattern.iter().filter(|&&n| n > 0).count()
        )
    }
}

#[derive(Default)]
struct AcNode {
    next: HashMap<char, usize>,
    fail: usize,
    depth: usize,
    /// Pattern ids ending exactly at this node.
    out: Vec<usize>,
    /// Nearest fail-ancestor with non-empty `out`.
    dict_link: Option<usize>,
}

/// Aho-Corasick automaton over chars (not bytes), so match
/// spans always land on char boundaries even for multibyte
/// patterns and text.
pub struct AhoCorasick {
    nodes: Vec<AcNode>,
    /// Original pattern strings (first occurrence wins on
    /// duplicates; duplicates are counted, not re-inserted).
    patterns: Vec<String>,
    pattern_char_lens: Vec<usize>,
    /// Node where each pattern ends (proof18 aggregated
    /// counting via fail-link visit propagation).
    pattern_nodes: Vec<usize>,
    /// Node indices by depth, deepest first.
    nodes_by_depth_desc: Vec<usize>,
    options: AcOptions,
    pub duplicates_skipped: usize,
}

fn fold_char(c: char, insensitive: bool) -> char {
    if insensitive {
        c.to_ascii_lowercase()
    } else {
        c
    }
}

impl AhoCorasick {
    pub fn build(patterns: &[&str], options: AcOptions) -> Result<AhoCorasick, String> {
        if patterns.is_empty() {
            return Err("no patterns".to_string());
        }
        if patterns.len() > MAX_AC_PATTERNS {
            return Err(format!("too many patterns (max {MAX_AC_PATTERNS})"));
        }
        let total_bytes: usize = patterns.iter().map(|p| p.len()).sum();
        if total_bytes > MAX_AC_PATTERN_BYTES {
            return Err(format!(
                "patterns too large (max {MAX_AC_PATTERN_BYTES} bytes)"
            ));
        }
        let mut ac = AhoCorasick {
            nodes: vec![AcNode::default()],
            patterns: Vec::new(),
            pattern_char_lens: Vec::new(),
            pattern_nodes: Vec::new(),
            nodes_by_depth_desc: Vec::new(),
            options,
            duplicates_skipped: 0,
        };
        let mut seen: HashSet<String> = HashSet::new();
        for pat in patterns {
            if pat.is_empty() {
                return Err("empty pattern".to_string());
            }
            let key: String = pat
                .chars()
                .map(|c| fold_char(c, options.ascii_case_insensitive))
                .collect();
            if !seen.insert(key.clone()) {
                ac.duplicates_skipped += 1;
                continue;
            }
            let id = ac.patterns.len();
            ac.patterns.push((*pat).to_string());
            ac.pattern_char_lens.push(key.chars().count());
            let mut node = 0usize;
            for c in key.chars() {
                let next = match ac.nodes[node].next.get(&c) {
                    Some(&n) => n,
                    None => {
                        let n = ac.nodes.len();
                        let depth = ac.nodes[node].depth + 1;
                        ac.nodes.push(AcNode {
                            depth,
                            ..AcNode::default()
                        });
                        ac.nodes[node].next.insert(c, n);
                        n
                    }
                };
                node = next;
            }
            ac.nodes[node].out.push(id);
            ac.pattern_nodes.push(node);
        }
        ac.build_fail_links();
        ac.nodes_by_depth_desc = (0..ac.nodes.len()).collect();
        ac.nodes_by_depth_desc
            .sort_by_key(|&n| std::cmp::Reverse(ac.nodes[n].depth));
        Ok(ac)
    }

    fn build_fail_links(&mut self) {
        let mut queue: VecDeque<usize> = VecDeque::new();
        // Depth-1 nodes fail to root.
        let root_children: Vec<usize> = self.nodes[0].next.values().copied().collect();
        for child in root_children {
            self.nodes[child].fail = 0;
            self.nodes[child].dict_link = if self.nodes[0].out.is_empty() {
                None
            } else {
                Some(0)
            };
            queue.push_back(child);
        }
        while let Some(node) = queue.pop_front() {
            let edges: Vec<(char, usize)> = self.nodes[node]
                .next
                .iter()
                .map(|(&c, &n)| (c, n))
                .collect();
            for (c, child) in edges {
                let mut f = self.nodes[node].fail;
                let fail = loop {
                    if let Some(&n) = self.nodes[f].next.get(&c) {
                        break n;
                    }
                    if f == 0 {
                        break 0;
                    }
                    f = self.nodes[f].fail;
                };
                self.nodes[child].fail = fail;
                self.nodes[child].dict_link = if !self.nodes[fail].out.is_empty() {
                    Some(fail)
                } else {
                    self.nodes[fail].dict_link
                };
                queue.push_back(child);
            }
        }
    }

    pub fn pattern_count(&self) -> usize {
        self.patterns.len()
    }

    pub fn patterns(&self) -> &[String] {
        &self.patterns
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    fn is_word_char(c: char) -> bool {
        c.is_alphanumeric() || c == '_'
    }

    /// Find all matches, including overlapping ones, in one
    /// pass. Matches are sorted by start, then longest first,
    /// then pattern id, so the order is deterministic
    /// regardless of automaton internals.
    pub fn search(&self, text: &str) -> AcReport {
        let mut report = AcReport {
            per_pattern: vec![0; self.patterns.len()],
            ..Default::default()
        };
        // Byte offset of each char index, for span recovery.
        let mut byte_offsets: Vec<usize> = Vec::new();
        let mut state = 0usize;
        let insensitive = self.options.ascii_case_insensitive;
        let chars: Vec<char> = text.chars().take(MAX_LEAP15_CHARS).collect();
        report.truncated = text.chars().take(MAX_LEAP15_CHARS + 1).count() > MAX_LEAP15_CHARS;
        byte_offsets.reserve(chars.len() + 1);
        {
            let mut off = 0usize;
            for c in &chars {
                byte_offsets.push(off);
                off += c.len_utf8();
            }
            byte_offsets.push(off);
        }
        if self.options.whole_word {
            for (i, &raw) in chars.iter().enumerate() {
                let c = fold_char(raw, insensitive);
                loop {
                    if let Some(&n) = self.nodes[state].next.get(&c) {
                        state = n;
                        break;
                    }
                    if state == 0 {
                        break;
                    }
                    state = self.nodes[state].fail;
                }
                // No match ending here can be whole-word
                // when the next char is a word char
                // (proof20: walking every dict-link output
                // at every position was patterns x text).
                if i + 1 < chars.len() && Self::is_word_char(chars[i + 1]) {
                    continue;
                }
                let mut node = Some(state);
                while let Some(n) = node {
                    for &pid in &self.nodes[n].out {
                        let plen = self.pattern_char_lens[pid];
                        let start_char = i + 1 - plen;
                        let before_ok =
                            start_char == 0 || !Self::is_word_char(chars[start_char - 1]);
                        if !before_ok {
                            continue;
                        }
                        report.total += 1;
                        report.per_pattern[pid] += 1;
                        if report.matches.len() < MAX_AC_MATCHES {
                            report.matches.push(AcMatch {
                                pattern: pid,
                                start: byte_offsets[start_char],
                                end: byte_offsets[i + 1],
                            });
                        } else {
                            report.truncated = true;
                        }
                    }
                    node = self.nodes[n].dict_link;
                }
            }
        } else {
            // Aggregated counting (proof18): enumerating
            // every output-link match to count them was
            // matches x patterns on suffix-pattern floods.
            // Count state visits, propagate them down fail
            // links deepest-first, and read per-pattern
            // totals off pattern nodes. Stored matches are
            // enumerated only until the cap fills.
            let mut visits = vec![0usize; self.nodes.len()];
            for (i, &raw) in chars.iter().enumerate() {
                let c = fold_char(raw, insensitive);
                loop {
                    if let Some(&n) = self.nodes[state].next.get(&c) {
                        state = n;
                        break;
                    }
                    if state == 0 {
                        break;
                    }
                    state = self.nodes[state].fail;
                }
                visits[state] += 1;
                if report.matches.len() < MAX_AC_MATCHES {
                    let mut node = Some(state);
                    while let Some(n) = node {
                        for &pid in &self.nodes[n].out {
                            if report.matches.len() >= MAX_AC_MATCHES {
                                break;
                            }
                            let plen = self.pattern_char_lens[pid];
                            report.matches.push(AcMatch {
                                pattern: pid,
                                start: byte_offsets[i + 1 - plen],
                                end: byte_offsets[i + 1],
                            });
                        }
                        node = self.nodes[n].dict_link;
                    }
                }
            }
            for &n in &self.nodes_by_depth_desc {
                if n != 0 {
                    let fail = self.nodes[n].fail;
                    visits[fail] += visits[n];
                }
            }
            for (pid, &node) in self.pattern_nodes.iter().enumerate() {
                report.per_pattern[pid] = visits[node];
            }
            report.total = report.per_pattern.iter().sum();
            if report.total > report.matches.len() {
                report.truncated = true;
            }
        }
        report.matches.sort_by(|a, b| {
            a.start
                .cmp(&b.start)
                .then(b.end.cmp(&a.end))
                .then(a.pattern.cmp(&b.pattern))
        });
        report
    }

    /// Exact match count without storing matches.
    pub fn count(&self, text: &str) -> usize {
        self.search(text).total
    }

    /// Leftmost-longest non-overlapping replace plan: at each
    /// position the longest pattern starting there wins; ties
    /// go to the lowest pattern id. `replacements[i]` replaces
    /// pattern `i`; a short slice is an error, extra entries
    /// are ignored.
    pub fn replace_all(&self, text: &str, replacements: &[&str]) -> Result<AcReplace, String> {
        if replacements.len() < self.patterns.len() {
            return Err(format!(
                "need {} replacements, got {}",
                self.patterns.len(),
                replacements.len()
            ));
        }
        if text.chars().take(MAX_LEAP15_CHARS + 1).count() > MAX_LEAP15_CHARS {
            return Err("text too large for multi-pattern replace".to_string());
        }
        let report = self.search(text);
        if report.truncated {
            // Stored matches are capped; replacing only those
            // would return Ok with the tail silently
            // unreplaced.
            return Err(
                "too many matches for multi-pattern replace; narrow the patterns".to_string(),
            );
        }
        // Budget the output before building it: matches x
        // replacement length was an unbounded allocation.
        let mut cursor = 0usize;
        let mut budget = text.len();
        for m in &report.matches {
            if m.start < cursor {
                continue;
            }
            budget = budget.saturating_add(replacements[m.pattern].len());
            if budget > MAX_AC_REPLACE_BYTES {
                return Err("multi-pattern replace output exceeds cap".to_string());
            }
            cursor = m.end;
        }
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0usize;
        let mut made = 0usize;
        let mut per_pattern = vec![0usize; self.patterns.len()];
        // matches are sorted start asc, longest first.
        for m in &report.matches {
            if m.start < cursor {
                continue;
            }
            out.push_str(&text[cursor..m.start]);
            out.push_str(replacements[m.pattern]);
            cursor = m.end;
            made += 1;
            per_pattern[m.pattern] += 1;
        }
        out.push_str(&text[cursor..]);
        Ok(AcReplace {
            output: out,
            replacements_made: made,
            per_pattern,
        })
    }
}

/// Outcome of [`AhoCorasick::replace_all`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcReplace {
    pub output: String,
    pub replacements_made: usize,
    pub per_pattern: Vec<usize>,
}

/// Convenience: build + search in one call.
pub fn multi_search(text: &str, patterns: &[&str], options: AcOptions) -> Result<AcReport, String> {
    Ok(AhoCorasick::build(patterns, options)?.search(text))
}

// =====================================================================
// 5. Wire codecs: punycode / IDNA-lite, percent, base64, hex
// =====================================================================

// ---- Punycode (RFC 3492) -------------------------------------------

const PUNY_BASE: i64 = 36;
const PUNY_TMIN: i64 = 1;
const PUNY_TMAX: i64 = 26;
const PUNY_SKEW: i64 = 38;
const PUNY_DAMP: i64 = 700;
const PUNY_INITIAL_BIAS: i64 = 72;
const PUNY_INITIAL_N: i64 = 128;

fn puny_adapt(mut delta: i64, num_points: i64, first: bool) -> i64 {
    delta = if first { delta / PUNY_DAMP } else { delta / 2 };
    delta += delta / num_points.max(1);
    let mut k = 0i64;
    while delta > ((PUNY_BASE - PUNY_TMIN) * PUNY_TMAX) / 2 {
        delta /= PUNY_BASE - PUNY_TMIN;
        k += PUNY_BASE;
    }
    k + ((PUNY_BASE - PUNY_TMIN + 1) * delta) / (delta + PUNY_SKEW)
}

fn puny_encode_digit(d: i64) -> Option<char> {
    match d {
        0..=25 => char::from_u32(b'a' as u32 + d as u32),
        26..=35 => char::from_u32(b'0' as u32 + (d - 26) as u32),
        _ => None,
    }
}

fn puny_decode_digit(c: char) -> Option<i64> {
    match c {
        'a'..='z' => Some(c as i64 - 'a' as i64),
        'A'..='Z' => Some(c as i64 - 'A' as i64),
        '0'..='9' => Some(c as i64 - '0' as i64 + 26),
        _ => None,
    }
}

/// Encode one label as punycode (without the `xn--` prefix).
/// Basic (ASCII) chars are copied verbatim; a `-` delimiter is
/// appended when basic chars precede encoded ones. All-ASCII
/// input encodes to itself plus a trailing delimiter only when
/// the RFC algorithm requires it — for all-basic input this
/// returns the input unchanged, and [`idna_encode_label`]
/// decides whether a prefix is needed at all.
pub fn punycode_encode(label: &str) -> Result<String, String> {
    // Bounded collect (proof21: a huge label was fully
    // collected before the length check).
    let input: Vec<char> = label.chars().take(257).collect();
    if input.len() > 256 {
        return Err("label too long to punycode-encode".to_string());
    }
    if input.iter().any(|c| c.is_control()) {
        return Err("control character in label".to_string());
    }
    let mut out: String = input.iter().filter(|c| c.is_ascii()).collect();
    let basic = out.chars().count() as i64;
    if basic == input.len() as i64 {
        return Ok(out);
    }
    if basic > 0 {
        out.push('-');
    }
    let mut n = PUNY_INITIAL_N;
    let mut delta: i64 = 0;
    let mut bias = PUNY_INITIAL_BIAS;
    let mut handled = basic;
    while handled < input.len() as i64 {
        // Smallest code point >= n not yet handled.
        let m = input
            .iter()
            .map(|&c| c as i64)
            .filter(|&cp| cp >= n)
            .min()
            .ok_or("punycode encode: no next code point")?;
        delta = delta
            .checked_add(
                (m - n)
                    .checked_mul(handled + 1)
                    .ok_or("punycode encode overflow")?,
            )
            .ok_or("punycode encode overflow")?;
        n = m;
        for &c in &input {
            let cp = c as i64;
            if cp < n {
                delta = delta.checked_add(1).ok_or("punycode encode overflow")?;
            } else if cp == n {
                let mut q = delta;
                let mut k = PUNY_BASE;
                loop {
                    let t = if k <= bias {
                        PUNY_TMIN
                    } else if k >= bias + PUNY_TMAX {
                        PUNY_TMAX
                    } else {
                        k - bias
                    };
                    if q < t {
                        break;
                    }
                    let digit = t + (q - t) % (PUNY_BASE - t);
                    out.push(puny_encode_digit(digit).ok_or("punycode digit")?);
                    q = (q - t) / (PUNY_BASE - t);
                    k += PUNY_BASE;
                }
                out.push(puny_encode_digit(q).ok_or("punycode digit")?);
                bias = puny_adapt(delta, handled + 1, handled == basic);
                delta = 0;
                handled += 1;
            }
        }
        delta = delta.checked_add(1).ok_or("punycode encode overflow")?;
        n = n.checked_add(1).ok_or("punycode encode overflow")?;
    }
    Ok(out)
}

/// Decode a punycode label (without `xn--`). Strict: non-ASCII
/// or invalid digits, overflow, surrogate/out-of-range code
/// points and overlong output are all errors, never panics.
pub fn punycode_decode(encoded: &str) -> Result<String, String> {
    if encoded.len() > 256 {
        return Err("encoded label too long".to_string());
    }
    if !encoded.is_ascii() {
        return Err("punycode must be ASCII".to_string());
    }
    let (basic_part, rest) = match encoded.rfind('-') {
        Some(idx) => (&encoded[..idx], &encoded[idx + 1..]),
        None => ("", encoded),
    };
    if basic_part.chars().any(|c| c.is_control()) {
        return Err("control character in label".to_string());
    }
    let mut output: Vec<char> = basic_part.chars().collect();
    let mut rest_chars = rest.chars().peekable();
    let mut n = PUNY_INITIAL_N;
    let mut i: i64 = 0;
    let mut bias = PUNY_INITIAL_BIAS;
    while rest_chars.peek().is_some() {
        let old_i = i;
        let mut w: i64 = 1;
        let mut k = PUNY_BASE;
        loop {
            let c = rest_chars.next().ok_or("truncated punycode")?;
            let digit = puny_decode_digit(c).ok_or("invalid punycode digit")?;
            i = i
                .checked_add(digit.checked_mul(w).ok_or("punycode overflow")?)
                .ok_or("punycode overflow")?;
            let t = if k <= bias {
                PUNY_TMIN
            } else if k >= bias + PUNY_TMAX {
                PUNY_TMAX
            } else {
                k - bias
            };
            if digit < t {
                break;
            }
            w = w.checked_mul(PUNY_BASE - t).ok_or("punycode overflow")?;
            k = k.checked_add(PUNY_BASE).ok_or("punycode overflow")?;
            if k > PUNY_BASE * 64 {
                return Err("punycode sequence too long".to_string());
            }
        }
        let out_len = output.len() as i64 + 1;
        bias = puny_adapt(i - old_i, out_len, old_i == 0);
        if i / out_len > (0x10FFFF - n) {
            return Err("punycode code point out of range".to_string());
        }
        n += i / out_len;
        i %= out_len;
        let ch = u32::try_from(n)
            .ok()
            .and_then(char::from_u32)
            .ok_or("punycode produced invalid code point")?;
        if ch.is_control() {
            return Err("punycode produced control character".to_string());
        }
        output.insert(i as usize, ch);
        i += 1;
        if output.len() > 256 {
            return Err("decoded label too long".to_string());
        }
    }
    Ok(output.into_iter().collect())
}

/// Encode one DNS label IDNA-style: ASCII labels pass through
/// after LDH validation; non-ASCII labels become `xn--…`.
/// This is "lite": no nameprep/stringprep case folding or
/// prohibited-codepoint tables beyond controls — the label is
/// NFC-normalized (bounded table) first, which is the part an
/// editor pasting a domain actually needs.
pub fn idna_encode_label(label: &str) -> Result<String, String> {
    if label.is_empty() {
        return Err("empty label".to_string());
    }
    let normalized = to_nfc(label);
    if normalized.is_ascii() {
        validate_ldh_label(&normalized)?;
        return Ok(normalized);
    }
    if normalized.starts_with('-') || normalized.ends_with('-') {
        return Err("label must not start or end with '-'".to_string());
    }
    // Basic (ASCII) chars are copied verbatim into the
    // A-label by punycode, so they must be LDH themselves
    // (proof16: "a bé" encoded to an A-label with a space).
    if normalized
        .chars()
        .any(|c| c.is_ascii() && !(c.is_ascii_alphanumeric() || c == '-'))
    {
        return Err("label contains non-LDH characters".to_string());
    }
    let encoded = format!("xn--{}", punycode_encode(&normalized)?);
    if encoded.len() > 63 {
        return Err("encoded label exceeds 63 bytes".to_string());
    }
    Ok(encoded)
}

fn validate_ldh_label(label: &str) -> Result<(), String> {
    if label.is_empty() || label.len() > 63 {
        return Err("label length must be 1..=63".to_string());
    }
    if label.starts_with('-') || label.ends_with('-') {
        return Err("label must not start or end with '-'".to_string());
    }
    if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err("label contains non-LDH characters".to_string());
    }
    Ok(())
}

/// Decode one label: `xn--…` decodes (and re-encoding must
/// round-trip, catching forged/non-canonical forms); other
/// labels pass through after LDH validation.
pub fn idna_decode_label(label: &str) -> Result<String, String> {
    // DNS is case-insensitive: `XN--…` is the same A-label
    // (proof16: it passed through undecoded).
    let rest = label
        .get(..4)
        .filter(|prefix| prefix.eq_ignore_ascii_case("xn--"))
        .map(|_| &label[4..]);
    if let Some(rest) = rest {
        let decoded = punycode_decode(rest)?;
        if decoded.is_ascii() {
            return Err("xn-- label decodes to plain ASCII".to_string());
        }
        // Canonicality: re-encode must reproduce the input
        // (case-insensitively, since DNS is).
        let re = idna_encode_label(&decoded)?;
        if !re.eq_ignore_ascii_case(label) {
            return Err("non-canonical punycode label".to_string());
        }
        Ok(decoded)
    } else {
        validate_ldh_label(label)?;
        Ok(label.to_string())
    }
}

/// Encode a whole domain (dot-separated labels). A single
/// trailing root dot is preserved. Total length cap 253.
pub fn idna_encode_domain(domain: &str) -> Result<String, String> {
    let (body, root_dot) = match domain.strip_suffix('.') {
        Some(b) if !b.is_empty() => (b, "."),
        _ => (domain, ""),
    };
    if body.is_empty() {
        return Err("empty domain".to_string());
    }
    // Early cap (proof21: every label was encoded and
    // joined before the 253-byte check; decode already
    // checked up front).
    let mut parts = Vec::new();
    let mut total = root_dot.len();
    for label in body.split('.') {
        let encoded = idna_encode_label(label)?;
        total = total.saturating_add(encoded.len() + usize::from(!parts.is_empty()));
        if total > 253 {
            return Err("domain exceeds 253 bytes".to_string());
        }
        parts.push(encoded);
    }
    Ok(format!("{}{}", parts.join("."), root_dot))
}

pub fn idna_decode_domain(domain: &str) -> Result<String, String> {
    // Same 253-byte total cap as encode (proof16: decode
    // returned over-long domains Ok). Checked up front so
    // a hostile domain is refused before label work; the
    // decoded form is no longer than the encoded form for
    // A-labels, and plain labels pass through unchanged.
    if domain.len() > 253 {
        return Err("domain exceeds 253 bytes".to_string());
    }
    let (body, root_dot) = match domain.strip_suffix('.') {
        Some(b) if !b.is_empty() => (b, "."),
        _ => (domain, ""),
    };
    if body.is_empty() {
        return Err("empty domain".to_string());
    }
    let mut parts = Vec::new();
    for label in body.split('.') {
        parts.push(idna_decode_label(label)?);
    }
    let out = format!("{}{}", parts.join("."), root_dot);
    if out.len() > 253 {
        return Err("domain exceeds 253 bytes".to_string());
    }
    Ok(out)
}

// ---- Percent-encoding ----------------------------------------------

/// Which characters percent-encoding leaves alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PercentSet {
    /// RFC 3986 unreserved only: `A-Za-z0-9-._~`.
    Unreserved,
    /// URI component: unreserved + `!$'()*` (encodeURIComponent-ish,
    /// but `'` handling matches the unreserved-plus set here).
    Component,
    /// Path segment: unreserved + sub-delims + `:@`.
    PathSegment,
}

fn percent_allowed(c: u8, set: PercentSet) -> bool {
    if c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_' | b'~') {
        return true;
    }
    match set {
        PercentSet::Unreserved => false,
        PercentSet::Component => matches!(c, b'!' | b'$' | b'\'' | b'(' | b')' | b'*'),
        PercentSet::PathSegment => matches!(
            c,
            b'!' | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'@'
        ),
    }
}

/// Percent-encode the UTF-8 bytes of `text` (uppercase hex).
/// Refuses input past [`MAX_CODEC_BYTES`] (proof17: silently
/// truncating at the cap emitted valid-looking corrupt data,
/// and could split a UTF-8 scalar).
pub fn percent_encode(text: &str, set: PercentSet) -> Result<String, String> {
    if text.len() > MAX_CODEC_BYTES {
        return Err("input too large".to_string());
    }
    let mut out = String::with_capacity(text.len());
    for &b in text.as_bytes() {
        if percent_allowed(b, set) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    Ok(out)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Percent-decode to bytes. `+` is literal (this is URI
/// decoding, not form decoding — see
/// [`percent_decode_form`]). Malformed escapes are errors
/// naming the byte offset.
pub fn percent_decode(text: &str) -> Result<Vec<u8>, String> {
    if text.len() > MAX_CODEC_BYTES {
        return Err("input too large".to_string());
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = bytes
                .get(i + 1)
                .and_then(|&b| hex_val(b))
                .ok_or_else(|| format!("malformed percent escape at byte {i}"))?;
            let lo = bytes
                .get(i + 2)
                .and_then(|&b| hex_val(b))
                .ok_or_else(|| format!("malformed percent escape at byte {i}"))?;
            out.push(hi * 16 + lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok(out)
}

/// Form (`application/x-www-form-urlencoded`) decoding: `+`
/// means space, then percent-decoding.
pub fn percent_decode_form(text: &str) -> Result<Vec<u8>, String> {
    // Cap before the replace clone (proof21).
    if text.len() > MAX_CODEC_BYTES {
        return Err("input too large".to_string());
    }
    percent_decode(&text.replace('+', " "))
}

/// Percent-decode and require valid UTF-8.
pub fn percent_decode_utf8(text: &str) -> Result<String, String> {
    String::from_utf8(percent_decode(text)?)
        .map_err(|_| "percent-decoded bytes are not valid UTF-8".to_string())
}

// ---- Base64 ---------------------------------------------------------

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Base64-encode. `url_safe` selects `-_`; `padding` controls
/// trailing `=` (URL-safe tokens usually omit it).
pub fn base64_encode(data: &[u8], url_safe: bool, padding: bool) -> Result<String, String> {
    if data.len() > MAX_CODEC_BYTES {
        return Err("input too large".to_string());
    }
    let alphabet = if url_safe { B64_URL } else { B64_STD };
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(alphabet[(n >> 18) as usize & 63] as char);
        out.push(alphabet[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(alphabet[(n >> 6) as usize & 63] as char);
        } else if padding {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(alphabet[n as usize & 63] as char);
        } else if padding {
            out.push('=');
        }
    }
    Ok(out)
}

fn b64_val(b: u8, url_safe: bool) -> Option<u32> {
    match b {
        b'A'..=b'Z' => Some((b - b'A') as u32),
        b'a'..=b'z' => Some((b - b'a' + 26) as u32),
        b'0'..=b'9' => Some((b - b'0' + 52) as u32),
        b'+' if !url_safe => Some(62),
        b'/' if !url_safe => Some(63),
        b'-' if url_safe => Some(62),
        b'_' if url_safe => Some(63),
        _ => None,
    }
}

/// Strict base64 decode: correct alphabet for the flavour,
/// padding only at the end (0–2 `=`), no whitespace, length
/// mod 4 != 1, and non-zero trailing bits in the final partial
/// quantum are rejected (canonical form only).
pub fn base64_decode(text: &str, url_safe: bool) -> Result<Vec<u8>, String> {
    if text.len() > MAX_CODEC_BYTES {
        return Err("input too large".to_string());
    }
    let bytes = text.as_bytes();
    let pad = bytes.iter().rev().take_while(|&&b| b == b'=').count();
    if pad > 2 {
        return Err("too much base64 padding".to_string());
    }
    let body = &bytes[..bytes.len() - pad];
    if body.contains(&b'=') {
        return Err("base64 padding in middle of input".to_string());
    }
    if pad > 0 && bytes.len() % 4 != 0 {
        return Err("padded base64 length must be a multiple of 4".to_string());
    }
    if body.len() % 4 == 1 {
        return Err("invalid base64 length".to_string());
    }
    let mut out = Vec::with_capacity(body.len() / 4 * 3 + 3);
    for chunk in body.chunks(4) {
        let mut vals = [0u32; 4];
        for (i, &b) in chunk.iter().enumerate() {
            vals[i] = b64_val(b, url_safe)
                .ok_or_else(|| format!("invalid base64 character {:?}", b as char))?;
        }
        let n = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3];
        match chunk.len() {
            4 => {
                out.push((n >> 16) as u8);
                out.push((n >> 8) as u8);
                out.push(n as u8);
            }
            3 => {
                if vals[2] & 0x03 != 0 {
                    return Err("non-canonical base64 trailing bits".to_string());
                }
                out.push((n >> 16) as u8);
                out.push((n >> 8) as u8);
            }
            2 => {
                if vals[1] & 0x0F != 0 {
                    return Err("non-canonical base64 trailing bits".to_string());
                }
                out.push((n >> 16) as u8);
            }
            _ => return Err("invalid base64 length".to_string()),
        }
    }
    // Padding must match the final quantum size.
    let rem = body.len() % 4;
    let expected_pad = match rem {
        0 => 0,
        2 => 2,
        3 => 1,
        _ => unreachable!(),
    };
    if pad != 0 && pad != expected_pad {
        return Err("base64 padding does not match data length".to_string());
    }
    Ok(out)
}

// ---- Hex ------------------------------------------------------------

pub fn hex_encode(data: &[u8], uppercase: bool) -> Result<String, String> {
    if data.len() > MAX_CODEC_BYTES {
        return Err("input too large".to_string());
    }
    let mut out = String::with_capacity(data.len() * 2);
    for &b in data {
        out.push_str(&if uppercase {
            format!("{b:02X}")
        } else {
            format!("{b:02x}")
        });
    }
    Ok(out)
}

pub fn hex_decode(text: &str) -> Result<Vec<u8>, String> {
    if text.len() > MAX_CODEC_BYTES * 2 {
        return Err("input too large".to_string());
    }
    let bytes = text.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err("hex input must have even length".to_string());
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        let hi = hex_val(pair[0]).ok_or("invalid hex character")?;
        let lo = hex_val(pair[1]).ok_or("invalid hex character")?;
        out.push(hi * 16 + lo);
    }
    Ok(out)
}

// =====================================================================
// 6. Spell indexes: BK-tree + deletion-variant (SymSpell-style)
// =====================================================================
//
// `spell.rs` / `phonetic.rs` rank suggestions by scanning the
// whole dictionary. These indexes answer "words within edit
// distance r" without touching most of it, and report how much
// they actually visited so the saving is measurable, not
// claimed. Distance is plain Levenshtein via
// `phonetic::edit_distance`; words are capped at
// MAX_INDEX_WORD_CHARS so that function never truncates and
// the triangle inequality (BK pruning) really holds.

/// One index hit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexHit {
    pub word: String,
    pub distance: usize,
}

/// Index search outcome: capped hits sorted by (distance,
/// word), exact total, and work actually done.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IndexReport {
    pub hits: Vec<IndexHit>,
    pub total: usize,
    /// Nodes (BK) or dictionary entries (delete index) examined.
    pub visited: usize,
    pub truncated: bool,
}

impl IndexReport {
    pub fn summary(&self) -> String {
        format!("{} hits, {} visited", self.total, self.visited)
    }
}

/// What a bulk build accepted and skipped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IndexBuildStats {
    pub inserted: usize,
    pub duplicates: usize,
    pub skipped_empty: usize,
    pub skipped_long: usize,
    pub skipped_over_cap: usize,
}

fn indexable(word: &str) -> bool {
    !word.is_empty() && word.chars().count() <= MAX_INDEX_WORD_CHARS
}

struct BkNode {
    word: String,
    /// Children keyed by distance from this node's word.
    children: HashMap<usize, usize>,
}

/// BK-tree over Levenshtein distance. Insertion order affects
/// shape (and therefore visited counts) but never results.
pub struct BkTree {
    nodes: Vec<BkNode>,
    words: HashSet<String>,
}

impl Default for BkTree {
    fn default() -> Self {
        Self::new()
    }
}

impl BkTree {
    pub fn new() -> BkTree {
        BkTree {
            nodes: Vec::new(),
            words: HashSet::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    pub fn contains(&self, word: &str) -> bool {
        self.words.contains(word)
    }

    /// Insert one word. Returns false for duplicates, empty or
    /// overlong words, and when the index is at capacity.
    pub fn insert(&mut self, word: &str) -> bool {
        if !indexable(word) || self.words.contains(word) {
            return false;
        }
        if self.nodes.len() >= MAX_INDEX_WORDS {
            return false;
        }
        self.words.insert(word.to_string());
        if self.nodes.is_empty() {
            self.nodes.push(BkNode {
                word: word.to_string(),
                children: HashMap::new(),
            });
            return true;
        }
        let mut node = 0usize;
        loop {
            let d = crate::phonetic::edit_distance(word, &self.nodes[node].word);
            if d == 0 {
                return false; // unreachable given the set check
            }
            match self.nodes[node].children.get(&d) {
                Some(&child) => node = child,
                None => {
                    let idx = self.nodes.len();
                    self.nodes.push(BkNode {
                        word: word.to_string(),
                        children: HashMap::new(),
                    });
                    self.nodes[node].children.insert(d, idx);
                    return true;
                }
            }
        }
    }

    pub fn build<'a>(words: impl IntoIterator<Item = &'a str>) -> (BkTree, IndexBuildStats) {
        let mut tree = BkTree::new();
        let mut stats = IndexBuildStats::default();
        for word in words {
            if word.is_empty() {
                stats.skipped_empty += 1;
            } else if word.chars().count() > MAX_INDEX_WORD_CHARS {
                stats.skipped_long += 1;
            } else if tree.contains(word) {
                stats.duplicates += 1;
            } else if tree.len() >= MAX_INDEX_WORDS {
                stats.skipped_over_cap += 1;
            } else if tree.insert(word) {
                stats.inserted += 1;
            }
        }
        (tree, stats)
    }

    /// All words within `radius` edits of `query` (radius
    /// clamped to 0..=10). Pruning: at a node with distance d
    /// to the query, only children keyed in [d-radius,
    /// d+radius] can contain hits (triangle inequality).
    pub fn search(&self, query: &str, radius: usize) -> IndexReport {
        let radius = radius.min(10);
        let mut report = IndexReport::default();
        if self.nodes.is_empty() || query.chars().count() > MAX_INDEX_WORD_CHARS + radius {
            return report;
        }
        let mut stack: Vec<usize> = vec![0];
        let mut all: Vec<IndexHit> = Vec::new();
        while let Some(idx) = stack.pop() {
            report.visited += 1;
            let node = &self.nodes[idx];
            let d = crate::phonetic::edit_distance(query, &node.word);
            if d <= radius {
                all.push(IndexHit {
                    word: node.word.clone(),
                    distance: d,
                });
            }
            let lo = d.saturating_sub(radius);
            let hi = d.saturating_add(radius);
            // Deterministic traversal order.
            let mut keys: Vec<usize> = node
                .children
                .keys()
                .copied()
                .filter(|k| *k >= lo && *k <= hi)
                .collect();
            keys.sort_unstable();
            for k in keys {
                stack.push(node.children[&k]);
            }
        }
        all.sort_by(|a, b| a.distance.cmp(&b.distance).then(a.word.cmp(&b.word)));
        report.total = all.len();
        if all.len() > MAX_INDEX_HITS {
            report.truncated = true;
            all.truncate(MAX_INDEX_HITS);
        }
        report.hits = all;
        report
    }

    /// Closest word within `max_radius`, if any (ties broken
    /// alphabetically for determinism).
    pub fn nearest(&self, query: &str, max_radius: usize) -> Option<IndexHit> {
        self.search(query, max_radius).hits.into_iter().next()
    }

    /// Tree height (root = 1, empty = 0), computed iteratively
    /// so a degenerate tree cannot overflow the stack.
    pub fn height(&self) -> usize {
        if self.nodes.is_empty() {
            return 0;
        }
        let mut best = 0usize;
        let mut stack: Vec<(usize, usize)> = vec![(0, 1)];
        while let Some((idx, depth)) = stack.pop() {
            best = best.max(depth);
            for &child in self.nodes[idx].children.values() {
                stack.push((child, depth + 1));
            }
        }
        best
    }
}

/// All strings obtained by deleting up to `depth` chars from
/// `word` (including `word` itself at depth 0), deduplicated
/// and sorted. Capped: depth clamped to 3, results to 8,192
/// (enough for every word/query the delete index accepts at
/// depth 3: a 35-char query has 7,176 variants; the old 4,096
/// cap silently dropped variants and broke the index's
/// no-false-negatives guarantee, proof14).
/// Words over 64 chars return only themselves: generating
/// thousands of near-copies of a huge word was an unbounded
/// allocation, and the indexes reject words over
/// [`MAX_INDEX_WORD_CHARS`] anyway.
pub fn deletion_variants(word: &str, depth: usize) -> Vec<String> {
    if word.chars().take(65).count() > 64 {
        return vec![word.to_string()];
    }
    let depth = depth.min(3);
    let mut seen: HashSet<String> = HashSet::new();
    let mut frontier: Vec<String> = vec![word.to_string()];
    seen.insert(word.to_string());
    for _ in 0..depth {
        let mut next: Vec<String> = Vec::new();
        for w in &frontier {
            let chars: Vec<char> = w.chars().collect();
            for i in 0..chars.len() {
                let variant: String = chars[..i].iter().chain(&chars[i + 1..]).collect();
                if seen.insert(variant.clone()) {
                    next.push(variant);
                    if seen.len() >= 8_192 {
                        break;
                    }
                }
            }
            if seen.len() >= 8_192 {
                break;
            }
        }
        frontier = next;
        if frontier.is_empty() {
            break;
        }
    }
    let mut out: Vec<String> = seen.into_iter().collect();
    out.sort();
    out
}

/// SymSpell-style index: every dictionary word is stored under
/// all its deletion variants up to `max_depth`; a query looks
/// up its own variants and verifies candidates with true edit
/// distance. Trades memory (reported via [`DeleteIndex::entry_count`])
/// for near-constant lookup.
pub struct DeleteIndex {
    /// variant -> dictionary word indices
    map: HashMap<String, Vec<usize>>,
    words: Vec<String>,
    word_set: HashSet<String>,
    max_depth: usize,
}

impl DeleteIndex {
    pub fn build<'a>(
        words: impl IntoIterator<Item = &'a str>,
        max_depth: usize,
    ) -> (DeleteIndex, IndexBuildStats) {
        let max_depth = max_depth.min(3);
        let mut index = DeleteIndex {
            map: HashMap::new(),
            words: Vec::new(),
            word_set: HashSet::new(),
            max_depth,
        };
        let mut stats = IndexBuildStats::default();
        let mut entries = 0usize;
        for word in words {
            if word.is_empty() {
                stats.skipped_empty += 1;
                continue;
            }
            if word.chars().count() > MAX_INDEX_WORD_CHARS {
                stats.skipped_long += 1;
                continue;
            }
            if index.word_set.contains(word) {
                stats.duplicates += 1;
                continue;
            }
            if index.words.len() >= MAX_INDEX_WORDS {
                stats.skipped_over_cap += 1;
                continue;
            }
            // Estimate the variant count first (sum of
            // binomial terms, capped like the generator) so
            // over-budget words are skipped without paying
            // to generate thousands of strings.
            let n = word.chars().count();
            let mut estimate = 1usize;
            let mut term = 1usize;
            for k in 1..=max_depth {
                term = term * (n + 1 - k) / k;
                estimate = estimate.saturating_add(term).min(8_192);
            }
            if entries.saturating_add(estimate) > MAX_INDEX_ENTRIES {
                stats.skipped_over_cap += 1;
                continue;
            }
            let variants = deletion_variants(word, max_depth);
            if entries.saturating_add(variants.len()) > MAX_INDEX_ENTRIES {
                // Aggregate entry budget (see the constant):
                // reported as over-cap, never silently stored.
                stats.skipped_over_cap += 1;
                continue;
            }
            entries += variants.len();
            let id = index.words.len();
            index.words.push(word.to_string());
            index.word_set.insert(word.to_string());
            for variant in variants {
                index.map.entry(variant).or_default().push(id);
            }
            stats.inserted += 1;
        }
        (index, stats)
    }

    pub fn len(&self) -> usize {
        self.words.len()
    }

    pub fn is_empty(&self) -> bool {
        self.words.is_empty()
    }

    /// Number of (variant -> word) entries stored: the memory
    /// cost of the index, stated plainly.
    pub fn entry_count(&self) -> usize {
        self.map.values().map(|v| v.len()).sum()
    }

    pub fn variant_count(&self) -> usize {
        self.map.len()
    }

    pub fn max_depth(&self) -> usize {
        self.max_depth
    }

    pub fn contains(&self, word: &str) -> bool {
        self.word_set.contains(word)
    }

    /// Words within `radius` edits (clamped to the index
    /// depth: asking beyond it would silently miss hits, so
    /// the radius is clamped and that is documented here).
    /// Candidates are verified with true edit distance, so
    /// there are no false positives; the deletion-variant
    /// argument guarantees no false negatives within depth.
    pub fn search(&self, query: &str, radius: usize) -> IndexReport {
        let radius = radius.min(self.max_depth);
        let mut report = IndexReport::default();
        if query.chars().count() > MAX_INDEX_WORD_CHARS + radius {
            return report;
        }
        let mut candidates: HashSet<usize> = HashSet::new();
        for variant in deletion_variants(query, radius) {
            if let Some(ids) = self.map.get(&variant) {
                candidates.extend(ids.iter().copied());
            }
        }
        report.visited = candidates.len();
        let mut all: Vec<IndexHit> = Vec::new();
        for id in candidates {
            let word = &self.words[id];
            // Length pre-filter before the DP.
            let wl = word.chars().count();
            let ql = query.chars().count();
            if wl.abs_diff(ql) > radius {
                continue;
            }
            let d = crate::phonetic::edit_distance(query, word);
            if d <= radius {
                all.push(IndexHit {
                    word: word.clone(),
                    distance: d,
                });
            }
        }
        all.sort_by(|a, b| a.distance.cmp(&b.distance).then(a.word.cmp(&b.word)));
        report.total = all.len();
        if all.len() > MAX_INDEX_HITS {
            report.truncated = true;
            all.truncate(MAX_INDEX_HITS);
        }
        report.hits = all;
        report
    }

    pub fn nearest(&self, query: &str, max_radius: usize) -> Option<IndexHit> {
        self.search(query, max_radius).hits.into_iter().next()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- normalization ----

    #[test]
    fn nfd_nfc_round_trip_latin() {
        assert_eq!(to_nfd("caf\u{00E9}"), "cafe\u{0301}");
        assert_eq!(to_nfc("cafe\u{0301}"), "caf\u{00E9}");
        assert_eq!(to_nfd("\u{00C5}ngstr\u{00F6}m"), "A\u{030A}ngstro\u{0308}m");
        assert!(is_normalized("caf\u{00E9}", NormForm::Nfc));
        assert!(!is_normalized("caf\u{00E9}", NormForm::Nfd));
        assert!(canonically_equivalent("\u{00E9}", "e\u{0301}"));
        assert!(!canonically_equivalent("\u{00E9}", "e\u{0300}"));
    }

    #[test]
    fn canonical_singletons_and_exclusions() {
        // Angstrom sign -> Å (NFC) -> A + ring (NFD).
        assert_eq!(to_nfc("\u{212B}"), "\u{00C5}");
        assert_eq!(to_nfd("\u{212B}"), "A\u{030A}");
        // Ohm sign -> Omega.
        assert_eq!(to_nfc("\u{2126}"), "\u{03A9}");
        // U+0340 is composition-excluded: decomposes, never recomposes.
        assert_eq!(to_nfd("\u{0340}"), "\u{0300}");
        assert_eq!(to_nfc("a\u{0340}"), "\u{00E0}");
        // Turkish dotted capital I.
        assert_eq!(to_nfd("\u{0130}"), "I\u{0307}");
        assert_eq!(to_nfc("I\u{0307}"), "\u{0130}");
    }

    #[test]
    fn canonical_ordering_by_class() {
        // 232 (above-right) after 230 in input order must swap.
        assert_eq!(to_nfd("a\u{0315}\u{0300}"), "a\u{0300}\u{0315}");
        // Below mark (220) sorts before above mark (230).
        assert_eq!(to_nfd("a\u{0300}\u{0323}"), "a\u{0323}\u{0300}");
        // Overlay (class 1) sorts first.
        assert_eq!(to_nfd("a\u{0301}\u{0338}"), "a\u{0338}\u{0301}");
        // Equal classes keep input order (stable).
        assert_eq!(to_nfd("a\u{0301}\u{0300}"), "a\u{0301}\u{0300}");
    }

    #[test]
    fn composition_blocking_and_multistep() {
        // C + cedilla + acute composes in two steps to U+1E08.
        assert_eq!(to_nfc("C\u{0327}\u{0301}"), "\u{1E08}");
        assert_eq!(to_nfd("\u{1E08}"), "C\u{0327}\u{0301}");
        // Greek dialytika+tonos.
        assert_eq!(to_nfd("\u{0390}"), "\u{03B9}\u{0308}\u{0301}");
        assert_eq!(to_nfc("\u{03B9}\u{0308}\u{0301}"), "\u{0390}");
        // A mark that cannot compose stays, and does not block a
        // later lower-class mark from being ordered first.
        assert_eq!(to_nfc("a\u{0301}\u{0323}"), "\u{1EA1}\u{0301}");
        // Leading combining marks have no starter: kept as-is.
        assert_eq!(to_nfc("\u{0301}\u{0300}x"), "\u{0301}\u{0300}x");
    }

    #[test]
    fn hangul_algorithmic() {
        // 한 = ᄒ + ᅡ + ᆫ
        assert_eq!(to_nfd("\u{D55C}"), "\u{1112}\u{1161}\u{11AB}");
        assert_eq!(to_nfc("\u{1112}\u{1161}\u{11AB}"), "\u{D55C}");
        // 가 = ᄀ + ᅡ (no trailing jamo)
        assert_eq!(to_nfd("\u{AC00}"), "\u{1100}\u{1161}");
        assert_eq!(to_nfc("\u{1100}\u{1161}"), "\u{AC00}");
        // LV syllable + T jamo composes.
        assert_eq!(to_nfc("\u{AC00}\u{11A8}"), "\u{AC01}");
        let r = normalization_report("\u{D55C}\u{AD6D}");
        assert_eq!(r.hangul_syllables, 2);
        assert!(r.is_nfc && !r.is_nfd);
    }

    #[test]
    fn compatibility_forms() {
        assert_eq!(to_nfkc("\u{FB01}le"), "file");
        assert_eq!(to_nfc("\u{FB01}le"), "\u{FB01}le");
        assert_eq!(to_nfkc("\u{2460}\u{2461}"), "12");
        assert_eq!(to_nfkd("\u{00BD}"), "1\u{2044}2");
        assert_eq!(
            to_nfkc("\u{FF21}\u{FF22}\u{FF23}\u{FF11}\u{FF12}\u{FF13}"),
            "ABC123"
        );
        assert_eq!(to_nfkc("\u{216B}"), "XII");
        assert_eq!(to_nfkc("\u{00B5}"), "\u{03BC}");
        assert_eq!(to_nfkc("a\u{00A0}b"), "a b");
        assert!(compatibly_equivalent("\u{FB01}", "fi"));
        assert!(!canonically_equivalent("\u{FB01}", "fi"));
        // NFKC still composes canonically after compat expansion.
        assert_eq!(to_nfkc("\u{212B}"), "\u{00C5}");
    }

    #[test]
    fn normalization_report_counts() {
        let r = normalization_report("caf\u{00E9} \u{FB01} e\u{0301}");
        assert_eq!(r.precomposed, 1);
        assert_eq!(r.compat_chars, 1);
        assert_eq!(r.combining_marks, 1);
        assert!(!r.is_nfc); // e + acute is not composed
        assert!(!r.summary().is_empty());
        let empty = normalization_report("");
        assert_eq!(empty.chars, 0);
        assert!(empty.is_nfc && empty.is_nfd);
    }

    #[test]
    fn normalization_hostile() {
        // Huge input: returned unchanged, report flags truncation.
        let huge = "a".repeat(MAX_LEAP15_CHARS + 1);
        assert_eq!(normalize(&huge, NormForm::Nfd).len(), huge.len());
        assert!(normalization_report(&huge).truncated);
        // Long combining run in hostile class order stays fast
        // and correctly ordered.
        let mut s = String::from("a");
        for _ in 0..20_000 {
            s.push('\u{0301}'); // class 230
        }
        for _ in 0..20_000 {
            s.push('\u{0323}'); // class 220
        }
        let out = to_nfd(&s);
        let mut chars = out.chars();
        assert_eq!(chars.next(), Some('a'));
        assert_eq!(chars.next(), Some('\u{0323}'));
        assert_eq!(out.chars().count(), 40_001);
        // NULs and controls pass through.
        assert_eq!(to_nfc("a\0b\u{0007}"), "a\0b\u{0007}");
    }

    // ---- word segmentation ----

    fn seg_texts(text: &str) -> Vec<&str> {
        segment_words(text)
            .iter()
            .map(|s| &text[s.start..s.end])
            .collect()
    }

    #[test]
    fn word_segments_basic() {
        assert_eq!(seg_texts("don't stop"), vec!["don't", " ", "stop"]);
        assert_eq!(seg_texts("hello, world"), vec!["hello", ",", " ", "world"]);
        assert_eq!(seg_texts("a  b"), vec!["a", "  ", "b"]);
        assert_eq!(seg_texts("snake_case x"), vec!["snake_case", " ", "x"]);
        assert_eq!(seg_texts("a.b"), vec!["a.b"]);
        assert_eq!(count_words_uax29("one two, three!"), 3);
    }

    #[test]
    fn word_segments_numbers() {
        assert_eq!(seg_texts("3.14"), vec!["3.14"]);
        assert_eq!(seg_texts("1,000,000"), vec!["1,000,000"]);
        assert_eq!(seg_texts("abc123"), vec!["abc123"]);
        assert_eq!(seg_texts("123abc"), vec!["123abc"]);
        let r = word_segment_report("pi is 3.14 roughly");
        assert_eq!(r.words, 3);
        assert_eq!(r.numbers, 1);
    }

    #[test]
    fn word_segments_scripts_and_emoji() {
        assert_eq!(
            seg_texts("\u{30AB}\u{30BF}\u{30AB}\u{30CA}"),
            vec!["\u{30AB}\u{30BF}\u{30AB}\u{30CA}"]
        );
        // Hebrew with embedded double quote stays one word.
        let hebrew = "\u{05D0}\u{05D1}\"\u{05D2}";
        assert_eq!(seg_texts(hebrew), vec![hebrew]);
        // Flag pair is one segment; two flags are two.
        let flag = "\u{1F1FA}\u{1F1F8}";
        assert_eq!(seg_texts(flag), vec![flag]);
        assert_eq!(seg_texts(&format!("{flag}{flag}")).len(), 2);
        // ZWJ family sequence is one segment.
        let family = "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}";
        assert_eq!(seg_texts(family), vec![family]);
        // Combining mark stays with its base letter.
        assert_eq!(seg_texts("cafe\u{0301} x"), vec!["cafe\u{0301}", " ", "x"]);
    }

    #[test]
    fn word_segments_newlines_and_boundaries() {
        assert_eq!(seg_texts("a\r\nb"), vec!["a", "\r\n", "b"]);
        assert_eq!(word_boundaries("ab cd"), vec![0, 2, 3, 5]);
        assert_eq!(next_word_boundary("ab cd", 0), Some(2));
        assert_eq!(next_word_boundary("ab cd", 2), Some(3));
        assert_eq!(next_word_boundary("ab cd", 5), None);
        assert_eq!(prev_word_boundary("ab cd", 5), Some(3));
        assert_eq!(prev_word_boundary("ab cd", 0), None);
        assert_eq!(word_at("hello, world", 8), Some((7, 12)));
        assert_eq!(word_at("hello, world", 5), None); // comma
        assert_eq!(word_at("hello, world", 12), Some((7, 12)));
        // Offset inside a multibyte char snaps, never panics.
        assert_eq!(word_at("caf\u{00E9} x", 4), Some((0, 5)));
        assert_eq!(word_at("", 0), None);
        assert!(segment_words("").is_empty());
    }

    // ---- display width ----

    #[test]
    fn char_and_string_width() {
        use AmbiguousWidth::*;
        assert_eq!(display_char_width('a', Narrow), 1);
        assert_eq!(display_char_width('\u{3042}', Narrow), 2); // あ
        assert_eq!(display_char_width('\u{FF21}', Narrow), 2); // Ａ
        assert_eq!(display_char_width('\u{0301}', Narrow), 0);
        assert_eq!(display_char_width('\u{200D}', Narrow), 0);
        assert_eq!(display_char_width('\u{0007}', Narrow), 0);
        assert_eq!(display_char_width('\u{03B1}', Narrow), 1); // α ambiguous
        assert_eq!(display_char_width('\u{03B1}', Wide), 2);
        assert_eq!(string_width("a\u{3042}b", Narrow), 4);
        assert_eq!(string_width("e\u{0301}", Narrow), 1);
        assert_eq!(string_width("\u{1F1FA}\u{1F1F8}", Narrow), 2); // flag
        assert_eq!(string_width("", Narrow), 0);
    }

    #[test]
    fn tabs_and_width_report() {
        use AmbiguousWidth::*;
        assert_eq!(width_with_tabs("a\tb", 4, Narrow), 5);
        assert_eq!(width_with_tabs("ab\nabcd", 4, Narrow), 4);
        assert_eq!(width_with_tabs("\t", 8, Narrow), 8);
        assert_eq!(expand_tabs("a\tb", 4, Narrow).unwrap(), "a   b");
        assert_eq!(
            expand_tabs("\u{3042}\tb", 4, Narrow).unwrap(),
            "\u{3042}  b"
        );
        // tab_width 0 clamps instead of dividing by zero.
        assert_eq!(width_with_tabs("a\tb", 0, Narrow), 3);
        let r = width_report("\u{3042}\u{3044}\nabc\t", 4);
        assert_eq!(r.lines, 2);
        assert_eq!(r.wide_chars, 2);
        assert_eq!(r.tabs, 1);
        assert_eq!(r.max_width, 4);
    }

    #[test]
    fn truncate_and_pad() {
        use AmbiguousWidth::*;
        assert_eq!(
            truncate_to_width("abcdef", 4, "\u{2026}", Narrow),
            "abc\u{2026}"
        );
        assert_eq!(truncate_to_width("abc", 4, "\u{2026}", Narrow), "abc");
        // CJK cluster that straddles the budget is dropped whole.
        assert_eq!(
            truncate_to_width("\u{3042}\u{3044}\u{3046}\u{3048}", 5, "\u{2026}", Narrow),
            "\u{3042}\u{3044}\u{2026}"
        );
        // Combining cluster is never split.
        assert_eq!(
            truncate_to_width("e\u{0301}xyz", 2, "\u{2026}", Narrow),
            "e\u{0301}\u{2026}"
        );
        assert_eq!(truncate_to_width("abcdef", 0, "\u{2026}", Narrow), "");
        assert_eq!(truncate_to_width("abcdef", 2, "...", Narrow), "..");
        assert_eq!(pad_to_width("ab", 5, Align::Left, ' ', Narrow), "ab   ");
        assert_eq!(pad_to_width("ab", 5, Align::Right, ' ', Narrow), "   ab");
        assert_eq!(pad_to_width("ab", 5, Align::Center, ' ', Narrow), " ab  ");
        assert_eq!(
            pad_to_width("\u{3042}", 4, Align::Left, '.', Narrow),
            "\u{3042}.."
        );
        assert_eq!(
            pad_to_width("abcdef", 3, Align::Left, ' ', Narrow),
            "abcdef"
        );
    }

    #[test]
    fn align_columns_by_display_width() {
        use AmbiguousWidth::*;
        let rows = vec![
            vec!["a".to_string(), "bb".to_string()],
            vec!["ccc".to_string(), "d".to_string()],
        ];
        assert_eq!(
            align_columns_width(&rows, &[Align::Left, Align::Left], " ", Narrow),
            vec!["a   bb".to_string(), "ccc d".to_string()]
        );
        // CJK cell (width 2, 1 char) aligns with ASCII width-2 cell.
        let rows = vec![
            vec!["\u{3042}".to_string(), "x".to_string()],
            vec!["ab".to_string(), "y".to_string()],
        ];
        assert_eq!(
            align_columns_width(&rows, &[], " ", Narrow),
            vec!["\u{3042} x".to_string(), "ab y".to_string()]
        );
        // Ragged rows and right alignment.
        let rows = vec![
            vec!["1".to_string()],
            vec!["22".to_string(), "z".to_string()],
        ];
        assert_eq!(
            align_columns_width(&rows, &[Align::Right, Align::Left], "|", Narrow),
            vec![" 1|".to_string(), "22|z".to_string()]
        );
    }

    // ---- Aho-Corasick ----

    #[test]
    fn ac_classic_overlaps() {
        let ac = AhoCorasick::build(&["he", "she", "his", "hers"], AcOptions::default()).unwrap();
        let r = ac.search("ushers");
        let got: Vec<(usize, usize, usize)> = r
            .matches
            .iter()
            .map(|m| (m.pattern, m.start, m.end))
            .collect();
        // Sorted by start, longest first: she@1, hers@2, he@2.
        assert_eq!(got, vec![(1, 1, 4), (3, 2, 6), (0, 2, 4)]);
        assert_eq!(r.total, 3);
        assert_eq!(r.per_pattern, vec![1, 1, 0, 1]);
    }

    #[test]
    fn ac_suffix_and_overlap_counts() {
        let ac = AhoCorasick::build(&["a", "aa", "aaa"], AcOptions::default()).unwrap();
        assert_eq!(ac.count("aaa"), 6);
        let ac = AhoCorasick::build(&["aa"], AcOptions::default()).unwrap();
        assert_eq!(ac.count("aaaa"), 3);
        assert_eq!(ac.count(""), 0);
        assert_eq!(ac.count("b"), 0);
    }

    #[test]
    fn ac_options_and_validation() {
        let ci = AcOptions {
            ascii_case_insensitive: true,
            whole_word: false,
        };
        let ac = AhoCorasick::build(&["Hello"], ci).unwrap();
        assert_eq!(ac.count("hELLO hello HELLO"), 3);
        let ww = AcOptions {
            ascii_case_insensitive: false,
            whole_word: true,
        };
        let ac = AhoCorasick::build(&["cat"], ww).unwrap();
        assert_eq!(ac.count("cat scatter cat. cat_cat"), 2);
        // Duplicates (after folding) are skipped, not errors.
        let ac = AhoCorasick::build(&["Cat", "cat", "CAT"], ci).unwrap();
        assert_eq!(ac.pattern_count(), 1);
        assert_eq!(ac.duplicates_skipped, 2);
        assert!(AhoCorasick::build(&[], AcOptions::default()).is_err());
        assert!(AhoCorasick::build(&[""], AcOptions::default()).is_err());
        let many: Vec<String> = (0..=MAX_AC_PATTERNS).map(|i| i.to_string()).collect();
        let refs: Vec<&str> = many.iter().map(|s| s.as_str()).collect();
        assert!(AhoCorasick::build(&refs, AcOptions::default()).is_err());
    }

    #[test]
    fn ac_multibyte_and_replace() {
        let ac = AhoCorasick::build(&["caf\u{00E9}", "\u{2615}"], AcOptions::default()).unwrap();
        let text = "un caf\u{00E9} \u{2615}!";
        let r = ac.search(text);
        assert_eq!(r.total, 2);
        assert_eq!(&text[r.matches[0].start..r.matches[0].end], "caf\u{00E9}");
        assert_eq!(&text[r.matches[1].start..r.matches[1].end], "\u{2615}");
        // Leftmost-longest replace.
        let ac = AhoCorasick::build(&["he", "hello"], AcOptions::default()).unwrap();
        let rep = ac.replace_all("hello he", &["HE", "HELLO"]).unwrap();
        assert_eq!(rep.output, "HELLO HE");
        assert_eq!(rep.replacements_made, 2);
        assert!(ac.replace_all("hello", &["only-one"]).is_err());
        // Convenience wrapper.
        let r = multi_search("abcabc", &["abc", "bc"], AcOptions::default()).unwrap();
        assert_eq!(r.total, 4);
    }

    // ---- codecs ----

    #[test]
    fn punycode_vectors() {
        assert_eq!(punycode_encode("b\u{00FC}cher").unwrap(), "bcher-kva");
        assert_eq!(punycode_encode("m\u{00FC}nchen").unwrap(), "mnchen-3ya");
        assert_eq!(
            punycode_encode("\u{65E5}\u{672C}\u{8A9E}").unwrap(),
            "wgv71a119e"
        );
        assert_eq!(punycode_encode("\u{2603}").unwrap(), "n3h");
        assert_eq!(punycode_encode("\u{4F8B}\u{3048}").unwrap(), "r8jz45g");
        assert_eq!(punycode_encode("abc").unwrap(), "abc");
        for label in [
            "b\u{00FC}cher",
            "\u{65E5}\u{672C}\u{8A9E}",
            "\u{2603}",
            "caf\u{00E9}",
        ] {
            let enc = punycode_encode(label).unwrap();
            assert_eq!(punycode_decode(&enc).unwrap(), label);
        }
        assert_eq!(punycode_decode("bcher-kva").unwrap(), "b\u{00FC}cher");
    }

    #[test]
    fn punycode_hostile() {
        assert!(punycode_decode("bcher-kva!").is_err());
        assert!(punycode_decode("\u{00FC}cher").is_err()); // non-ASCII
        assert!(punycode_decode(&"z".repeat(200)).is_err());
        assert!(punycode_decode("999999999999999999").is_err());
        assert!(punycode_encode(&"a".repeat(300)).is_err());
        assert!(punycode_encode("bad\u{0007}label").is_err());
        // Random-ish ASCII never panics the decoder.
        let mut state = 0x1234_5678u32;
        for _ in 0..500 {
            let mut s = String::new();
            for _ in 0..20 {
                state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                s.push((b'a' + (state >> 24) as u8 % 26) as char);
            }
            let _ = punycode_decode(&s);
        }
    }

    #[test]
    fn idna_labels_and_domains() {
        assert_eq!(idna_encode_label("example").unwrap(), "example");
        assert_eq!(idna_encode_label("b\u{00FC}cher").unwrap(), "xn--bcher-kva");
        assert_eq!(idna_decode_label("xn--bcher-kva").unwrap(), "b\u{00FC}cher");
        assert_eq!(
            idna_encode_domain("b\u{00FC}cher.de").unwrap(),
            "xn--bcher-kva.de"
        );
        assert_eq!(
            idna_decode_domain("xn--wgv71a119e.jp").unwrap(),
            "\u{65E5}\u{672C}\u{8A9E}.jp"
        );
        assert_eq!(idna_encode_domain("example.com.").unwrap(), "example.com.");
        // Decomposed input is NFC-normalized before encoding.
        assert_eq!(
            idna_encode_label("bu\u{0308}cher").unwrap(),
            "xn--bcher-kva"
        );
        for bad in ["", "-bad", "bad-", "bad_label", "bad label", "a..b"] {
            assert!(idna_encode_label(bad).is_err(), "{bad}");
        }
        assert!(idna_encode_domain("a..b").is_err());
        assert!(idna_decode_label("xn--").is_err());
        assert!(idna_decode_label("-bad").is_err());
    }

    #[test]
    fn percent_codec() {
        assert_eq!(
            percent_encode("a b/c?d", PercentSet::Unreserved).unwrap(),
            "a%20b%2Fc%3Fd"
        );
        assert_eq!(
            percent_encode("caf\u{00E9}", PercentSet::Unreserved).unwrap(),
            "caf%C3%A9"
        );
        assert_eq!(percent_encode("a!b", PercentSet::Component).unwrap(), "a!b");
        assert_eq!(
            percent_encode("a!b", PercentSet::Unreserved).unwrap(),
            "a%21b"
        );
        assert_eq!(percent_decode("%41%42").unwrap(), b"AB");
        assert_eq!(percent_decode_utf8("caf%C3%A9").unwrap(), "caf\u{00E9}");
        assert_eq!(percent_decode("a+b").unwrap(), b"a+b");
        assert_eq!(percent_decode_form("a+b").unwrap(), b"a b");
        assert!(percent_decode("%2").is_err());
        assert!(percent_decode("%zz").is_err());
        assert!(percent_decode("100%").is_err());
        assert!(percent_decode_utf8("%FF").is_err());
    }

    #[test]
    fn base64_vectors_and_strictness() {
        for (raw, enc) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64_encode(raw.as_bytes(), false, true).unwrap(), enc);
            assert_eq!(base64_decode(enc, false).unwrap(), raw.as_bytes());
        }
        assert_eq!(base64_encode(&[0xFB, 0xFF], false, true).unwrap(), "+/8=");
        assert_eq!(base64_encode(&[0xFB, 0xFF], true, true).unwrap(), "-_8=");
        assert_eq!(base64_encode(b"f", true, false).unwrap(), "Zg");
        assert_eq!(base64_decode("Zg", false).unwrap(), b"f");
        assert!(base64_decode("Zg=", false).is_err()); // wrong padding
        assert!(base64_decode("Z===", false).is_err());
        assert!(base64_decode("Zg== ", false).is_err()); // whitespace
        assert!(base64_decode("Zh==", false).is_err()); // trailing bits
        assert!(base64_decode("Z", false).is_err());
        assert!(base64_decode("-_8=", false).is_err()); // wrong alphabet
        assert_eq!(base64_decode("-_8=", true).unwrap(), vec![0xFB, 0xFF]);
        // Binary round-trip.
        let data: Vec<u8> = (0..=255u8).collect();
        let enc = base64_encode(&data, true, false).unwrap();
        assert_eq!(base64_decode(&enc, true).unwrap(), data);
    }

    #[test]
    fn hex_codec() {
        assert_eq!(
            hex_encode(&[0xDE, 0xAD, 0xBE, 0xEF], false).unwrap(),
            "deadbeef"
        );
        assert_eq!(hex_encode(&[0xDE, 0xAD], true).unwrap(), "DEAD");
        assert_eq!(
            hex_decode("deadBEEF").unwrap(),
            vec![0xDE, 0xAD, 0xBE, 0xEF]
        );
        assert_eq!(hex_decode("").unwrap(), Vec::<u8>::new());
        assert!(hex_decode("abc").is_err());
        assert!(hex_decode("zz").is_err());
    }

    // ---- spell indexes ----

    const DICT: &[&str] = &["cat", "bat", "cats", "cut", "dog", "catalog", "scatter"];

    #[test]
    fn bk_tree_search() {
        let (tree, stats) = BkTree::build(DICT.iter().copied());
        assert_eq!(stats.inserted, DICT.len());
        assert_eq!(tree.len(), DICT.len());
        assert!(tree.contains("cat"));
        assert!(!tree.contains("catsup"));
        let r = tree.search("cat", 1);
        let got: Vec<(&str, usize)> = r
            .hits
            .iter()
            .map(|h| (h.word.as_str(), h.distance))
            .collect();
        assert_eq!(got, vec![("cat", 0), ("bat", 1), ("cats", 1), ("cut", 1)]);
        assert!(r.visited <= tree.len());
        assert_eq!(tree.nearest("cta", 2).unwrap().word, "cat");
        assert!(tree.nearest("zzzzzz", 1).is_none());
        assert!(tree.height() >= 1);
        // Radius clamps; overlong query is empty, not a panic.
        assert_eq!(tree.search("cat", 99).total, tree.search("cat", 10).total);
        assert_eq!(tree.search(&"x".repeat(100), 2).total, 0);
        let empty = BkTree::new();
        assert_eq!(empty.search("cat", 2).total, 0);
        assert_eq!(empty.height(), 0);
    }

    #[test]
    fn bk_tree_build_stats() {
        let long = "x".repeat(MAX_INDEX_WORD_CHARS + 1);
        let (tree, stats) = BkTree::build(["cat", "cat", "", long.as_str(), "dog"]);
        assert_eq!(stats.inserted, 2);
        assert_eq!(stats.duplicates, 1);
        assert_eq!(stats.skipped_empty, 1);
        assert_eq!(stats.skipped_long, 1);
        assert_eq!(tree.len(), 2);
        let mut tree = BkTree::new();
        assert!(tree.insert("one"));
        assert!(!tree.insert("one"));
        assert!(!tree.insert(""));
    }

    #[test]
    fn deletion_variants_and_index() {
        assert_eq!(deletion_variants("cat", 0), vec!["cat"]);
        assert_eq!(deletion_variants("cat", 1), vec!["at", "ca", "cat", "ct"]);
        assert_eq!(deletion_variants("aaa", 1), vec!["aa", "aaa"]);
        let (index, stats) = DeleteIndex::build(DICT.iter().copied(), 2);
        assert_eq!(stats.inserted, DICT.len());
        assert!(index.entry_count() > index.len());
        let r = index.search("cat", 1);
        let got: Vec<(&str, usize)> = r
            .hits
            .iter()
            .map(|h| (h.word.as_str(), h.distance))
            .collect();
        assert_eq!(got, vec![("cat", 0), ("bat", 1), ("cats", 1), ("cut", 1)]);
        assert_eq!(index.nearest("cta", 2).unwrap().word, "cat");
        assert!(index.contains("dog"));
        // Radius beyond index depth clamps to depth.
        assert_eq!(index.search("cat", 9).total, index.search("cat", 2).total);
    }

    #[test]
    fn indexes_match_brute_force() {
        // Deterministic pseudo-random dictionary over a small
        // alphabet, so near neighbours are plentiful.
        let mut state = 0x9E37_79B9u32;
        let mut next = move || {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            (state >> 24) as usize
        };
        let mut words: Vec<String> = Vec::new();
        for _ in 0..400 {
            let len = 3 + next() % 6;
            let word: String = (0..len)
                .map(|_| (b'a' + (next() % 6) as u8) as char)
                .collect();
            words.push(word);
        }
        let (bk, _) = BkTree::build(words.iter().map(|s| s.as_str()));
        let (del, _) = DeleteIndex::build(words.iter().map(|s| s.as_str()), 2);
        for query in ["abc", "fedcba", "aaaa", "cab", "defed"] {
            for radius in [0usize, 1, 2] {
                let mut brute: Vec<(String, usize)> = Vec::new();
                let mut seen = HashSet::new();
                for w in &words {
                    if !seen.insert(w.clone()) {
                        continue;
                    }
                    let d = crate::phonetic::edit_distance(query, w);
                    if d <= radius {
                        brute.push((w.clone(), d));
                    }
                }
                brute.sort_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0)));
                let bk_hits: Vec<(String, usize)> = bk
                    .search(query, radius)
                    .hits
                    .iter()
                    .map(|h| (h.word.clone(), h.distance))
                    .collect();
                let del_hits: Vec<(String, usize)> = del
                    .search(query, radius)
                    .hits
                    .iter()
                    .map(|h| (h.word.clone(), h.distance))
                    .collect();
                assert_eq!(bk_hits, brute, "bk {query} r{radius}");
                assert_eq!(del_hits, brute, "del {query} r{radius}");
            }
        }
    }

    #[test]
    fn summaries_are_counts_only() {
        // Agent-facing summaries must not embed document text.
        let secret = "secretword";
        assert!(!normalization_report(secret).summary().contains(secret));
        assert!(!word_segment_report(secret).summary().contains(secret));
        assert!(!width_report(secret, 4).summary().contains(secret));
        let ac = AhoCorasick::build(&[secret], AcOptions::default()).unwrap();
        assert!(!ac.search(secret).summary().contains(secret));
    }

    #[test]
    fn proof6_pad_align_and_index_amplification_bounded() {
        // Width arithmetic overflowed / allocated without cap.
        let padded = pad_to_width("é", usize::MAX, Align::Left, ' ', AmbiguousWidth::Narrow);
        assert_eq!(padded.chars().count(), MAX_LEAP15_CHARS);
        // Missing cells were padded to a hostile column width
        // for every row: output amplification.
        let mut rows: Vec<Vec<String>> = vec![vec!["a".repeat(50_000); 64]];
        rows.extend((0..19).map(|_| Vec::new()));
        let out = align_columns_width(&rows, &[], " ", AmbiguousWidth::Narrow);
        let total: usize = out.iter().map(|r| r.len()).sum();
        assert!(total < 20 * 1024 * 1024, "aligned output {total} bytes");
        // Deletion variants of a huge word copied it thousands
        // of times; overlong words now return only themselves.
        let huge = "a".repeat(100_000);
        assert_eq!(deletion_variants(&huge, 3), vec![huge]);
        // Index build had no aggregate entry budget: 300
        // distinct 32-char words at depth 3 stored ~1.2M entries.
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (b'a' + (state % 26) as u8) as char
        };
        let words: Vec<String> = (0..300)
            .map(|_| (0..32).map(|_| next()).collect())
            .collect();
        let (index, stats) = DeleteIndex::build(words.iter().map(|w| w.as_str()), 3);
        assert!(
            index.entry_count() <= MAX_INDEX_ENTRIES,
            "{}",
            index.entry_count()
        );
        assert!(stats.skipped_over_cap > 0);
    }

    #[test]
    fn proof6_ac_replace_all_not_silently_partial() {
        // Past the stored-match cap the old code returned Ok
        // with the tail unreplaced.
        let ac = AhoCorasick::build(&["a"], AcOptions::default()).unwrap();
        assert!(ac.replace_all(&"a".repeat(200_000), &["b"]).is_err());
        // Replacement amplification had no output budget.
        assert!(ac
            .replace_all(&"a".repeat(1_000), &[&"x".repeat(20_000)])
            .is_err());
        let ok = ac.replace_all("aaa", &["b"]).unwrap();
        assert_eq!(ok.output, "bbb");
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_delete_index_radius3_no_false_negative() {
        let word = "abcdefghijklmnopqrstuvwxyzABCDEF";
        let (index, stats) = DeleteIndex::build([word], 3);
        assert_eq!(stats.inserted, 1);
        let report = index.search("abcdefghijklmnopqrstuvwxyzABC", 3);
        assert_eq!(report.total, 1, "hits {:?}", report.hits);
        assert_eq!(report.hits[0].distance, 3);
    }
    #[test]
    fn proof14_is_normalized_over_cap_fails_closed() {
        let text = "e\u{301}".repeat(600_000);
        assert!(!is_normalized(&text, NormForm::Nfc));
        let text = "a".repeat(MAX_LEAP15_CHARS + 1);
        assert!(!is_normalized(&text, NormForm::Nfc));
    }
}
