//! ToUnicode CMap parsing (PDF 32000-1 §9.10.3): the mapping
//! from a font's character codes to Unicode, embedded by the
//! producer as a `/ToUnicode` stream on the font dictionary.
//!
//! This is what makes text extraction/search work for CID-keyed
//! fonts (Type0/CIDFont, the common case for subset embedded
//! fonts): their content-stream strings hold 2-byte (sometimes
//! 1- or 4-byte) character codes that are meaningless as bytes
//! and only become text through this map. Simple fonts may carry
//! one too.
//!
//! Supported, per spec:
//! - `begincodespacerange` — code lengths and valid ranges
//!   (mixed 1-/2-byte codespaces disambiguate by range).
//! - `beginbfchar` — one code to a UTF-16BE destination string
//!   (multi-codepoint destinations such as the "fi" ligature
//!   and surrogate pairs included).
//! - `beginbfrange` — sequential destinations (`<lo> <hi>
//!   <dst>` increments the destination) and array destinations
//!   (`<lo> <hi> [<d1> <d2> ...]`).
//!
//! Hostile-input caps: a CMap is producer-supplied data, so total
//! expanded entries and destination lengths are bounded; a
//! `<0000> <FFFFFFFF>` range cannot exhaust memory. Entries past
//! the cap are dropped (extraction then shows U+FFFD for those
//! codes rather than inventing text).

use std::collections::{HashMap, HashSet};

/// Hard cap on expanded mappings (a 2-byte CID space is 65536;
/// this leaves room for several codespaces, nothing unbounded).
const MAX_ENTRIES: usize = 262_144;
/// Longest destination we accept, in UTF-16 code units.
const MAX_DST_UNITS: usize = 32;
/// Codespace ranges retained. `decode` scans them per glyph,
/// so an unbounded list (millions of planted ranges in a
/// 64 MiB stream) makes extraction quadratic.
const MAX_CODESPACES: usize = 1024;
/// Bytes retained per hex/literal token. Sources are at most
/// 4 bytes and destinations at most `MAX_DST_UNITS` UTF-16
/// units (64 bytes); retaining a megabyte-long planted token
/// whole only to reject it in `insert` is the allocation the
/// cap exists to prevent. Oversize tokens keep a marker
/// length past every legal use, so they are dropped, never
/// truncated into a valid-looking mapping.
const MAX_TOKEN_BYTES: usize = 128;
/// Tokens retained from one CMap stream. The entry cap alone
/// does not bound tokenisation: a 64 MiB stream of `<00>`
/// fragments is millions of heap tokens before the parser
/// drops a single entry. A full legitimate map needs at most
/// ~2 tokens per entry plus codespaces, so this is generous;
/// mappings past the cap are dropped like entries past
/// `MAX_ENTRIES`.
const MAX_TOKENS: usize = 1_200_000;
/// Decoded-text cap for one `decode` call: a destination can
/// expand one source byte to `MAX_DST_UNITS` UTF-16 units, so
/// output is not bounded by input size.
const MAX_DECODED_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Debug, Default)]
pub struct ToUnicode {
    /// (code byte length, code value) -> Unicode text.
    map: HashMap<(u8, u32), String>,
    /// Codes with two differing destinations: ambiguous,
    /// decode as U+FFFD and never remint from a later entry.
    poisoned: HashSet<(u8, u32)>,
    /// (byte length, low, high) from begincodespacerange.
    codespaces: Vec<(u8, u32, u32)>,
    /// Distinct code lengths seen, longest first.
    code_lengths: Vec<u8>,
}

impl ToUnicode {
    /// Build a single-byte map (simple-font `/Encoding`
    /// fallback): every code is one byte, codespace 0..=255.
    pub fn from_single_byte(entries: &[(u8, String)]) -> Self {
        let mut map = ToUnicode::default();
        map.codespaces.push((1, 0, 255));
        for (code, text) in entries {
            if !text.is_empty() && text.chars().count() <= MAX_DST_UNITS {
                map.insert(&[*code], &text.encode_utf16().collect::<Vec<_>>());
            }
        }
        map
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Decode a content-stream string's raw bytes through this
    /// map. Unmapped codes become U+FFFD (honest "unknown
    /// glyph") instead of the raw-code gibberish extraction
    /// produced before CMaps were applied.
    pub fn decode(&self, bytes: &[u8]) -> String {
        self.decode_capped(bytes).0
    }

    /// [`decode`](Self::decode) plus a truncation flag:
    /// `true` when the decoded-text cap stopped decoding
    /// with input bytes left, so callers need not present
    /// a capped prefix as the complete text.
    pub fn decode_capped(&self, bytes: &[u8]) -> (String, bool) {
        let mut out = String::new();
        let mut i = 0;
        while i < bytes.len() {
            let mut chosen: Option<(u8, &String)> = None;
            for &len in &self.code_lengths {
                let len = len as usize;
                if len == 0 || i + len > bytes.len() {
                    continue;
                }
                let code = code_value(&bytes[i..i + len]);
                if !self.in_codespace(len as u8, code) {
                    continue;
                }
                if let Some(text) = self.map.get(&(len as u8, code)) {
                    chosen = Some((len as u8, text));
                    break;
                }
            }
            match chosen {
                Some((len, text)) => {
                    if out.len() + text.len() > MAX_DECODED_BYTES {
                        return (out, true);
                    }
                    out.push_str(text);
                    i += len as usize;
                }
                None => {
                    if out.len() + '\u{fffd}'.len_utf8() > MAX_DECODED_BYTES {
                        return (out, true);
                    }
                    // Advance by the longest plausible code so one
                    // unknown glyph yields one replacement char,
                    // not one per byte.
                    let step = self
                        .code_lengths
                        .iter()
                        .copied()
                        .find(|&len| {
                            let len = len as usize;
                            len > 0
                                && i + len <= bytes.len()
                                && self.in_codespace(len as u8, code_value(&bytes[i..i + len]))
                        })
                        // A code in a codespace gap is still
                        // one glyph of the longest declared
                        // length, not one replacement per byte.
                        .or_else(|| {
                            self.code_lengths
                                .iter()
                                .copied()
                                .find(|&len| len > 0 && i + len as usize <= bytes.len())
                        })
                        .unwrap_or(1);
                    out.push('\u{fffd}');
                    i += step as usize;
                }
            }
        }
        (out, false)
    }

    fn in_codespace(&self, len: u8, code: u32) -> bool {
        // No declared codespace: any code of a mapped length is
        // plausible (some producers omit the section).
        if self.codespaces.is_empty() {
            return true;
        }
        // Ranges are merged and sorted by (len, lo) at parse
        // time (from_single_byte holds one range), so binary
        // search instead of scanning up to MAX_CODESPACES
        // ranges per glyph per code length.
        let idx = self
            .codespaces
            .partition_point(|&(l, lo, _)| (l, lo) <= (len, code));
        match idx.checked_sub(1) {
            Some(i) => {
                let (l, lo, hi) = self.codespaces[i];
                l == len && (lo..=hi).contains(&code)
            }
            None => false,
        }
    }

    fn insert(&mut self, src: &[u8], dst_units: &[u16]) {
        if src.is_empty() || src.len() > 4 {
            return;
        }
        let len = src.len() as u8;
        // Register the code length even when the destination
        // is rejected (empty/odd/oversize): decode must step
        // over the whole code (one U+FFFD), not emit one per
        // byte.
        if !self.code_lengths.contains(&len) {
            self.code_lengths.push(len);
            self.code_lengths.sort_unstable_by(|a, b| b.cmp(a));
        }
        if dst_units.is_empty() || dst_units.len() > MAX_DST_UNITS {
            return;
        }
        let key = (len, code_value(src));
        if self.poisoned.contains(&key) {
            return;
        }
        // The entry cap bounds new codes; an identical
        // duplicate stays possible at the cap.
        if self.map.len() >= MAX_ENTRIES && !self.map.contains_key(&key) {
            return;
        }
        // A producer-supplied destination must not inject
        // control characters (ESC, NUL, C1) into extracted
        // text; tab/newline/CR are legitimate text.
        let text: String = String::from_utf16_lossy(dst_units)
            .chars()
            .map(|c| {
                // Bidi overrides/isolates and other format
                // characters are not `is_control`, but in
                // extracted text they reorder what a reader
                // sees versus what search/copy returns.
                // ZWNJ/ZWJ stay: they are legitimate in
                // Arabic/Indic-script text.
                let spoofing_format = matches!(c,
                    '\u{061c}' | '\u{180e}' | '\u{200b}' | '\u{200e}' | '\u{200f}'
                    | '\u{202a}'..='\u{202e}' | '\u{2060}' | '\u{2066}'..='\u{2069}'
                    | '\u{206a}'..='\u{206f}' | '\u{feff}'
                    | '\u{e0001}' | '\u{e0020}'..='\u{e007f}');
                if spoofing_format || (c.is_control() && !matches!(c, '\t' | '\n' | '\r')) {
                    '\u{fffd}'
                } else {
                    c
                }
            })
            .collect();
        match self.map.get(&key) {
            // Identical duplicate: unambiguous, keep it.
            Some(existing) if *existing == text => {}
            // Differing duplicate: last-wins would make the
            // extracted text depend on which entry a reader
            // honours. Poison the code instead.
            Some(_) => {
                self.map.remove(&key);
                self.poisoned.insert(key);
            }
            None => {
                self.map.insert(key, text);
            }
        }
    }
}

fn code_value(bytes: &[u8]) -> u32 {
    bytes.iter().fold(0u32, |v, &b| (v << 8) | b as u32)
}

fn code_bytes(len: usize, value: u32) -> Vec<u8> {
    (0..len)
        .rev()
        .map(|shift| (value >> (shift * 8)) as u8)
        .collect()
}

/// UTF-16BE bytes -> code units. An odd byte count is not
/// UTF-16BE: return empty (destination rejected, code
/// decodes as U+FFFD) instead of silently dropping the
/// trailing byte and decoding a different character.
fn utf16_units(bytes: &[u8]) -> Vec<u16> {
    if bytes.len() % 2 != 0 {
        return Vec::new();
    }
    bytes
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect()
}

/// Destination for `offset` into a sequential bfrange: the base
/// destination treated as a big-endian number over its UTF-16
/// code units, plus the offset (spec §9.10.3). Carry propagates
/// left, so <00FF> + 1 is <0100>; a surrogate-pair base advances
/// its low surrogate, which is how producers enumerate e.g.
/// emoji ranges.
fn dst_plus(base: &[u16], offset: u32) -> Vec<u16> {
    let mut units = base.to_vec();
    let mut carry = offset;
    for unit in units.iter_mut().rev() {
        let sum = *unit as u32 + (carry & 0xffff);
        *unit = (sum & 0xffff) as u16;
        carry = (carry >> 16) + (sum >> 16);
        if carry == 0 {
            break;
        }
    }
    units
}

// ------------------------------------------------------------ parsing

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Hex(Vec<u8>),
    Word(String),
    OpenArray,
    CloseArray,
}

fn tokenize(data: &[u8]) -> Vec<Tok> {
    let mut toks = Vec::new();
    let mut i = 0;
    while i < data.len() && toks.len() < MAX_TOKENS {
        match data[i] {
            b'%' => {
                while i < data.len() && data[i] != b'\n' {
                    i += 1;
                }
            }
            b'<' if data.get(i + 1) == Some(&b'<') => {
                // Dictionary brackets inside a CMap stream header
                // region; not part of the mapping grammar.
                toks.push(Tok::Word("<<".into()));
                i += 2;
            }
            b'>' if data.get(i + 1) == Some(&b'>') => {
                toks.push(Tok::Word(">>".into()));
                i += 2;
            }
            b'<' => {
                let close = data[i..].iter().position(|&c| c == b'>').map(|e| i + e);
                let end = close.unwrap_or(data.len());
                let raw = &data[i + 1..end];
                // Count digits before decoding: decoding a
                // megabyte token only to reject it is the
                // allocation the cap exists to prevent.
                // Hex junk was filtered out, minting a
                // mapping from digits never written as one
                // token, and an unterminated token was
                // accepted whole: both keep the oversize
                // marker and are dropped downstream.
                let digits = raw.iter().filter(|b| b.is_ascii_hexdigit()).count();
                let junk = !raw
                    .iter()
                    .all(|b| b.is_ascii_hexdigit() || b.is_ascii_whitespace());
                toks.push(Tok::Hex(
                    if close.is_none() || junk || digits > MAX_TOKEN_BYTES * 2 {
                        vec![0; MAX_TOKEN_BYTES + 1]
                    } else {
                        crate::scan::decode_hex_bytes(raw)
                    },
                ));
                i = (end + 1).min(data.len());
            }
            b'(' => {
                // Literal-string destination (rare; spec says hex,
                // but a few producers emit UTF-16BE literals).
                // Bounded scan: retain at most the cap, count
                // the rest, never materialise a giant literal.
                let (bytes, used) = read_literal_bounded(data, i + 1);
                toks.push(Tok::Hex(bytes));
                i += 1 + used;
            }
            b'[' => {
                toks.push(Tok::OpenArray);
                i += 1;
            }
            b']' => {
                toks.push(Tok::CloseArray);
                i += 1;
            }
            b if b.is_ascii_whitespace() => i += 1,
            _ => {
                let start = i;
                while i < data.len()
                    && !data[i].is_ascii_whitespace()
                    && !matches!(data[i], b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'%')
                {
                    i += 1;
                }
                if start == i {
                    i += 1; // stray delimiter byte; never spin
                } else {
                    toks.push(Tok::Word(
                        String::from_utf8_lossy(&data[start..i.min(start + 64)]).into_owned(),
                    ));
                }
            }
        }
    }
    toks
}

/// `scan::read_literal` with retention capped at
/// [`MAX_TOKEN_BYTES`]: oversize literals return the
/// marker length (dropped downstream, never truncated
/// into a valid mapping) while `used` still spans the
/// whole literal so tokenisation stays in sync.
fn read_literal_bounded(bytes: &[u8], start: usize) -> (Vec<u8>, usize) {
    let mut out = Vec::new();
    let mut total = 0usize;
    let mut push = |out: &mut Vec<u8>, b: u8| {
        total += 1;
        if out.len() <= MAX_TOKEN_BYTES {
            out.push(b);
        }
    };
    let mut depth = 1usize;
    let mut i = start;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                i += 1;
                if i >= bytes.len() {
                    break;
                }
                match bytes[i] {
                    b'n' => push(&mut out, b'\n'),
                    b'r' => push(&mut out, b'\r'),
                    b't' => push(&mut out, b'\t'),
                    b'b' => push(&mut out, 0x08),
                    b'f' => push(&mut out, 0x0c),
                    b'(' => push(&mut out, b'('),
                    b')' => push(&mut out, b')'),
                    b'\\' => push(&mut out, b'\\'),
                    b'\n' => {}
                    b'\r' => {
                        if bytes.get(i + 1) == Some(&b'\n') {
                            i += 1;
                        }
                    }
                    d @ b'0'..=b'7' => {
                        let mut val = (d - b'0') as u32;
                        for _ in 0..2 {
                            match bytes.get(i + 1) {
                                Some(n @ b'0'..=b'7') => {
                                    val = val * 8 + (n - b'0') as u32;
                                    i += 1;
                                }
                                _ => break,
                            }
                        }
                        push(&mut out, val as u8);
                    }
                    other => push(&mut out, other),
                }
                i += 1;
            }
            b'(' => {
                depth += 1;
                push(&mut out, b'(');
                i += 1;
            }
            b')' => {
                depth -= 1;
                i += 1;
                if depth == 0 {
                    break;
                }
                push(&mut out, b')');
            }
            b => {
                push(&mut out, b);
                i += 1;
            }
        }
    }
    if total > MAX_TOKEN_BYTES {
        (vec![0; MAX_TOKEN_BYTES + 1], i - start)
    } else {
        (out, i - start)
    }
}

/// Parse a (already filter-decoded) ToUnicode CMap stream.
/// Malformed sections are skipped, never fatal: a partial map
/// still extracts the glyphs it does describe. The count
/// prefix is part of the section grammar (`n beginbfchar`):
/// a missing/malformed count drops the section, and entries
/// past the declared count are not minted.
pub fn parse_cmap(data: &[u8]) -> ToUnicode {
    let toks = tokenize(data);
    let mut cmap = ToUnicode::default();
    // Total sequential-range expansion work across the whole
    // stream: the entry cap bounds distinct codes, but ranges
    // that overwrite (or whose destination is rejected) must
    // not each iterate a full codespace.
    let mut expansion_budget = MAX_ENTRIES * 4;
    let mut i = 0;
    while i < toks.len() {
        let section = match &toks[i] {
            Tok::Word(w) => w.as_str(),
            _ => {
                i += 1;
                continue;
            }
        };
        let end_word = match section {
            "begincodespacerange" => "endcodespacerange",
            "beginbfchar" => "endbfchar",
            "beginbfrange" => "endbfrange",
            _ => {
                i += 1;
                continue;
            }
        };
        // The count prefix immediately before `begin*` is
        // the section's entry budget. It must be a plain
        // decimal integer: a missing, signed, fractional or
        // non-numeric count is not the grammar, and minting
        // the section anyway presented mappings no
        // count-honouring reader sees. A huge count
        // saturates: it bounds nothing present and must
        // neither allocate nor iterate.
        let mut budget = match i.checked_sub(1).and_then(|p| toks.get(p)) {
            Some(Tok::Word(w)) if !w.is_empty() && w.bytes().all(|b| b.is_ascii_digit()) => {
                w.bytes().fold(0u64, |v, b| {
                    v.saturating_mul(10).saturating_add((b - b'0') as u64)
                })
            }
            _ => {
                i += 1;
                while i < toks.len() && !matches!(&toks[i], Tok::Word(w) if w == end_word) {
                    i += 1;
                }
                i = (i + 1).min(toks.len());
                continue;
            }
        };
        i += 1;
        while i < toks.len() {
            if matches!(&toks[i], Tok::Word(w) if w == end_word) {
                i += 1;
                break;
            }
            match section {
                "begincodespacerange" => {
                    if let (Some(Tok::Hex(lo)), Some(Tok::Hex(hi))) = (toks.get(i), toks.get(i + 1))
                    {
                        let in_budget = budget > 0;
                        budget = budget.saturating_sub(1);
                        if in_budget
                            && !lo.is_empty()
                            && lo.len() <= 4
                            && lo.len() == hi.len()
                            && code_value(lo) <= code_value(hi)
                            && cmap.codespaces.len() < MAX_CODESPACES
                        {
                            let len = lo.len() as u8;
                            cmap.codespaces.push((len, code_value(lo), code_value(hi)));
                            if !cmap.code_lengths.contains(&len) {
                                cmap.code_lengths.push(len);
                                cmap.code_lengths.sort_unstable_by(|a, b| b.cmp(a));
                            }
                        }
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                "beginbfchar" => {
                    if let (Some(Tok::Hex(src)), Some(Tok::Hex(dst))) =
                        (toks.get(i), toks.get(i + 1))
                    {
                        if budget > 0 {
                            budget -= 1;
                            let (src, dst) = (src.clone(), utf16_units(dst));
                            cmap.insert(&src, &dst);
                        }
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                _ => {
                    // beginbfrange: <lo> <hi> (<dst> | [<dst> ...])
                    let (Some(Tok::Hex(lo)), Some(Tok::Hex(hi))) = (toks.get(i), toks.get(i + 1))
                    else {
                        i += 1;
                        continue;
                    };
                    let (lo, hi) = (lo.clone(), hi.clone());
                    i += 2;
                    if budget == 0 {
                        // Past the declared count: consume the
                        // destination, mint nothing.
                        i = skip_destination(&toks, i);
                        continue;
                    }
                    budget -= 1;
                    if lo.is_empty() || lo.len() > 4 || lo.len() != hi.len() {
                        // Still consume the destination token(s).
                        i = skip_destination(&toks, i);
                        continue;
                    }
                    let (lo_v, hi_v) = (code_value(&lo), code_value(&hi));
                    match toks.get(i) {
                        Some(Tok::Hex(dst)) => {
                            let base = utf16_units(dst);
                            i += 1;
                            if hi_v < lo_v {
                                continue;
                            }
                            if base.is_empty() || base.len() > MAX_DST_UNITS {
                                // Destination rejected wholesale:
                                // register the code length once,
                                // do not iterate the range.
                                cmap.insert(&lo, &base);
                                continue;
                            }
                            // Expand, bounded by the entry cap and
                            // the stream-wide expansion budget: a
                            // hostile range stops at the cap instead
                            // of looping billions of times.
                            let count = (hi_v - lo_v) as u64 + 1;
                            let room = MAX_ENTRIES.saturating_sub(cmap.map.len()) as u64;
                            let take = count.min(room).min(expansion_budget as u64);
                            expansion_budget -= take as usize;
                            for offset in 0..take {
                                let src = code_bytes(lo.len(), lo_v + offset as u32);
                                cmap.insert(&src, &dst_plus(&base, offset as u32));
                            }
                        }
                        Some(Tok::OpenArray) => {
                            i += 1;
                            // u64 so the code past `hi` = u32::MAX
                            // stays out of range instead of
                            // saturating back onto the last code.
                            let mut code = lo_v as u64;
                            while i < toks.len() {
                                match &toks[i] {
                                    Tok::Hex(dst) => {
                                        if code <= hi_v as u64 {
                                            let src = code_bytes(lo.len(), code as u32);
                                            cmap.insert(&src, &utf16_units(dst));
                                        }
                                        code += 1;
                                        i += 1;
                                    }
                                    Tok::CloseArray => {
                                        i += 1;
                                        break;
                                    }
                                    _ => break,
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    // Merge duplicate/overlapping/adjacent codespaces:
    // `decode` scans this list per glyph, so 1024 planted
    // copies of one range made extraction scan all of them
    // for every character.
    cmap.codespaces.sort_unstable();
    let mut merged: Vec<(u8, u32, u32)> = Vec::with_capacity(cmap.codespaces.len());
    for (len, lo, hi) in cmap.codespaces.drain(..) {
        match merged.last_mut() {
            Some((l, _, h)) if *l == len && lo <= h.saturating_add(1) => {
                *h = (*h).max(hi);
            }
            _ => merged.push((len, lo, hi)),
        }
    }
    cmap.codespaces = merged;
    cmap
}

fn skip_destination(toks: &[Tok], mut i: usize) -> usize {
    match toks.get(i) {
        Some(Tok::Hex(_)) => i + 1,
        Some(Tok::OpenArray) => {
            i += 1;
            while i < toks.len() && toks[i] != Tok::CloseArray {
                i += 1;
            }
            (i + 1).min(toks.len())
        }
        _ => i,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) const SAMPLE: &[u8] = b"/CIDInit /ProcSet findresource begin\n\
        12 dict begin\nbegincmap\n\
        1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
        3 beginbfchar\n<0001> <0043>\n<0002> <0072>\n<0003> <00660069>\nendbfchar\n\
        2 beginbfrange\n<0010> <0012> <0061>\n<0020> <0022> [<03B1> <03B2> <03B3>]\nendbfrange\n\
        endcmap\nend\nend";

    #[test]
    fn bfchar_bfrange_and_ligature() {
        let cmap = parse_cmap(SAMPLE);
        assert_eq!(cmap.len(), 3 + 3 + 3);
        // "Cr" + fi ligature, then abc, then alpha beta gamma.
        assert_eq!(
            cmap.decode(&[0, 1, 0, 2, 0, 3]),
            "Crfi",
            "bfchar incl. multi-codepoint destination"
        );
        assert_eq!(cmap.decode(&[0, 0x10, 0, 0x11, 0, 0x12]), "abc");
        assert_eq!(
            cmap.decode(&[0, 0x20, 0, 0x21, 0, 0x22]),
            "\u{3b1}\u{3b2}\u{3b3}"
        );
    }

    #[test]
    fn unmapped_code_is_replacement_not_gibberish() {
        let cmap = parse_cmap(SAMPLE);
        assert_eq!(cmap.decode(&[0, 1, 0, 0x7f, 0, 2]), "C\u{fffd}r");
        // Odd trailing byte: one replacement, no panic/loop.
        assert_eq!(cmap.decode(&[0, 1, 0]), "C\u{fffd}");
    }

    #[test]
    fn surrogate_pair_destination() {
        let cmap = parse_cmap(
            b"1 begincodespacerange <0000> <FFFF> endcodespacerange \
              1 beginbfchar <0001> <D83DDE00> endbfchar",
        );
        assert_eq!(cmap.decode(&[0, 1]), "\u{1f600}");
    }

    #[test]
    fn mixed_one_and_two_byte_codespace() {
        // Shift-JIS-flavoured: <00>-<80> single byte, <8100>-<FFFF> pair.
        let cmap = parse_cmap(
            b"2 begincodespacerange <00> <80> <8100> <FFFF> endcodespacerange \
              3 beginbfchar <41> <0061> <8141> <3042> <8142> <3044> endbfchar",
        );
        assert_eq!(
            cmap.decode(&[0x41, 0x81, 0x41, 0x41, 0x81, 0x42]),
            "a\u{3042}a\u{3044}"
        );
    }

    #[test]
    fn sequential_range_carry_and_cap() {
        let cmap = parse_cmap(
            b"1 begincodespacerange <0000> <FFFF> endcodespacerange \
              1 beginbfrange <0001> <0003> <00FE> endbfrange",
        );
        assert_eq!(
            cmap.decode(&[0, 1, 0, 2, 0, 3]),
            "\u{fe}\u{ff}\u{100}",
            "destination increments with carry"
        );
        // Hostile range: capped, terminates, still usable.
        let cmap = parse_cmap(
            b"1 begincodespacerange <00000000> <FFFFFFFF> endcodespacerange \
              1 beginbfrange <00000000> <FFFFFFFF> <0041> endbfrange",
        );
        assert!(cmap.len() <= MAX_ENTRIES, "len {}", cmap.len());
        assert_eq!(cmap.decode(&[0, 0, 0, 0]), "A");
    }

    #[test]
    fn garbage_and_missing_codespace() {
        assert!(parse_cmap(b"not a cmap at all").is_empty());
        assert!(parse_cmap(b"").is_empty());
        // No codespace section: lengths inferred from bfchar srcs.
        let cmap = parse_cmap(b"1 beginbfchar <0001> <0058> endbfchar");
        assert_eq!(cmap.decode(&[0, 1]), "X");
    }

    #[test]
    fn token_flood_is_capped() {
        let mut data = Vec::new();
        for _ in 0..(MAX_TOKENS + 100_000) {
            data.extend_from_slice(b"<00> ");
        }
        assert_eq!(tokenize(&data).len(), MAX_TOKENS);
    }

    #[test]
    fn codespace_flood_is_capped() {
        let mut cmap_text = String::from("5000 begincodespacerange\n");
        for i in 0..5000u32 {
            cmap_text.push_str(&format!("<{:04X}> <{:04X}>\n", i % 65536, i % 65536));
        }
        cmap_text.push_str("endcodespacerange\n1 beginbfchar <0001> <0041> endbfchar");
        let cmap = parse_cmap(cmap_text.as_bytes());
        assert!(cmap.codespaces.len() <= MAX_CODESPACES);
        assert_eq!(cmap.decode(&[0, 1]), "A");
    }
}

#[cfg(test)]
mod proof2_tests {
    use super::*;
    #[test]
    fn proof2_control_destination_is_not_injected() {
        let cmap = parse_cmap(b"1 beginbfchar <0001> <001B00000041> endbfchar");
        let text = cmap.decode(&[0, 1]);
        assert!(!text.contains('\u{1b}') && !text.contains('\0'), "{text:?}");
        assert!(text.contains('A'), "{text:?}");
    }
    #[test]
    fn proof2_decode_truncation_is_signalled() {
        let map = ToUnicode::from_single_byte(&[(65, "x".repeat(32))]);
        let (text, truncated) = map.decode_capped(&vec![65u8; 600_000]);
        assert!(truncated);
        assert!(text.len() <= MAX_DECODED_BYTES);
        let (text, truncated) = map.decode_capped(b"AA");
        assert!(!truncated && text.len() == 64);
    }
    #[test]
    fn proof2_oversize_destination_not_truncated_into_valid() {
        let mut data = b"1 beginbfchar <0001> <".to_vec();
        data.extend(std::iter::repeat(b'0').take(100_000));
        data.extend_from_slice(b"41> endbfchar");
        let cmap = parse_cmap(&data);
        assert_eq!(cmap.decode(&[0, 1]), "\u{fffd}");
    }
}

#[cfg(test)]
mod proof5_tests {
    use super::*;

    #[test]
    fn proof5_bidi_destination_cannot_spoof_extracted_text() {
        // <0001> -> U+202E (right-to-left override) + 'A'.
        let cmap = parse_cmap(b"1 begincodespacerange <0000> <FFFF> endcodespacerange 1 beginbfchar <0001> <202E0041> endbfchar");
        let text = cmap.decode(&[0, 1]);
        assert!(
            !text.contains('\u{202e}'),
            "bidi override survived: {text:?}"
        );
        assert!(text.ends_with('A'));
    }

    #[test]
    fn proof5_duplicate_codespaces_are_merged() {
        let mut data = String::from("1024 begincodespacerange ");
        for _ in 0..1024 {
            data.push_str("<0000> <FFFF> ");
        }
        data.push_str("endcodespacerange 1 beginbfchar <0001> <0041> endbfchar");
        let cmap = parse_cmap(data.as_bytes());
        assert_eq!(cmap.codespaces.len(), 1, "duplicate codespaces retained");
        assert_eq!(cmap.decode(&[0, 1]), "A");
    }

    #[test]
    fn proof5_invalid_destination_range_does_not_expand() {
        // Destination longer than MAX_DST_UNITS is dropped by
        // insert, but the range loop must not iterate the full
        // 65536-code range per planted line anyway.
        let dst = "00".repeat(80);
        let mut data = String::from("2000 beginbfrange ");
        for _ in 0..2000 {
            data.push_str(&format!("<00000000> <FFFFFFFF> <{dst}> "));
        }
        data.push_str("endbfrange");
        let cmap = parse_cmap(data.as_bytes());
        assert_eq!(cmap.len(), 0);
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;

    #[test]
    fn proof19_many_codespaces_decode_boundaries() {
        // 512 disjoint 2-byte codespaces with one mapping
        // each; decode must respect every range boundary.
        let mut cmap_text = String::from("512 begincodespacerange\n");
        for i in 0..512u32 {
            cmap_text.push_str(&format!("<{:04X}> <{:04X}>\n", i * 16, i * 16 + 7));
        }
        cmap_text.push_str("endcodespacerange\n512 beginbfchar\n");
        for i in 0..512u32 {
            cmap_text.push_str(&format!("<{:04X}> <{:04X}>\n", i * 16, 0x41 + (i % 26)));
        }
        cmap_text.push_str("endbfchar\n");
        let cmap = parse_cmap(cmap_text.as_bytes());
        // First code of range 300 maps; a code in the gap
        // after it is one replacement char.
        let hit = (300u32 * 16).to_be_bytes();
        assert_eq!(cmap.decode(&hit[2..]), "O"); // 0x41 + (300 % 26)
        let gap = (300u32 * 16 + 8).to_be_bytes();
        assert_eq!(cmap.decode(&gap[2..]), "\u{fffd}");
    }
}

#[cfg(test)]
mod proof34_tests {
    use super::*;
    #[test]
    fn proof34_tag_chars_sanitized_and_odd_dst_rejected() {
        // <0001> -> U+E0061 (tag a, surrogate pair DB40 DC61),
        // <0002> -> odd-length destination <004100> (dangling byte).
        let cmap = parse_cmap(
            b"1 begincodespacerange <0000> <FFFF> endcodespacerange \
              2 beginbfchar <0001> <DB40DC61> <0002> <004100> endbfchar",
        );
        let out = cmap.decode(&[0, 1, 0, 2]);
        assert!(!out.contains('\u{e0061}'), "tag char leaked: {out:?}");
        assert_eq!(out, "\u{fffd}\u{fffd}", "odd dst must not decode as NUL");
    }
}

/// Mutation/truncation sweep (#756): `parse_cmap` must never
/// panic, loop, or grow past its caps on truncated or mutated
/// CMaps. Fixtures are derived from the valid CMaps above;
/// randomness is an in-test seeded xorshift (deterministic,
/// no clock).
#[cfg(test)]
mod mutation_tests {
    use super::*;

    /// Valid CMaps from the tests above: 2-byte codespace with
    /// bfchar/sequential/array bfrange, mixed 1-/2-byte
    /// codespace, and a surrogate-pair destination.
    const FIXTURES: &[&[u8]] = &[
        super::tests::SAMPLE,
        b"2 begincodespacerange <00> <80> <8100> <FFFF> endcodespacerange \
          3 beginbfchar <41> <0061> <8141> <3042> <8142> <3044> endbfchar",
        b"1 begincodespacerange <0000> <FFFF> endcodespacerange \
          1 beginbfchar <0001> <D83DDE00> endbfchar \
          1 beginbfrange <0001> <0003> <00FE> endbfrange",
    ];

    struct XorShift(u64);
    impl XorShift {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    /// Structural invariants every parsed map must hold,
    /// whatever the input: caps respected, code lengths legal,
    /// codespaces sorted and merged (decode binary-searches
    /// them), and decode output bounded by input size.
    fn assert_bounded(cmap: &ToUnicode, probe: &[u8], ctx: &str) {
        assert!(cmap.len() <= MAX_ENTRIES, "{ctx}: {} entries", cmap.len());
        assert!(cmap.codespaces.len() <= MAX_CODESPACES, "{ctx}");
        assert!(
            cmap.code_lengths.iter().all(|&l| (1..=4).contains(&l)),
            "{ctx}: code lengths {:?}",
            cmap.code_lengths
        );
        for w in cmap.codespaces.windows(2) {
            let ((l1, _, h1), (l2, lo2, _)) = (w[0], w[1]);
            assert!(
                l1 < l2 || (l1 == l2 && (h1 as u64) + 1 < lo2 as u64),
                "{ctx}: codespaces not merged/sorted {:?}",
                cmap.codespaces
            );
        }
        for &(l, lo, hi) in &cmap.codespaces {
            assert!((1..=4).contains(&l) && lo <= hi, "{ctx}: bad range");
        }
        for text in cmap.map.values() {
            assert!(
                !text.is_empty() && text.encode_utf16().count() <= MAX_DST_UNITS,
                "{ctx}: destination {text:?}"
            );
        }
        let (text, truncated) = cmap.decode_capped(probe);
        assert!(!truncated, "{ctx}");
        assert!(
            text.chars().count() <= probe.len() * MAX_DST_UNITS,
            "{ctx}: decode output {} chars for {} bytes",
            text.chars().count(),
            probe.len()
        );
    }

    const PROBE: &[u8] = &[
        0, 1, 0, 2, 0, 3, 0, 0x10, 0, 0x12, 0, 0x20, 0, 0x22, 0x41, 0x81, 0x41, 0xff, 0xff, 0x7f, 0,
    ];

    #[test]
    fn every_prefix_truncation_parses_without_panic() {
        for (f, fixture) in FIXTURES.iter().enumerate() {
            let full = parse_cmap(fixture);
            assert!(!full.is_empty(), "fixture {f} must be a valid CMap");
            for cut in 0..=fixture.len() {
                let cmap = parse_cmap(&fixture[..cut]);
                let ctx = format!("fixture {f} cut {cut}");
                assert_bounded(&cmap, PROBE, &ctx);
                // A prefix never describes more than the whole.
                assert!(cmap.len() <= full.len(), "{ctx}: {}", cmap.len());
            }
            // The untruncated prefix is the fixture itself.
            assert_eq!(
                parse_cmap(&fixture[..fixture.len()]).decode(PROBE),
                full.decode(PROBE)
            );
        }
    }

    #[test]
    fn seeded_byte_flips_never_panic_and_stay_bounded() {
        // Bytes a mutation should favour: delimiters and hex
        // digits that change the token stream, not just text.
        const INTERESTING: &[u8] = b"<>[]()%\\ \n0F9fA";
        let mut rng = XorShift(0x756_c3a9_d00d_beef);
        let mut runs = 0;
        for round in 0..200 {
            for (f, fixture) in FIXTURES.iter().enumerate() {
                let mut data = fixture.to_vec();
                let flips = 1 + rng.below(4);
                for _ in 0..flips {
                    let at = rng.below(data.len());
                    data[at] = match rng.below(3) {
                        0 => INTERESTING[rng.below(INTERESTING.len())],
                        1 => data[at] ^ (1 << rng.below(8)),
                        _ => rng.next() as u8,
                    };
                }
                let cmap = parse_cmap(&data);
                assert_bounded(&cmap, PROBE, &format!("round {round} fixture {f}"));
                runs += 1;
            }
        }
        assert!(runs >= 500, "only {runs} mutations");
    }

    #[test]
    fn declared_count_bombs_are_ignored() {
        // A huge declared count must neither allocate nor
        // iterate it: it saturates as the section budget and
        // the entries present still map. (proof178: a
        // negative/non-numeric count is not the grammar and
        // drops its section instead of being ignored.)
        for count in ["1000000000", "4294967296", "99999999999999999999999"] {
            let data = format!(
                "{count} begincodespacerange <0000> <FFFF> endcodespacerange \
                 {count} beginbfchar <0001> <0041> endbfchar \
                 {count} beginbfrange <0010> <0011> <0061> endbfrange"
            );
            let cmap = parse_cmap(data.as_bytes());
            assert_eq!(cmap.len(), 3, "count {count}");
            assert_eq!(cmap.decode(&[0, 1, 0, 0x10, 0, 0x11]), "Aab");
        }
        for count in ["-1", "NaN"] {
            let data = format!(
                "{count} begincodespacerange <0000> <FFFF> endcodespacerange \
                 {count} beginbfchar <0001> <0041> endbfchar \
                 {count} beginbfrange <0010> <0011> <0061> endbfrange"
            );
            let cmap = parse_cmap(data.as_bytes());
            assert_eq!(cmap.len(), 0, "malformed count {count} minted");
        }
    }

    #[test]
    fn huge_range_bombs_return_promptly_and_capped() {
        // 64 full 4-byte ranges with valid, distinct
        // destinations: the stream-wide expansion budget must
        // stop after MAX_ENTRIES * 4 inserts in total, not
        // 64 * 2^32.
        let mut data = String::from(
            "1 begincodespacerange <00000000> <FFFFFFFF> endcodespacerange \
             1000000000 beginbfrange ",
        );
        for i in 0..64u32 {
            data.push_str(&format!("<00000000> <FFFFFFFF> <{:04X}> ", 0x41 + i));
        }
        data.push_str("endbfrange");
        let cmap = parse_cmap(data.as_bytes());
        assert!(cmap.len() <= MAX_ENTRIES, "{}", cmap.len());
        assert_bounded(&cmap, &[0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff], "range bomb");

        // Array-destination bomb: a 2^32 range whose array
        // never closes; only the supplied elements map.
        let mut data = String::from("1 beginbfrange <00000000> <FFFFFFFF> [");
        for _ in 0..1000 {
            data.push_str("<0041> ");
        }
        let cmap = parse_cmap(data.as_bytes());
        assert_eq!(cmap.len(), 1000);
        assert_bounded(&cmap, &[0, 0, 0, 0], "array bomb");

        // Array at the top of the code space: `code` saturates
        // instead of wrapping to 0 and remapping low codes.
        // An extra array element past `hi` is ignored, never
        // written over the last code of the range.
        let cmap = parse_cmap(b"1 beginbfrange <FFFFFFFE> <FFFFFFFF> [<0041> <0042> <0043>]");
        assert_eq!(cmap.len(), 2);
        assert_eq!(cmap.decode(&[0xff, 0xff, 0xff, 0xfe]), "A");
        assert_eq!(cmap.decode(&[0xff, 0xff, 0xff, 0xff]), "B");
        assert_eq!(cmap.decode(&[0, 0, 0, 0]), "\u{fffd}");
    }

    #[test]
    fn unterminated_sections_and_strings_do_not_hang() {
        for data in [
            &b"1 beginbfchar <0001> <0041>"[..],
            b"1 beginbfrange <0001> <0003> [<0041> <0042>",
            b"1 beginbfchar <0001> <00",
            b"1 beginbfchar <0001> (\\",
            b"1 beginbfchar <0001> ((((((((",
            b"1 begincodespacerange <0000>",
            b"1 beginbfrange <0001>",
            b"<",
            b"(",
            b"[",
            b"beginbfrange",
        ] {
            let cmap = parse_cmap(data);
            assert_bounded(&cmap, PROBE, &String::from_utf8_lossy(data));
        }
        // Unterminated bfchar still yields its complete pair.
        assert_eq!(
            parse_cmap(b"1 beginbfchar <0001> <0041>").decode(&[0, 1]),
            "A"
        );
    }
}

#[cfg(test)]
mod proof174_tests {
    use super::*;

    #[test]
    fn proof174_cmap_duplicate_and_hex_junk_poison() {
        // A second, differing mapping for one code was
        // last-wins: extracted/searchable text depended on
        // which entry a reader honoured. Poison the code
        // (U+FFFD) instead, and a third entry cannot remint it.
        let cmap = parse_cmap(
            b"1 begincodespacerange <0000> <FFFF> endcodespacerange \
              3 beginbfchar <0001> <0041> <0001> <0042> <0001> <0041> endbfchar",
        );
        assert_eq!(cmap.decode(&[0, 1]), "\u{fffd}");
        // Identical duplicates are unambiguous and keep working.
        let cmap = parse_cmap(
            b"1 begincodespacerange <0000> <FFFF> endcodespacerange \
              2 beginbfchar <0001> <0041> <0001> <0041> endbfchar",
        );
        assert_eq!(cmap.decode(&[0, 1]), "A");
        // A bfrange overlapping a bfchar with a different
        // destination poisons only the contested code.
        let cmap = parse_cmap(
            b"1 begincodespacerange <0000> <FFFF> endcodespacerange \
              1 beginbfchar <0002> <0058> endbfchar \
              1 beginbfrange <0001> <0003> <0041> endbfrange",
        );
        assert_eq!(cmap.decode(&[0, 1, 0, 2, 0, 3]), "A\u{fffd}C");
        // Hex junk was filtered out, minting a mapping from
        // digits the producer never wrote as one token; an
        // unterminated hex token is likewise not a mapping.
        let cmap = parse_cmap(
            b"1 begincodespacerange <0000> <FFFF> endcodespacerange \
              1 beginbfchar <0001> <00ZZ41> endbfchar",
        );
        assert_eq!(cmap.decode(&[0, 1]), "\u{fffd}");
        let cmap = parse_cmap(
            b"1 begincodespacerange <0000> <FFFF> endcodespacerange \
              1 beginbfchar <0001> <0041",
        );
        assert_eq!(cmap.decode(&[0, 1]), "\u{fffd}");
    }
}

#[cfg(test)]
mod proof178_tests {
    use super::*;

    #[test]
    fn proof178_cmap_count_prefix_bounds_section_entries() {
        // The declared count is the section grammar
        // (`n beginbfchar ... endbfchar`), not decoration:
        // entries past it were minted anyway, so extracted
        // text included mappings a count-honouring reader
        // never sees.
        let cmap = parse_cmap(
            b"1 begincodespacerange <0000> <FFFF> endcodespacerange \
              1 beginbfchar <0001> <0041> <0002> <0042> endbfchar \
              1 beginbfrange <0010> <0011> <0061> <0020> <0021> <0062> endbfrange",
        );
        assert_eq!(cmap.decode(&[0, 1]), "A");
        assert_eq!(cmap.decode(&[0, 2]), "\u{fffd}", "excess bfchar minted");
        assert_eq!(cmap.decode(&[0, 0x10, 0, 0x11]), "ab");
        assert_eq!(cmap.decode(&[0, 0x20]), "\u{fffd}", "excess bfrange minted");
        // Excess codespace ranges are not registered either:
        // <0020> is outside the one declared codespace.
        let cmap = parse_cmap(
            b"1 begincodespacerange <0000> <000F> <0010> <FFFF> endcodespacerange \
              2 beginbfchar <0001> <0041> <0020> <0042> endbfchar",
        );
        assert_eq!(cmap.decode(&[0, 1]), "A");
        assert_eq!(cmap.decode(&[0, 0x20]), "\u{fffd}", "excess codespace kept");
        // A zero count declares an empty section.
        let cmap = parse_cmap(b"0 beginbfchar <0001> <0041> endbfchar");
        assert!(cmap.is_empty(), "zero-count section minted a mapping");
        // A count larger than the entries present is a
        // partial section, not a bomb: what is present maps,
        // and a huge digit string saturates instead of
        // allocating or overflowing.
        let cmap = parse_cmap(b"5 beginbfchar <0001> <0041> endbfchar");
        assert_eq!(cmap.decode(&[0, 1]), "A");
        let cmap = parse_cmap(b"99999999999999999999999 beginbfchar <0001> <0041> endbfchar");
        assert_eq!(cmap.decode(&[0, 1]), "A");
    }

    #[test]
    fn proof178_cmap_malformed_or_missing_count_drops_section() {
        // Missing, signed, fractional, exponent or
        // non-numeric counts are not the section grammar;
        // the section was minted anyway.
        for prefix in ["", "-1 ", "+1 ", "1.0 ", "1e2 ", "NaN "] {
            let data = format!(
                "1 begincodespacerange <0000> <FFFF> endcodespacerange \
                 {prefix}beginbfchar <0001> <0041> endbfchar"
            );
            let cmap = parse_cmap(data.as_bytes());
            assert_eq!(
                cmap.decode(&[0, 1]),
                "\u{fffd}",
                "count prefix {prefix:?} minted a mapping"
            );
        }
    }
}
