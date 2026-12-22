//! Text tool: an in-canvas text entry that commits as a
//! retained, re-editable [`TextObject`] on the active layer
//! (see `document`). The object keeps the typed content,
//! position, family/size/bold/colour plus a cropped glyph
//! raster rendered from that model; flatten/export composite
//! the raster over the layer, merge-down bakes it into pixels,
//! and double-clicking the text re-opens the entry with the
//! old glyphs hidden until the edit commits or cancels.
//!
//! Glyphs come from the suite text engine (`crabby-text`): the
//! same UI font the chrome draws with, rasterized to alpha
//! coverage and blended source-over in the entry's colour, so
//! layer opacity/blend/mask apply at composite time exactly as
//! they do for brush strokes. Bold is the suite's synthetic
//! bold (a second strike offset by a fraction of the size),
//! labelled as such in the GUI — there is no bold face lookup.
//!
//! The family comes from the font picker (`font_picker`):
//! any installed family the text engine can rasterize, with
//! the UI font as the default and the embedded face as the
//! floor. IME composition is modelled here too: the platform
//! layer's preedit/candidate events (XIM, Wayland
//! text-input-v3, Windows IMM, macOS marked text) land in
//! [`TextEntry::composition`] / [`TextEntry::candidates`],
//! render underlined after the committed text in the entry
//! preview, and only become committed text when the IME
//! commits them as ordinary text input; cancelling a
//! composition never touches committed text, and preedit is
//! never rasterized into a text object or the project file.
//! Honest limits: composition lives at the end of the entry
//! (the entry has no mid-text caret), no kerning/shaping
//! beyond per-glyph advances (matching chrome text), bold is
//! synthetic (no bold-face lookup), and glyphs come from the
//! single chosen face (no per-glyph fallback, so composing a
//! script the face lacks shows its missing-glyph boxes until
//! a covering family is picked). Pasted text is normalised
//! on the way in (CRLF/CR/line-separators become one line
//! break, tabs become four spaces — there are no tab stops —
//! and bidi/format controls are dropped, while ZWJ/ZWNJ,
//! which real scripts and emoji need, are kept). Backspace
//! deletes a whole grapheme cluster for the common cases
//! (combining marks, variation selectors, skin tones,
//! keycaps, flags, ZWJ sequences, Indic conjuncts, Hangul
//! jamo); it is a documented subset, not full UAX #29.

use crabby_text::Font;

use crate::canvas::Canvas;
use crate::document::TextObject;
use crate::imaging::is_consistent_canvas;

/// Font-size range the GUI slider offers, in canvas pixels.
pub const TEXT_SIZE_MIN: f32 = 12.0;
pub const TEXT_SIZE_MAX: f32 = 96.0;
/// Cap on typed characters per entry, so a stuck key cannot
/// grow the entry (or a commit) without bound.
pub const TEXT_MAX_CHARS: usize = 512;

pub fn clamp_text_size(size: f32) -> f32 {
    if size.is_finite() {
        size.clamp(TEXT_SIZE_MIN, TEXT_SIZE_MAX)
    } else {
        32.0
    }
}

/// Snap a byte offset down to a char boundary of `s`.
fn snap_boundary(s: &str, pos: usize) -> usize {
    let mut pos = pos.min(s.len());
    while pos > 0 && !s.is_char_boundary(pos) {
        pos -= 1;
    }
    pos
}

/// Bidi/format controls that must never reach the entry or
/// a project file: they reorder or hide text invisibly
/// (trojan-source style) and no paint text needs them.
/// ZWJ (U+200D) and ZWNJ (U+200C) are deliberately kept —
/// Persian/Arabic shaping and emoji sequences need them.
fn is_format_control(c: char) -> bool {
    matches!(
        c,
        '\u{061c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'
            | '\u{2066}'..='\u{2069}'
            | '\u{feff}'
    )
}

/// Drop control characters (including line breaks: a
/// composition is one inline run at the entry caret) from
/// IME-supplied text. Backends should not send them, but a
/// stray control must not corrupt the entry or the project.
fn sanitize_ime_text(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .filter(|c| !c.is_control() && !is_format_control(*c))
        .take(max_chars)
        .collect()
}

/// Normalise committed/pasted text for the entry: CRLF, CR
/// and the Unicode line/paragraph separators each become a
/// single `\n` (a pasted Windows file must not gain blank
/// lines), tabs become four spaces (the entry has no tab
/// stops, and dropping them would eat indentation), other
/// control and bidi/format characters are dropped. At most
/// `max_chars` characters are produced, and scanning stops
/// there, so a huge paste cannot make the entry churn.
fn normalize_entry_text(raw: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut count = 0usize;
    let mut chars = raw.chars().peekable();
    while count < max_chars {
        let Some(c) = chars.next() else { break };
        match c {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push('\n');
                count += 1;
            }
            '\n' | '\u{2028}' | '\u{2029}' => {
                out.push('\n');
                count += 1;
            }
            '\t' => {
                let spaces = 4.min(max_chars - count);
                out.extend(std::iter::repeat_n(' ', spaces));
                count += spaces;
            }
            c if c.is_control() || is_format_control(c) => {}
            c => {
                out.push(c);
                count += 1;
            }
        }
    }
    out
}

/// Combining/extend characters that belong to the grapheme
/// cluster before them: major combining blocks, Indic vowel
/// signs and viramas, variation selectors, emoji skin-tone
/// modifiers, the keycap mark and tag characters. A subset
/// of UAX #29 Extend/SpacingMark, covering the clusters a
/// paint entry realistically holds.
fn is_grapheme_extend(c: char) -> bool {
    // Sorted, non-overlapping ranges (see doc comment above).
    #[rustfmt::skip]
    const RANGES: &[(u32, u32)] = &[
        (0x0300, 0x036f), (0x0483, 0x0489), (0x0591, 0x05bd), (0x05bf, 0x05bf),
        (0x05c1, 0x05c2), (0x05c4, 0x05c7), (0x0610, 0x061a), (0x064b, 0x065f),
        (0x0670, 0x0670), (0x06d6, 0x06dc), (0x06df, 0x06e4), (0x06e7, 0x06e8),
        (0x06ea, 0x06ed), (0x0711, 0x0711), (0x0730, 0x074a), (0x07a6, 0x07b0),
        (0x07eb, 0x07f3), (0x0816, 0x0819), (0x081b, 0x0823), (0x0825, 0x0827),
        (0x0829, 0x082d), (0x0859, 0x085b), (0x08e3, 0x0902), (0x0903, 0x0903),
        (0x093a, 0x093c), (0x093e, 0x094f), (0x0951, 0x0957), (0x0962, 0x0963),
        (0x0981, 0x0983), (0x09bc, 0x09bc), (0x09be, 0x09c4), (0x09c7, 0x09c8),
        (0x09cb, 0x09cd), (0x09d7, 0x09d7), (0x09e2, 0x09e3), (0x0a01, 0x0a03),
        (0x0a3c, 0x0a3c), (0x0a3e, 0x0a42), (0x0a47, 0x0a48), (0x0a4b, 0x0a4d),
        (0x0a51, 0x0a51), (0x0a70, 0x0a71), (0x0a75, 0x0a75), (0x0a81, 0x0a83),
        (0x0abc, 0x0abc), (0x0abe, 0x0ac5), (0x0ac7, 0x0ac9), (0x0acb, 0x0acd),
        (0x0ae2, 0x0ae3), (0x0b01, 0x0b03), (0x0b3c, 0x0b3c), (0x0b3e, 0x0b44),
        (0x0b47, 0x0b48), (0x0b4b, 0x0b4d), (0x0b56, 0x0b57), (0x0b62, 0x0b63),
        (0x0b82, 0x0b82), (0x0bbe, 0x0bc2), (0x0bc6, 0x0bc8), (0x0bca, 0x0bcd),
        (0x0bd7, 0x0bd7), (0x0c00, 0x0c04), (0x0c3e, 0x0c44), (0x0c46, 0x0c48),
        (0x0c4a, 0x0c4d), (0x0c55, 0x0c56), (0x0c62, 0x0c63), (0x0c81, 0x0c83),
        (0x0cbc, 0x0cbc), (0x0cbe, 0x0cc4), (0x0cc6, 0x0cc8), (0x0cca, 0x0ccd),
        (0x0cd5, 0x0cd6), (0x0ce2, 0x0ce3), (0x0d00, 0x0d03), (0x0d3b, 0x0d3c),
        (0x0d3e, 0x0d44), (0x0d46, 0x0d48), (0x0d4a, 0x0d4d), (0x0d57, 0x0d57),
        (0x0d62, 0x0d63), (0x0d81, 0x0d83), (0x0dca, 0x0dca), (0x0dcf, 0x0dd4),
        (0x0dd6, 0x0dd6), (0x0dd8, 0x0ddf), (0x0df2, 0x0df3), (0x0e31, 0x0e31),
        (0x0e34, 0x0e3a), (0x0e47, 0x0e4e), (0x0eb1, 0x0eb1), (0x0eb4, 0x0eb9),
        (0x0ebb, 0x0ebc), (0x0ec8, 0x0ecd), (0x0f18, 0x0f19), (0x0f35, 0x0f35),
        (0x0f37, 0x0f37), (0x0f39, 0x0f39), (0x0f3e, 0x0f3f), (0x0f71, 0x0f84),
        (0x0f86, 0x0f87), (0x0f8d, 0x0f97), (0x0f99, 0x0fbc), (0x0fc6, 0x0fc6),
        (0x102d, 0x1030), (0x1032, 0x1037), (0x1039, 0x103a), (0x103d, 0x103e),
        (0x1058, 0x1059), (0x105e, 0x1060), (0x1071, 0x1074), (0x1082, 0x1082),
        (0x1085, 0x1086), (0x108d, 0x108d), (0x109d, 0x109d), (0x1160, 0x11ff),
        (0x135d, 0x135f), (0x1712, 0x1714), (0x1732, 0x1734), (0x1752, 0x1753),
        (0x1772, 0x1773), (0x17b4, 0x17b5), (0x17b7, 0x17bd), (0x17c6, 0x17c6),
        (0x17c9, 0x17d3), (0x17dd, 0x17dd), (0x180b, 0x180e), (0x18a9, 0x18a9),
        (0x1920, 0x1922), (0x1927, 0x1928), (0x1932, 0x1932), (0x1939, 0x193b),
        (0x1a17, 0x1a18), (0x1a1b, 0x1a1b), (0x1a56, 0x1a56), (0x1a58, 0x1a5e),
        (0x1a60, 0x1a60), (0x1a62, 0x1a62), (0x1a65, 0x1a6c), (0x1a73, 0x1a7c),
        (0x1a7f, 0x1a7f), (0x1ab0, 0x1abe), (0x1b00, 0x1b03), (0x1b34, 0x1b34),
        (0x1b36, 0x1b3a), (0x1b3c, 0x1b3c), (0x1b42, 0x1b42), (0x1b6b, 0x1b73),
        (0x1b80, 0x1b81), (0x1ba2, 0x1ba5), (0x1ba8, 0x1ba9), (0x1bab, 0x1bab),
        (0x1be6, 0x1be6), (0x1be8, 0x1be9), (0x1bed, 0x1bed), (0x1bef, 0x1bf1),
        (0x1c2c, 0x1c33), (0x1c36, 0x1c37), (0x1cd0, 0x1cd2), (0x1cd4, 0x1ce0),
        (0x1ce2, 0x1ce8), (0x1ced, 0x1ced), (0x1cf4, 0x1cf4), (0x1cf8, 0x1cf9),
        (0x1dc0, 0x1df5), (0x1dfc, 0x1dff), (0x200c, 0x200c), (0x20d0, 0x20f0),
        (0x2cef, 0x2cf1), (0x2d7f, 0x2d7f), (0x2de0, 0x2dff), (0x302a, 0x302d),
        (0x3099, 0x309a), (0xa66f, 0xa672), (0xa674, 0xa67d), (0xa69e, 0xa69f),
        (0xa6f0, 0xa6f1), (0xa802, 0xa802), (0xa806, 0xa806), (0xa80b, 0xa80b),
        (0xa825, 0xa826), (0xa8c4, 0xa8c4), (0xa8e0, 0xa8f1), (0xa926, 0xa92d),
        (0xa947, 0xa951), (0xa980, 0xa982), (0xa9b3, 0xa9b3), (0xa9b6, 0xa9b9),
        (0xa9bc, 0xa9bc), (0xa9e5, 0xa9e5), (0xaa29, 0xaa2e), (0xaa31, 0xaa32),
        (0xaa35, 0xaa36), (0xaa43, 0xaa43), (0xaa4c, 0xaa4c), (0xaa7c, 0xaa7c),
        (0xaab0, 0xaab0), (0xaab2, 0xaab4), (0xaab7, 0xaab8), (0xaabe, 0xaabf),
        (0xaac1, 0xaac1), (0xaaec, 0xaaed), (0xaaf6, 0xaaf6), (0xabe5, 0xabe5),
        (0xabe8, 0xabe8), (0xabed, 0xabed), (0xfb1e, 0xfb1e), (0xfe00, 0xfe0f),
        (0xfe20, 0xfe2f), (0x101fd, 0x101fd), (0x102e0, 0x102e0), (0x10376, 0x1037a),
        (0x10a01, 0x10a03), (0x10a05, 0x10a06), (0x10a0c, 0x10a0f), (0x10a38, 0x10a3a),
        (0x10a3f, 0x10a3f), (0x10ae5, 0x10ae6), (0x11001, 0x11001), (0x11038, 0x11046),
        (0x11070, 0x11070), (0x11073, 0x11073), (0x1107f, 0x11081), (0x110b3, 0x110b6),
        (0x110b9, 0x110ba), (0x11100, 0x11102), (0x11127, 0x1112b), (0x1112d, 0x11134),
        (0x11173, 0x11173), (0x11180, 0x11181), (0x111b6, 0x111be), (0x111ca, 0x111cc),
        (0x1122f, 0x11231), (0x11234, 0x11234), (0x112df, 0x112df), (0x112e3, 0x112ea),
        (0x11300, 0x11301), (0x1133c, 0x1133c), (0x11340, 0x11340), (0x11366, 0x1136c),
        (0x11370, 0x11374), (0x11438, 0x1143f), (0x11442, 0x11444), (0x11446, 0x11446),
        (0x114b3, 0x114b8), (0x114ba, 0x114ba), (0x114bf, 0x114c0), (0x114c2, 0x114c3),
        (0x115b2, 0x115b5), (0x115bc, 0x115bd), (0x115bf, 0x115c0), (0x115dc, 0x115dd),
        (0x11633, 0x1163a), (0x1163d, 0x1163d), (0x1163f, 0x11640), (0x116ab, 0x116ab),
        (0x116ad, 0x116ad), (0x116b0, 0x116b5), (0x116b7, 0x116b7), (0x1171d, 0x1171f),
        (0x11722, 0x11725), (0x11727, 0x1172b), (0x11c30, 0x11c36), (0x11c38, 0x11c3d),
        (0x11c3f, 0x11c3f), (0x11c92, 0x11ca7), (0x11caa, 0x11cb0), (0x11cb2, 0x11cb3),
        (0x11cb5, 0x11cb6), (0x16af0, 0x16af4), (0x16b30, 0x16b36), (0x16f8f, 0x16f92),
        (0x1bc9d, 0x1bc9e), (0x1d167, 0x1d169), (0x1d173, 0x1d182), (0x1d185, 0x1d18b),
        (0x1d1aa, 0x1d1ad), (0x1d242, 0x1d244), (0x1da00, 0x1da36), (0x1da3b, 0x1da6c),
        (0x1da75, 0x1da75), (0x1da84, 0x1da84), (0x1da9b, 0x1da9f), (0x1daa1, 0x1daaf),
        (0x1e8d0, 0x1e8d6), (0x1f3fb, 0x1f3ff), (0xe0020, 0xe007f), (0xe0100, 0xe01ef),
    ];
    let cp = c as u32;
    let idx = RANGES.partition_point(|&(_, hi)| hi < cp);
    idx < RANGES.len() && RANGES[idx].0 <= cp
}

/// Indic virama/linker signs: a consonant after one joins
/// the cluster before it (conjuncts like क्ष).
fn is_virama(c: char) -> bool {
    matches!(
        c,
        '\u{094d}'
            | '\u{09cd}'
            | '\u{0a4d}'
            | '\u{0acd}'
            | '\u{0b4d}'
            | '\u{0bcd}'
            | '\u{0c4d}'
            | '\u{0ccd}'
            | '\u{0d4d}'
            | '\u{0dca}'
            | '\u{17d1}'
            | '\u{17d3}'
            | '\u{1b45}'
            | '\u{a98b}'
            | '\u{a9c0}'
            | '\u{aaf6}'
            | '\u{eb48}'
            | '\u{eb49}'
            | '\u{11046}'
            | '\u{110b9}'
            | '\u{11133}'
            | '\u{111c0}'
            | '\u{11241}'
            | '\u{11722}'
            | '\u{11c3f}'
    )
}

/// Byte offset where the last grapheme cluster of `s`
/// starts (see module docs for the covered subset).
/// `s.len()` for an empty string.
fn last_grapheme_start(s: &str) -> usize {
    if s.ends_with("\r\n") {
        return s.len() - 2;
    }
    // Only the tail can belong to the last cluster; collecting
    // every char index of a hand-built megabyte entry just to
    // delete one cluster is an unbounded allocation. The
    // lookback cap is far past any real cluster (and past the
    // 512-char entry cap, where this stays exact).
    let tail_start = s
        .char_indices()
        .rev()
        .nth(1023)
        .map(|(i, _)| i)
        .unwrap_or(0);
    let chars: Vec<(usize, char)> = s[tail_start..]
        .char_indices()
        .map(|(i, c)| (i + tail_start, c))
        .collect();
    if chars.is_empty() {
        return s.len();
    }
    let mut i = chars.len() - 1;
    let is_ri = |c: char| ('\u{1f1e6}'..='\u{1f1ff}').contains(&c);
    while i > 0 {
        let prev = chars[i - 1].1;
        let cur = chars[i].1;
        let join = is_grapheme_extend(cur)
            || cur == '\u{200d}'
            || prev == '\u{200d}'
            || is_virama(prev)
            // Hangul jamo: L + V/LV, V/LV + T.
            || (('\u{1100}'..='\u{115f}').contains(&prev)
                && ('\u{1160}'..='\u{11ff}').contains(&cur))
            || (('\u{1160}'..='\u{11a7}').contains(&prev)
                && ('\u{11a8}'..='\u{11ff}').contains(&cur))
            // Regional indicators pair up into flags: join
            // when the RI run ending here is even-length.
            || (is_ri(prev)
                && is_ri(cur)
                && chars[..=i]
                    .iter()
                    .rev()
                    .take_while(|(_, c)| is_ri(*c))
                    .count()
                    % 2
                    == 0);
        if !join {
            break;
        }
        i -= 1;
    }
    chars[i].0
}

/// One in-progress IME composition (preedit / marked text):
/// shown underlined after the committed text, not yet part
/// of it. `cursor` and `selection` are byte offsets into
/// `text`, always on char boundaries; `selection` is the
/// clause being converted (drawn highlighted with a thicker
/// underline, e.g. the current Japanese bunsetsu).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CompositionState {
    pub text: String,
    pub cursor: usize,
    pub selection: Option<(usize, usize)>,
}

impl CompositionState {
    /// Sanitizing constructor: control characters dropped,
    /// text capped at `max_chars`, cursor/selection clamped
    /// onto char boundaries (a reversed selection is
    /// normalised to start..end — backends report the clause
    /// in either order — and an empty one becomes `None`).
    pub fn new(
        raw: &str,
        cursor: usize,
        selection: Option<(usize, usize)>,
        max_chars: usize,
    ) -> Self {
        // Remap offsets through the filter: dropping a
        // control character before the cursor/clause must
        // shift the offsets with it, not highlight the
        // wrong clause.
        let remap = |offset: usize| -> usize {
            let mut kept = 0usize;
            let mut out = 0usize;
            for (i, c) in raw.char_indices() {
                if i >= offset {
                    break;
                }
                if !c.is_control() && !is_format_control(c) && kept < max_chars {
                    kept += 1;
                    out += c.len_utf8();
                }
            }
            out
        };
        let text = sanitize_ime_text(raw, max_chars);
        let cursor = snap_boundary(&text, remap(cursor));
        let selection = selection.and_then(|(a, b)| {
            let (a, b) = (
                snap_boundary(&text, remap(a)),
                snap_boundary(&text, remap(b)),
            );
            let (a, b) = (a.min(b), a.max(b));
            (b > a).then_some((a, b))
        });
        Self {
            text,
            cursor,
            selection,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }
}

/// IME candidate list for the current composition
/// (conversion choices). Only backends whose IME does not
/// draw its own candidate window supply one (Windows IMM);
/// elsewhere this stays `None` and the IME's own popup is
/// the UI. The GUI draws it as a popup under the entry box.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CandidateList {
    pub items: Vec<String>,
    /// Index into `items` of the highlighted candidate.
    pub selected: usize,
    /// Index of the first item of the current page.
    pub page_start: usize,
    /// Items per page (0 = all on one page).
    pub page_size: usize,
}

/// Caps so a misbehaving IME cannot grow the popup (or the
/// entry) without bound.
pub const CANDIDATE_MAX_ITEMS: usize = 64;
pub const CANDIDATE_MAX_CHARS: usize = 64;

impl CandidateList {
    /// Sanitizing constructor: control characters dropped,
    /// empty/overlong items trimmed to the caps, indices
    /// clamped into range. The page always contains the
    /// selection, so the highlighted candidate can never be
    /// off-page (a stale `page_start` from before the
    /// selection moved would otherwise hide it); a backend
    /// window that already contains it is kept as supplied.
    pub fn new(items: Vec<String>, selected: usize, page_start: usize, page_size: usize) -> Self {
        // Clamp before any arithmetic: start + usize::MAX
        // overflowed (debug panic) in the page-window test.
        let page_size = page_size.min(CANDIDATE_MAX_ITEMS);
        // Remap indices through the empty-item filter:
        // ["", "A", "B"] with selected=1 means "A", not "B".
        let mut kept: Vec<String> = Vec::new();
        let mut remap = vec![0usize; items.len()];
        for (i, item) in items.iter().enumerate() {
            remap[i] = kept.len();
            let clean = sanitize_ime_text(item, CANDIDATE_MAX_CHARS);
            if !clean.is_empty() && kept.len() < CANDIDATE_MAX_ITEMS {
                kept.push(clean);
            }
        }
        let items = kept;
        let selected = remap
            .get(selected)
            .copied()
            .unwrap_or_else(|| items.len().saturating_sub(1))
            .min(items.len().saturating_sub(1));
        let page_start = remap.get(page_start).copied().unwrap_or(page_start);
        let page_start = if page_size == 0 || items.is_empty() {
            0
        } else {
            let start = page_start.min(items.len() - 1);
            if (start..start + page_size).contains(&selected) {
                start
            } else {
                selected / page_size * page_size
            }
        };
        Self {
            items,
            selected,
            page_start,
            page_size,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// The visible page as `(index, text, is_selected)` rows.
    pub fn page(&self) -> Vec<(usize, &str, bool)> {
        let start = self.page_start.min(self.items.len());
        let size = if self.page_size == 0 {
            self.items.len() - start
        } else {
            self.page_size.min(self.items.len() - start)
        };
        (start..start + size)
            .map(|i| (i, self.items[i].as_str(), i == self.selected))
            .collect()
    }
}

/// One in-progress text entry. `(x, y)` is the top-left of the
/// text box in canvas coordinates; lines flow downward.
#[derive(Clone, Debug, PartialEq)]
pub struct TextEntry {
    pub x: f32,
    pub y: f32,
    pub text: String,
    /// Em size in canvas pixels.
    pub size: f32,
    /// Synthetic bold (offset second strike), as in chrome text.
    pub bold: bool,
    /// ARGB fill colour (the foreground colour at commit time
    /// is copied in by the GUI before rasterizing).
    pub color: u32,
    /// Chosen font family (font picker), copied in by the GUI
    /// at commit time. Empty means the suite UI font — the
    /// pre-picker behaviour, kept as the default.
    pub family: String,
    /// In-progress IME composition at the end of `text`
    /// (the entry caret). Display-only: never rasterized,
    /// persisted, or counted as committed content.
    pub composition: Option<CompositionState>,
    /// Candidate list for `composition`, when the backend
    /// supplies one (Windows IMM). Display-only, like the
    /// composition itself.
    pub candidates: Option<CandidateList>,
}

impl TextEntry {
    pub fn new(x: f32, y: f32, size: f32, bold: bool, color: u32) -> Self {
        Self {
            x,
            y,
            text: String::new(),
            size: clamp_text_size(size),
            bold,
            color,
            family: String::new(),
            composition: None,
            candidates: None,
        }
    }

    /// Insert committed text (platform `Text` events),
    /// normalised by [`normalize_entry_text`]: CRLF/CR and
    /// Unicode line separators become one line break, tabs
    /// become four spaces, control/bidi characters drop.
    /// Returns how many characters were inserted.
    pub fn insert(&mut self, s: &str) -> usize {
        let room = TEXT_MAX_CHARS.saturating_sub(self.text.chars().count());
        let normalized = normalize_entry_text(s, room);
        let added = normalized.chars().count();
        self.text.push_str(&normalized);
        added
    }

    pub fn newline(&mut self) {
        self.insert("\n");
    }

    /// Delete the last grapheme cluster (a line break counts
    /// as one; a flag, ZWJ emoji sequence or base+combining
    /// marks go together rather than leaving a dangling
    /// half). A no-op while composing: the IME owns
    /// Backspace then (it edits the preedit), and deleting
    /// committed text under it would desync the composition.
    pub fn backspace(&mut self) -> bool {
        if self.is_composing() || self.text.is_empty() {
            return false;
        }
        let start = last_grapheme_start(&self.text);
        self.text.truncate(start);
        true
    }

    /// True while an IME composition is in progress.
    pub fn is_composing(&self) -> bool {
        self.composition.as_ref().is_some_and(|c| !c.is_empty())
    }

    /// Replace the composition from a platform preedit
    /// event. `None` (or an empty composition) clears the
    /// preedit and its candidates: that is both the IME
    /// commit-clear and the IME cancel signal — committed
    /// text is untouched either way, and a commit's text
    /// arrives separately via [`TextEntry::commit_text`].
    /// The preedit is capped so committed + preedit never
    /// exceeds [`TEXT_MAX_CHARS`]. Returns true when the
    /// visible composition changed.
    pub fn set_composition(&mut self, composition: Option<CompositionState>) -> bool {
        let next = composition.and_then(|c| {
            let room = TEXT_MAX_CHARS.saturating_sub(self.text.chars().count());
            let c = CompositionState::new(&c.text, c.cursor, c.selection, room);
            (!c.is_empty()).then_some(c)
        });
        if next.is_none() {
            self.candidates = None;
        }
        let changed = self.composition != next;
        self.composition = next;
        changed
    }

    /// Replace the candidate list from a platform event.
    /// Ignored (cleared) when no composition is active, so a
    /// stale list cannot outlive its preedit.
    pub fn set_candidates(&mut self, candidates: Option<CandidateList>) -> bool {
        let next = if self.is_composing() {
            // Re-sanitize: CandidateList fields are public, so
            // a hand-built list must not bypass the caps.
            candidates
                .map(|c| CandidateList::new(c.items, c.selected, c.page_start, c.page_size))
                .filter(|c| !c.is_empty())
        } else {
            None
        };
        let changed = self.candidates != next;
        self.candidates = next;
        changed
    }

    /// Cancel the composition locally (Esc while composing,
    /// focus loss): preedit and candidates go away, the
    /// committed text and the entry itself stay. Returns
    /// true when there was a composition to cancel.
    pub fn cancel_composition(&mut self) -> bool {
        let had = self.is_composing() || self.candidates.is_some();
        self.composition = None;
        self.candidates = None;
        had
    }

    /// Insert text the IME (or keyboard) committed: clears
    /// any composition first, so a commit that arrives
    /// before the backend's preedit-clear cannot leave the
    /// preedit displayed twice. Returns characters inserted.
    pub fn commit_text(&mut self, s: &str) -> usize {
        self.cancel_composition();
        self.insert(s)
    }

    /// Wayland `delete_surrounding_text`: the IME asks to
    /// delete `before` bytes before the caret and `after`
    /// bytes after it. The entry caret is at the end of the
    /// committed text, so only `before` can bite (snapped to
    /// a char boundary, never into the preedit); `after` is
    /// honestly a no-op. Returns characters deleted.
    pub fn delete_surrounding(&mut self, before: u32, _after: u32) -> usize {
        if before == 0 || self.text.is_empty() {
            return 0;
        }
        let keep = snap_boundary(&self.text, self.text.len().saturating_sub(before as usize));
        let deleted = self.text[keep..].chars().count();
        self.text.truncate(keep);
        deleted
    }

    /// What the entry preview shows: committed text with the
    /// preedit appended at the caret (end of the last line).
    pub fn display_text(&self) -> String {
        match &self.composition {
            Some(c) if !c.is_empty() => format!("{}{}", self.text, c.text),
            _ => self.text.clone(),
        }
    }

    /// Byte range of the preedit inside [`Self::display_text`],
    /// for the composition underline. `None` when not composing.
    pub fn composition_range(&self) -> Option<(usize, usize)> {
        self.composition
            .as_ref()
            .filter(|c| !c.is_empty())
            .map(|c| (self.text.len(), self.text.len() + c.text.len()))
    }

    /// Nothing worth committing: empty, or whitespace/line
    /// breaks only. Such an entry commits no pixels and must
    /// not create an undo step.
    pub fn is_blank(&self) -> bool {
        self.text.trim().is_empty()
    }

    pub fn line_count(&self) -> usize {
        self.text.split('\n').count()
    }

    /// Line height in canvas pixels, from the same effective
    /// size the rasterizer uses, so a hand-built entry with
    /// an out-of-range or non-finite size still measures and
    /// paints consistently instead of spacing lines by NaN.
    pub fn line_height(&self) -> f32 {
        effective_size(self.size) * 1.25
    }
}

/// The size glyphs are actually rasterized at: the GUI range
/// is 12..=96, but scaled/re-opened objects may legitimately
/// sit outside it, so the rasterizer allows 4..=512 and
/// falls back to 32 for a non-finite size. Measure, line
/// height and rasterize all go through here so they agree.
fn effective_size(size: f32) -> f32 {
    if size.is_finite() {
        size.clamp(4.0, 512.0)
    } else {
        32.0
    }
}

/// Cap on a measured box dimension, matching the project
/// file's text-geometry limit, so a measured object always
/// reloads from its own project.
const MAX_MEASURED_DIM: f32 = 1_000_000.0;

/// Measured box `(width, height)` of an entry in canvas pixels:
/// widest line by glyph advances (plus the bold offset), and
/// one line height per line. Always finite and within the
/// project geometry cap, even for a hand-built entry or a
/// font whose advances come back non-finite.
pub fn measure_entry(font: &Font, entry: &TextEntry) -> (f32, f32) {
    let size = effective_size(entry.size);
    let bold_dx = if entry.bold { bold_offset(size) } else { 0.0 };
    // Measure only what the entry cap allows: a hand-built
    // entry past TEXT_MAX_CHARS must not make measuring scan
    // (or lay out) unbounded text.
    let capped: String = entry.text.chars().take(TEXT_MAX_CHARS).collect();
    let width = capped
        .split('\n')
        .map(|line| font.measure(line, size))
        .filter(|w| w.is_finite())
        .fold(0.0f32, f32::max)
        + bold_dx;
    let height = capped.split('\n').count() as f32 * entry.line_height();
    (
        width.clamp(0.0, MAX_MEASURED_DIM),
        height.clamp(0.0, MAX_MEASURED_DIM),
    )
}

/// Horizontal offset of the synthetic-bold second strike.
fn bold_offset(size: f32) -> f32 {
    (size * 0.035).round().max(1.0)
}

/// Rasterize an entry into a canvas, blending glyph coverage
/// in the entry colour. Returns the number of distinct
/// canvas pixels touched (coverage > 0, in bounds; the bold
/// second strike does not double-count its overlap). A blank
/// entry, a fully transparent colour, or a non-finite entry
/// position touches nothing. Text running off the canvas
/// edge is clipped — glyph bitmaps are intersected with the
/// canvas before iterating, and lines/glyphs far outside it
/// are skipped without rasterizing, so a hand-built entry
/// at extreme coordinates cannot make this churn through
/// billions of out-of-bounds pixels or paint at the origin
/// through a saturating float cast.
pub fn rasterize_entry(canvas: &mut Canvas, font: &Font, entry: &TextEntry) -> usize {
    // An inconsistent canvas (truncated buffer, over-cap
    // dims) accepts no writes; reporting touched pixels for
    // it would be a false success.
    if !is_consistent_canvas(canvas)
        || entry.is_blank()
        || !entry.x.is_finite()
        || !entry.y.is_finite()
    {
        return 0;
    }
    let size = effective_size(entry.size);
    let ascent = font.ascender() as f32 / font.units_per_em().max(1) as f32 * size;
    let ascent = if ascent.is_finite() && ascent > 1.0 {
        ascent.min(size * 4.0)
    } else {
        size * 0.8
    };
    let base_alpha = (entry.color >> 24) & 0xff;
    if base_alpha == 0 {
        return 0;
    }
    let strikes: &[f32] = if entry.bold {
        &[0.0, bold_offset(size)]
    } else {
        &[0.0]
    };
    // Glyph ink sits within roughly an em of the pen/baseline;
    // anything further out than this margin cannot touch the
    // canvas however the bearings fall.
    let margin = size * 2.0 + 64.0;
    let (cw, ch) = (canvas.width as f32, canvas.height as f32);
    let mut touched: std::collections::HashSet<(i32, i32)> = std::collections::HashSet::new();
    // Rasterize at most the entry cap of characters, however
    // much text a hand-built entry carries. Cap before
    // splitting so a huge hand-built line is never scanned
    // whole, and charge each newline only between lines:
    // charging a phantom leading newline dropped the 512th
    // character of an exactly-at-cap entry from the raster
    // while the model retained it.
    let capped: String = entry.text.chars().take(TEXT_MAX_CHARS).collect();
    let mut budget = TEXT_MAX_CHARS;
    for (row, line) in capped.split('\n').enumerate() {
        if budget == 0 {
            break;
        }
        if row > 0 {
            budget = budget.saturating_sub(1); // the newline itself
        }
        let baseline = entry.y + ascent + row as f32 * entry.line_height();
        if !baseline.is_finite() || baseline < -margin || baseline > ch + margin {
            continue;
        }
        let mut pen = entry.x;
        for ch in line.chars() {
            if budget == 0 {
                break;
            }
            budget -= 1;
            // Advances are non-negative, so once the pen is
            // past the right edge (plus bearing margin) the
            // rest of the line is too.
            if pen - margin > cw {
                break;
            }
            let gid = font.glyph_id(ch);
            if pen + margin >= 0.0 {
                let bmp = font.rasterize(gid, size);
                if !bmp.is_empty() {
                    for dx in strikes {
                        // i64 origins: a far-off pen saturates
                        // the float cast instead of wrapping
                        // back onto the canvas.
                        let origin_x = (pen + *dx).round() as i64 + bmp.left as i64;
                        let origin_y = baseline.round() as i64 - bmp.top as i64;
                        let bx_lo = (-origin_x).clamp(0, bmp.width as i64);
                        let bx_hi = (canvas.width as i64 - origin_x).clamp(0, bmp.width as i64);
                        let by_lo = (-origin_y).clamp(0, bmp.height as i64);
                        let by_hi = (canvas.height as i64 - origin_y).clamp(0, bmp.height as i64);
                        for by in by_lo..by_hi {
                            for bx in bx_lo..bx_hi {
                                let coverage = bmp.at(bx as u32, by as u32) as u32;
                                if coverage == 0 {
                                    continue;
                                }
                                let a = coverage * base_alpha / 255;
                                if a == 0 {
                                    continue;
                                }
                                let (px, py) = ((origin_x + bx) as i32, (origin_y + by) as i32);
                                canvas.set(px, py, (entry.color & 0x00ff_ffff) | (a << 24));
                                touched.insert((px, py));
                            }
                        }
                    }
                }
            }
            let advance = font.advance_px(gid, size);
            pen += if advance.is_finite() {
                advance.max(0.0)
            } else {
                0.0
            };
            if !pen.is_finite() {
                break;
            }
        }
    }
    touched.len()
}

/// Family name within the project byte cap, control/format
/// characters dropped. Scanning stops once the cap is full
/// (or after a bounded number of dropped characters), so a
/// hand-built megabyte family is never cloned or collected
/// whole just to be truncated.
fn sanitize_family(raw: &str) -> String {
    let mut out = String::new();
    for c in raw.chars().take(4096) {
        if c.is_control() || is_format_control(c) {
            continue;
        }
        if out.len() + c.len_utf8() > 256 {
            break;
        }
        out.push(c);
    }
    out
}

/// Render an entry into a retained [`TextObject`] for a
/// `width` x `height` document: glyphs are rasterized on a
/// transparent canvas (clipped to the document, exactly as
/// the old rasterize-into-layer commit clipped) and cropped
/// to their ink bounding box. `None` for a blank entry or
/// one that touches no pixels (fully off-canvas / no ink),
/// so callers never store an invisible object or an undo
/// step for it. The returned id is 0 (unassigned);
/// `Document::add_text_object` assigns the real one.
pub fn make_text_object(
    entry: &TextEntry,
    font: &Font,
    width: u32,
    height: u32,
) -> Option<TextObject> {
    if entry.is_blank() || width == 0 || height == 0 {
        return None;
    }
    if !entry.x.is_finite() || !entry.y.is_finite() {
        return None;
    }
    // Documents cap at 8192 per axis (Canvas::new clamps);
    // a larger request would silently rasterize into a
    // smaller canvas and misplace the raster, so refuse it
    // instead of allocating a clamped 256 MiB stand-in.
    if width > 8192 || height > 8192 {
        return None;
    }
    // Normalise to what the model/persistence guarantees:
    // size in the GUI range, content normalised and within
    // the entry cap, family within the project byte cap, so
    // a hand-built entry cannot create an object its own
    // project file would refuse to load back (or that would
    // change content/family across a save/reload).
    // Build the normalised entry field by field instead of
    // cloning first: a hand-built entry's text/family may be
    // unbounded, and the caps must bite before any copy.
    // Preedit is display-only and never reaches the object.
    let owned = TextEntry {
        x: entry.x,
        y: entry.y,
        text: normalize_entry_text(&entry.text, TEXT_MAX_CHARS),
        size: clamp_text_size(entry.size),
        bold: entry.bold,
        color: entry.color,
        family: sanitize_family(&entry.family),
        composition: None,
        candidates: None,
    };
    if owned.text.trim().is_empty() {
        return None;
    }
    let entry = &owned;
    let mut full = Canvas::new(width, height, 0x0000_0000);
    if rasterize_entry(&mut full, font, entry) == 0 {
        return None;
    }
    // Ink bounding box (alpha > 0).
    let (mut x0, mut y0) = (width as i32, height as i32);
    let (mut x1, mut y1) = (-1i32, -1i32);
    for y in 0..height as i32 {
        for x in 0..width as i32 {
            if (full.pixels[(y as u32 * width + x as u32) as usize] >> 24) != 0 {
                x0 = x0.min(x);
                y0 = y0.min(y);
                x1 = x1.max(x);
                y1 = y1.max(y);
            }
        }
    }
    if x1 < x0 || y1 < y0 {
        return None;
    }
    let (rw, rh) = ((x1 - x0 + 1) as u32, (y1 - y0 + 1) as u32);
    let mut pixels = vec![0u32; (rw * rh) as usize];
    for y in 0..rh as i32 {
        for x in 0..rw as i32 {
            pixels[(y as u32 * rw + x as u32) as usize] =
                full.pixels[((y0 + y) as u32 * width + (x0 + x) as u32) as usize];
        }
    }
    let (mw, mh) = measure_entry(font, entry);
    Some(TextObject {
        id: 0,
        // Clamp the stored origin near the canvas: an entry
        // far off-canvas whose ink reaches in must still
        // save/reopen (project geometry cap), not commit
        // into an unsavable state.
        x: entry.x.clamp(-8192.0, width as f32 + 8192.0),
        y: entry.y.clamp(-8192.0, height as f32 + 8192.0),
        text: entry.text.clone(),
        size: entry.size,
        bold: entry.bold,
        color: entry.color,
        family: entry.family.clone(),
        // Hit bounds cover the measured box and any ink that
        // overhangs it (italic-ish bearings, descenders),
        // capped at the project geometry limit so an entry
        // far off-canvas whose ink just reaches in still
        // reloads from its own project file.
        width: mw
            .max((x1 as f32 + 1.0 - entry.x.clamp(-8192.0, width as f32 + 8192.0)).max(0.0))
            .min(MAX_MEASURED_DIM),
        height: mh
            .max((y1 as f32 + 1.0 - entry.y.clamp(-8192.0, height as f32 + 8192.0)).max(0.0))
            .min(MAX_MEASURED_DIM),
        raster_origin_x: x0,
        raster_origin_y: y0,
        raster: Canvas::from_pixels(rw, rh, pixels)?,
    })
}

/// Like [`make_text_object`], resolving the suite UI font.
/// `None` when blank/off-canvas or no font loads at all.
pub fn make_text_object_ui_font(entry: &TextEntry, width: u32, height: u32) -> Option<TextObject> {
    let font = crabby_text::load_ui_font()?;
    make_text_object(entry, &font, width, height)
}

/// The editable entry for re-opening an object (double-click):
/// every model field round-trips into the entry. A corrupt
/// or hand-built object is sanitised on the way in (finite
/// position, normalised/capped content, control-free family)
/// so re-editing cannot poison the preview or re-store what
/// the entry itself would never accept.
pub fn entry_from_object(obj: &TextObject) -> TextEntry {
    TextEntry {
        x: if obj.x.is_finite() { obj.x } else { 0.0 },
        y: if obj.y.is_finite() { obj.y } else { 0.0 },
        text: normalize_entry_text(&obj.text, TEXT_MAX_CHARS),
        size: clamp_text_size(obj.size),
        bold: obj.bold,
        color: obj.color,
        family: sanitize_family(&obj.family),
        composition: None,
        candidates: None,
    }
}

/// Rasterize an entry straight into a canvas using the suite
/// UI font (the pre-editable-text commit). Kept for callers
/// that explicitly want pixels; the GUI now commits retained
/// objects via [`make_text_object`]. Returns pixels touched;
/// 0 for a blank entry or if no font could be loaded.
pub fn commit_entry(canvas: &mut Canvas, entry: &TextEntry) -> usize {
    if entry.is_blank() {
        return 0;
    }
    match crabby_text::load_ui_font() {
        Some(font) => rasterize_entry(canvas, &font, entry),
        None => 0,
    }
}

/// Commit an entry in a specific face — the font picker's
/// chosen family, already resolved to a loadable font by
/// `font_picker::FontCatalog::resolve`. Same rasterizer,
/// same blending; only the glyphs change.
pub fn commit_entry_with_font(canvas: &mut Canvas, entry: &TextEntry, font: &Font) -> usize {
    rasterize_entry(canvas, font, entry)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::document::{DocHistory, Document};

    const WHITE: u32 = 0xffff_ffff;
    const INK: u32 = 0xff10_243e;

    fn font() -> Font {
        crabby_text::load_ui_font().expect("UI font (embedded fallback) loads")
    }

    fn entry(text: &str, size: f32, color: u32) -> TextEntry {
        let mut e = TextEntry::new(20.0, 20.0, size, false, color);
        e.insert(text);
        e
    }

    fn changed_pixels(before: &Canvas, after: &Canvas) -> Vec<(i32, i32, u32)> {
        let mut out = Vec::new();
        for y in 0..after.height as i32 {
            for x in 0..after.width as i32 {
                let (a, b) = (before.get(x, y).unwrap(), after.get(x, y).unwrap());
                if a != b {
                    out.push((x, y, b));
                }
            }
        }
        out
    }

    #[test]
    fn commit_rasterizes_pixels_in_expected_region() {
        let f = font();
        let mut canvas = Canvas::new(320, 160, WHITE);
        let before = canvas.clone();
        let e = entry("Crabby", 48.0, INK);
        let touched = rasterize_entry(&mut canvas, &f, &e);
        assert!(touched > 200, "glyph coverage touched {touched} px");
        let changed = changed_pixels(&before, &canvas);
        assert!(!changed.is_empty());
        let (w, h) = measure_entry(&f, &e);
        for (x, y, _) in &changed {
            assert!(
                *x >= 15 && (*x as f32) < 20.0 + w + 4.0,
                "x={x} outside text box width {w}"
            );
            assert!(
                *y >= 15 && (*y as f32) < 20.0 + h + 12.0,
                "y={y} outside text box height {h}"
            );
        }
        // Far corner untouched.
        assert_eq!(canvas.get(310, 150), Some(WHITE));
    }

    #[test]
    fn empty_and_whitespace_entries_commit_nothing() {
        let f = font();
        for text in ["", "   ", "\n\n", " \n "] {
            let mut canvas = Canvas::new(120, 80, WHITE);
            let e = entry(text, 32.0, INK);
            assert!(e.is_blank(), "{text:?}");
            assert_eq!(rasterize_entry(&mut canvas, &f, &e), 0);
            assert!(canvas.pixels.iter().all(|p| *p == WHITE));
        }
    }

    #[test]
    fn size_and_color_are_respected() {
        let f = font();
        // Colour: fully covered pixels take the entry colour.
        let mut canvas = Canvas::new(320, 160, WHITE);
        rasterize_entry(&mut canvas, &f, &entry("MMMM", 64.0, 0xffc0_392b));
        let exact = canvas.pixels.iter().filter(|p| **p == 0xffc0_392b).count();
        assert!(exact > 100, "solid colour pixels: {exact}");
        // Size: a 72px entry covers far more than a 16px one,
        // and measures wider/taller.
        let small = entry("Crabby Paint", 16.0, INK);
        let large = entry("Crabby Paint", 72.0, INK);
        let (sw, sh) = measure_entry(&f, &small);
        let (lw, lh) = measure_entry(&f, &large);
        assert!(lw > sw * 3.0 && lh > sh * 3.0, "{sw}x{sh} vs {lw}x{lh}");
        let mut c1 = Canvas::new(640, 200, WHITE);
        let mut c2 = Canvas::new(640, 200, WHITE);
        let t1 = rasterize_entry(&mut c1, &f, &small);
        let t2 = rasterize_entry(&mut c2, &f, &large);
        assert!(t2 > t1 * 4, "touched small={t1} large={t2}");
    }

    #[test]
    fn bold_thickens_and_multiline_stacks() {
        let f = font();
        let plain = entry("Crabby", 48.0, INK);
        let mut bold = plain.clone();
        bold.bold = true;
        let mut c1 = Canvas::new(320, 160, WHITE);
        let mut c2 = Canvas::new(320, 160, WHITE);
        rasterize_entry(&mut c1, &f, &plain);
        rasterize_entry(&mut c2, &f, &bold);
        let solid = |c: &Canvas| c.pixels.iter().filter(|p| **p == INK).count();
        assert!(
            solid(&c2) > solid(&c1),
            "bold solid {} vs plain {}",
            solid(&c2),
            solid(&c1)
        );

        // Two lines paint in both line bands, second below first.
        let mut canvas = Canvas::new(320, 200, WHITE);
        let before = canvas.clone();
        let e = entry("Top\nBottom", 40.0, INK);
        assert_eq!(e.line_count(), 2);
        rasterize_entry(&mut canvas, &f, &e);
        let changed = changed_pixels(&before, &canvas);
        let band = |y0: i32, y1: i32| {
            changed
                .iter()
                .filter(|(_, y, _)| *y >= y0 && *y < y1)
                .count()
        };
        assert!(band(20, 70) > 50, "first line band");
        assert!(band(70, 130) > 50, "second line band");
    }

    #[test]
    fn editing_insert_backspace_and_cap() {
        let mut e = TextEntry::new(0.0, 0.0, 32.0, false, INK);
        assert_eq!(e.insert("Crab"), 4);
        e.newline();
        assert_eq!(e.insert("by\u{7}"), 2, "control chars dropped");
        assert_eq!(e.text, "Crab\nby");
        assert!(e.backspace());
        assert!(e.backspace());
        assert!(e.backspace(), "backspace removes the line break");
        assert_eq!(e.text, "Crab");
        let mut big = TextEntry::new(0.0, 0.0, 32.0, false, INK);
        big.insert(&"x".repeat(TEXT_MAX_CHARS + 50));
        assert_eq!(big.text.chars().count(), TEXT_MAX_CHARS);
        assert_eq!(clamp_text_size(4.0), TEXT_SIZE_MIN);
        assert_eq!(clamp_text_size(400.0), TEXT_SIZE_MAX);
    }

    #[test]
    fn commit_is_one_undo_step_on_the_active_layer() {
        // The GUI pattern: push history once, rasterize into the
        // active layer. Undo restores the pre-text document and
        // the text respects layer opacity at composite time.
        let mut doc = Document::new(320, 160, WHITE);
        assert!(doc.add_layer());
        let mut history = DocHistory::default();
        history.push(&doc);
        let touched = commit_entry(doc.active_canvas_mut(), &entry("Crabby", 48.0, INK));
        assert!(touched > 200, "commit_entry touched {touched}");
        assert_ne!(doc.flatten().pixels, vec![WHITE; 320 * 160]);
        // Half-opacity layer: solid ink pixels composite lighter.
        doc.layers[1].opacity = 0.5;
        let flat = doc.flatten();
        let darkest = flat.pixels.iter().map(|p| (p >> 16) & 0xff).min().unwrap();
        assert!(
            darkest > 0x60,
            "opacity lightened ink: min red {darkest:#x}"
        );
        doc.layers[1].opacity = 1.0;
        assert!(history.undo(&mut doc));
        assert!(doc.flatten().pixels.iter().all(|p| *p == WHITE));
        assert!(history.redo(&mut doc));
        assert!(doc.flatten().pixels.iter().any(|p| *p == INK));
    }

    #[test]
    fn chosen_family_changes_committed_glyphs() {
        // The font picker's promise: committing in a chosen
        // family paints that family's glyphs, not the UI
        // font's. Serif vs sans DejaVu must differ visibly.
        use crate::font_picker::FontCatalog;
        let mut db = crabby_text::FontDatabase::new();
        let mut added = 0;
        for path in [
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSerif.ttf",
        ] {
            added += db.add_file(std::path::Path::new(path));
        }
        if added < 2 {
            return; // DejaVu not installed in this environment
        }
        let catalog = FontCatalog::from_database(db);
        let paint_in = |family: &str| {
            let resolved = catalog.resolve(Some(family)).expect("family resolves");
            assert!(!resolved.fell_back, "{family} must not fall back");
            let mut canvas = Canvas::new(480, 160, WHITE);
            let mut e = entry("Crabby Paint", 56.0, INK);
            e.family = family.to_string();
            let touched = commit_entry_with_font(&mut canvas, &e, &resolved.font);
            assert!(touched > 500, "{family} touched {touched}");
            canvas.pixels
        };
        let sans = paint_in("DejaVu Sans");
        let serif = paint_in("DejaVu Serif");
        let differing = sans.iter().zip(&serif).filter(|(a, b)| a != b).count();
        assert!(
            differing > 1000,
            "serif vs sans glyphs differ in {differing} px"
        );
    }

    #[test]
    fn off_canvas_text_clips_without_panicking() {
        let f = font();
        let mut canvas = Canvas::new(80, 60, WHITE);
        let mut e = entry("Crabby Paint", 48.0, INK);
        e.x = 60.0;
        e.y = 40.0;
        assert!(rasterize_entry(&mut canvas, &f, &e) > 0);
        e.x = -500.0;
        e.y = -500.0;
        assert_eq!(rasterize_entry(&mut canvas, &f, &e), 0);
    }
    #[test]
    fn editable_text_object_lifecycle_create_edit_move_delete_undo() {
        let f = font();
        let mut doc = Document::new(480, 240, WHITE);
        assert!(doc.add_layer()); // text lives on layer 1
        let mut history = DocHistory::default();

        // Create: retained on the layer, layer pixels untouched,
        // flatten (the export image) shows the ink.
        history.push(&doc);
        let mut e = entry("Crabby", 48.0, INK);
        e.family = "DejaVu Sans".into();
        let obj = make_text_object(&e, &f, doc.width, doc.height).expect("object renders");
        assert!(
            obj.width > 80.0 && obj.height > 40.0,
            "bounds {}x{}",
            obj.width,
            obj.height
        );
        let id = doc.add_text_object(obj).expect("added");
        assert_eq!(doc.text_object_count(), 1);
        assert!(
            doc.layers[1].canvas.pixels.iter().all(|px| *px == 0),
            "commit must not rasterize into the layer"
        );
        let created = doc.flatten();
        assert!(created.pixels.iter().filter(|px| **px == INK).count() > 200);
        // Hit test finds it; empty canvas does not.
        assert_eq!(doc.find_text_at(30.0, 30.0), Some((1, id)));
        assert_eq!(doc.find_text_at(470.0, 230.0), None);
        let stored = doc.text_object(1, id).unwrap();
        assert_eq!(
            (
                stored.text.as_str(),
                stored.family.as_str(),
                stored.size,
                stored.color
            ),
            ("Crabby", "DejaVu Sans", 48.0, INK)
        );
        // While re-editing, the object is hidden from the
        // composite so the preview is the only copy.
        assert!(doc
            .flatten_excluding(Some((1, id)))
            .pixels
            .iter()
            .all(|px| *px == WHITE));

        // Edit: replace content + colour; old glyphs are gone
        // cleanly (no residue where the longer word was), and
        // the export pixels change.
        history.push(&doc);
        let mut edited = entry_from_object(doc.text_object(1, id).unwrap());
        edited.text = "Hi".into();
        edited.color = 0xffc0_392b;
        let replacement = make_text_object(&edited, &f, doc.width, doc.height).unwrap();
        assert!(doc.replace_text_object(1, id, replacement));
        let after_edit = doc.flatten();
        assert_ne!(
            after_edit.pixels, created.pixels,
            "export pixels change after edit"
        );
        assert_ne!(
            crate::encode_png_rgba(&after_edit.pixels, after_edit.width, after_edit.height),
            crate::encode_png_rgba(&created.pixels, created.width, created.height),
            "exported PNG bytes change after edit"
        );
        assert!(
            after_edit.pixels.iter().all(|px| *px != INK),
            "old ink colour must not linger after re-edit"
        );
        assert!(after_edit.pixels.contains(&0xffc0_392b));
        // Right side of the old word's box is clean again.
        for y in 20..80 {
            for x in 220..420 {
                assert_eq!(after_edit.get(x, y), Some(WHITE), "residue at {x},{y}");
            }
        }

        // Move: ink follows, origin is clean.
        history.push(&doc);
        assert!(doc.move_text_object(1, id, 300.0, 150.0));
        let moved = doc.flatten();
        assert_eq!(doc.find_text_at(310.0, 160.0), Some((1, id)));
        assert_eq!(doc.find_text_at(30.0, 30.0), None);
        for y in 20..90 {
            for x in 20..160 {
                assert_eq!(moved.get(x, y), Some(WHITE), "move residue at {x},{y}");
            }
        }
        assert!(moved.pixels.contains(&0xffc0_392b));

        // Delete, then walk the whole history back and forth:
        // delete -> move -> edit -> create, each one undo step.
        history.push(&doc);
        assert!(doc.remove_text_object(1, id).is_some());
        assert!(doc.flatten().pixels.iter().all(|px| *px == WHITE));
        assert!(history.undo(&mut doc)); // un-delete
        assert_eq!(doc.text_object(1, id).unwrap().text, "Hi");
        assert!(history.undo(&mut doc)); // un-move
        assert_eq!(doc.text_object(1, id).unwrap().x, 20.0);
        assert!(history.undo(&mut doc)); // un-edit
        assert_eq!(doc.text_object(1, id).unwrap().text, "Crabby");
        assert_eq!(doc.flatten().pixels, created.pixels);
        assert!(history.undo(&mut doc)); // un-create
        assert_eq!(doc.text_object_count(), 0);
        assert!(history.redo(&mut doc));
        assert_eq!(doc.text_object(1, id).unwrap().text, "Crabby");
        assert_eq!(doc.flatten().pixels, created.pixels);
    }

    #[test]
    fn merge_down_and_duplicate_handle_text_objects() {
        let f = font();
        let mut doc = Document::new(320, 160, WHITE);
        // Text on the background, then a translucent layer with
        // its own text merged over it.
        let below = make_text_object(&entry("below", 40.0, INK), &f, 320, 160).unwrap();
        let below_id = doc.add_text_object(below).unwrap();
        assert!(doc.add_layer());
        doc.active_canvas_mut().clear(0x8040_80c0);
        let top = make_text_object(&entry("top", 40.0, 0xffc0_392b), &f, 320, 160).unwrap();
        let top_id = doc.add_text_object(top).unwrap();
        doc.layers[1].opacity = 0.5;
        let before = doc.flatten().pixels;
        assert!(doc.merge_down());
        assert_eq!(doc.layers.len(), 1);
        assert_eq!(doc.text_object_count(), 0, "merge bakes text to pixels");
        assert_eq!(
            doc.flatten().pixels,
            before,
            "merged export matches pre-merge"
        );
        assert!(doc.text_object(0, below_id).is_none());
        assert!(doc.text_object(0, top_id).is_none());

        // Duplicate: copies are independent objects with fresh ids.
        let mut doc = Document::new(320, 160, WHITE);
        doc.add_layer();
        let obj = make_text_object(&entry("copy me", 40.0, INK), &f, 320, 160).unwrap();
        let id = doc.add_text_object(obj).unwrap();
        assert!(doc.duplicate_active());
        assert_eq!(doc.text_object_count(), 2);
        let copy_id = doc.layers[2].text_objects[0].id;
        assert_ne!(copy_id, id);
        assert!(doc.remove_text_object(2, copy_id).is_some());
        assert!(
            doc.text_object(1, id).is_some(),
            "original survives copy delete"
        );
        // Deleting a layer deletes its text with it.
        doc.active = 1;
        assert!(doc.delete_active());
        assert_eq!(doc.text_object_count(), 0);
    }

    #[test]
    fn blank_and_off_canvas_entries_make_no_object() {
        let f = font();
        assert!(make_text_object(&entry("   ", 40.0, INK), &f, 320, 160).is_none());
        let mut off = entry("Crabby", 40.0, INK);
        off.x = -500.0;
        off.y = -500.0;
        assert!(make_text_object(&off, &f, 320, 160).is_none());
        // Layer opacity/mask gate text exactly like pixels.
        let mut doc = Document::new(320, 160, WHITE);
        doc.add_layer();
        let obj = make_text_object(&entry("Crabby", 48.0, INK), &f, 320, 160).unwrap();
        doc.add_text_object(obj).unwrap();
        doc.layers[1].add_mask(0);
        assert!(
            doc.flatten().pixels.iter().all(|px| *px == WHITE),
            "mask hides text"
        );
        // Applying the (hide-all) mask bakes text away with it.
        assert!(doc.apply_active_mask());
        assert_eq!(doc.text_object_count(), 0);
        assert!(doc.flatten().pixels.iter().all(|px| *px == WHITE));
    }
    #[test]
    fn composition_lifecycle_commit_cancel_and_display() {
        let mut e = entry("fresh ", 40.0, INK);
        assert!(!e.is_composing());
        // Preedit arrives (Japanese conversion in progress):
        // display shows it after the committed text, the
        // committed text itself is untouched.
        let comp = CompositionState::new("にほんご", 12, Some((0, 6)), TEXT_MAX_CHARS);
        assert!(e.set_composition(Some(comp)));
        assert!(e.is_composing());
        assert_eq!(e.text, "fresh ");
        assert_eq!(e.display_text(), "fresh にほんご");
        assert_eq!(e.composition_range(), Some((6, 18)));
        // Same preedit again: no visible change.
        let comp = CompositionState::new("にほんご", 12, Some((0, 6)), TEXT_MAX_CHARS);
        assert!(!e.set_composition(Some(comp)));
        // Candidates ride along only while composing.
        let cands = CandidateList::new(
            vec!["日本語".into(), "にほんご".into(), "日本".into()],
            0,
            0,
            0,
        );
        assert!(e.set_candidates(Some(cands)));
        assert_eq!(e.candidates.as_ref().unwrap().page().len(), 3);
        assert!(e.candidates.as_ref().unwrap().page()[0].2);
        // Backspace is the IME's while composing.
        assert!(!e.backspace());
        assert_eq!(e.text, "fresh ");
        // Commit: the converted text lands, preedit and
        // candidates clear in the same step (commit-before-
        // clear ordering cannot double-display).
        assert_eq!(e.commit_text("日本語"), 3);
        assert_eq!(e.text, "fresh 日本語");
        assert!(!e.is_composing());
        assert!(e.candidates.is_none());
        assert_eq!(e.display_text(), "fresh 日本語");
        // Cancel: preedit goes, committed text and entry stay.
        e.set_composition(Some(CompositionState::new(
            "かんじ",
            9,
            None,
            TEXT_MAX_CHARS,
        )));
        assert!(e.cancel_composition());
        assert_eq!(e.text, "fresh 日本語");
        assert!(!e.cancel_composition(), "nothing left to cancel");
        // Preedit-clear event (IME cancel / commit-clear):
        // same, and candidates cannot outlive it.
        e.set_composition(Some(CompositionState::new("かん", 6, None, TEXT_MAX_CHARS)));
        e.set_candidates(Some(CandidateList::new(vec!["漢".into()], 0, 0, 0)));
        assert!(e.set_composition(None));
        assert!(e.candidates.is_none());
        assert_eq!(e.text, "fresh 日本語");
        // Candidates with no composition are dropped.
        assert!(!e.set_candidates(Some(CandidateList::new(vec!["漢".into()], 0, 0, 0,))));
        assert!(e.candidates.is_none());
    }

    #[test]
    fn composition_sanitizes_clamps_and_never_bakes() {
        let f = font();
        // Controls/newlines dropped, cursor and selection
        // snapped onto char boundaries, reversed selection
        // normalised to start..end, cap honoured.
        let c = CompositionState::new("に\nほ\u{7}ん", 4, Some((9, 3)), 2);
        assert_eq!(c.text, "にほ");
        assert_eq!(c.cursor, 3, "cursor snapped to boundary");
        assert_eq!(c.selection, Some((3, 6)));
        // Committed + preedit share the entry cap.
        let mut e = TextEntry::new(20.0, 20.0, 40.0, false, INK);
        e.insert(&"x".repeat(TEXT_MAX_CHARS - 2));
        e.set_composition(Some(CompositionState::new(
            "にほんご",
            12,
            Some((0, 12)),
            TEXT_MAX_CHARS,
        )));
        assert_eq!(
            e.composition.as_ref().unwrap().text.chars().count(),
            2,
            "preedit truncated to the remaining room"
        );
        // Preedit never reaches a retained object or raster:
        // committing mid-composition stores committed text only.
        let mut e = entry("Crabby", 48.0, INK);
        e.set_composition(Some(CompositionState::new(
            "にほん",
            9,
            None,
            TEXT_MAX_CHARS,
        )));
        let obj = make_text_object(&e, &f, 480, 240).expect("object renders");
        assert_eq!(obj.text, "Crabby", "preedit not persisted");
        let plain = make_text_object(&entry("Crabby", 48.0, INK), &f, 480, 240).unwrap();
        assert_eq!(obj.raster.pixels, plain.raster.pixels);
        assert_eq!((obj.width, obj.height), (plain.width, plain.height));
        // A preedit-only entry is still blank: click-away
        // commits nothing and creates no undo-worthy object.
        let mut e = TextEntry::new(20.0, 20.0, 40.0, false, INK);
        e.set_composition(Some(CompositionState::new(
            "にほん",
            9,
            None,
            TEXT_MAX_CHARS,
        )));
        assert!(e.is_blank());
        assert!(make_text_object(&e, &f, 480, 240).is_none());
        // Candidate sanitizing: empties/controls dropped,
        // indices clamped, page window honoured.
        let cands = CandidateList::new(
            vec![
                "".into(),
                "日\u{1}本".into(),
                "二本".into(),
                "日本語".into(),
            ],
            99,
            1,
            2,
        );
        assert_eq!(cands.items, vec!["日本", "二本", "日本語"]);
        assert_eq!(cands.selected, 2);
        // page_start remaps through the empty-item filter
        // (1 -> 0), then the off-page selection pulls the
        // window to its own page.
        let page = cands.page();
        assert_eq!(page.len(), 1);
        assert_eq!(page[0], (2, "日本語", true));
    }

    #[test]
    fn delete_surrounding_only_bites_before_the_caret() {
        let mut e = entry("fresh 日本語", 40.0, INK);
        // Delete 3 bytes before the caret = the last char.
        assert_eq!(e.delete_surrounding(3, 0), 1);
        assert_eq!(e.text, "fresh 日本");
        // Mid-character byte counts snap down, never split.
        assert_eq!(e.delete_surrounding(4, 0), 2);
        assert_eq!(e.text, "fresh ");
        // Nothing after the caret: `after` is a no-op, and
        // over-deleting stops at the start.
        assert_eq!(e.delete_surrounding(0, 100), 0);
        assert_eq!(e.delete_surrounding(10_000, 0), 6);
        assert_eq!(e.text, "");
        assert_eq!(e.delete_surrounding(5, 0), 0);
    }

    #[test]
    fn insert_normalises_pasted_text() {
        let mut e = TextEntry::new(0.0, 0.0, 32.0, false, INK);
        // CRLF is one break, not two; CR and U+2028 likewise.
        e.insert("a\r\nb\rc\u{2028}d\u{2029}e");
        assert_eq!(e.text, "a\nb\nc\nd\ne");
        assert_eq!(e.line_count(), 5);
        // Tabs become spaces (indentation survives), bidi and
        // format controls drop, ZWJ survives.
        let mut e = TextEntry::new(0.0, 0.0, 32.0, false, INK);
        e.insert("\tx\u{202e}y\u{feff}z\u{200d}w");
        assert_eq!(e.text, "    xyz\u{200d}w");
        // The cap counts normalised characters and a huge
        // paste stops at it.
        let mut e = TextEntry::new(0.0, 0.0, 32.0, false, INK);
        assert_eq!(e.insert(&"\t".repeat(10_000)), TEXT_MAX_CHARS);
        assert_eq!(e.text.chars().count(), TEXT_MAX_CHARS);
    }

    #[test]
    fn backspace_deletes_whole_grapheme_clusters() {
        let cases: &[(&str, &str)] = &[
            ("cafe\u{301}", "caf"),       // combining accent
            ("a\u{1f1fa}\u{1f1f8}", "a"), // one flag
            ("\u{1f1fa}\u{1f1f8}\u{1f1e8}\u{1f1e6}", "\u{1f1fa}\u{1f1f8}"), // second flag only
            ("x\u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467}", "x"), // ZWJ family
            ("x\u{1f44d}\u{1f3fd}", "x"), // skin tone
            ("x1\u{fe0f}\u{20e3}", "x"),  // keycap
            ("x\u{0915}\u{094d}\u{0937}", "x"), // Indic conjunct क्ष
            ("x\u{1100}\u{1161}\u{11a8}", "x"), // Hangul jamo L+V+T
            ("ab\r\n", "ab"),             // CRLF as one
            ("ab\n", "ab"),
            ("ab", "a"),
        ];
        for (before, after) in cases {
            let mut e = TextEntry::new(0.0, 0.0, 32.0, false, INK);
            e.text = before.to_string();
            assert!(e.backspace(), "{before:?}");
            assert_eq!(e.text, *after, "{before:?}");
        }
        let mut e = TextEntry::new(0.0, 0.0, 32.0, false, INK);
        assert!(!e.backspace(), "empty entry");
    }

    #[test]
    fn candidate_page_always_contains_selection() {
        let items: Vec<String> = (0..20).map(|i| format!("c{i}")).collect();
        // Stale page_start hiding the selection: page moves.
        let cands = CandidateList::new(items.clone(), 17, 0, 5);
        assert_eq!(cands.page_start, 15);
        assert!(cands.page().iter().any(|(_, _, sel)| *sel));
        // A backend window already containing the selection
        // is kept as supplied, aligned or not.
        let cands = CandidateList::new(items.clone(), 3, 2, 5);
        assert_eq!(cands.page_start, 2);
        // No paging: everything on one page from 0.
        let cands = CandidateList::new(items, 3, 2, 0);
        assert_eq!(cands.page_start, 0);
        assert_eq!(cands.page().len(), 20);
    }

    #[test]
    fn hostile_geometry_never_paints_at_origin_or_hangs() {
        let f = font();
        // Non-finite position: nothing, canvas untouched.
        for (x, y) in [
            (f32::NAN, 20.0),
            (20.0, f32::INFINITY),
            (f32::NEG_INFINITY, f32::NAN),
        ] {
            let mut canvas = Canvas::new(160, 100, WHITE);
            let mut e = entry("Crabby", 48.0, INK);
            e.x = x;
            e.y = y;
            assert_eq!(rasterize_entry(&mut canvas, &f, &e), 0, "({x}, {y})");
            assert!(canvas.pixels.iter().all(|p| *p == WHITE));
        }
        // Far off-canvas in every direction: clipped away.
        for (x, y) in [
            (1e9, 20.0),
            (-1e9, 20.0),
            (20.0, 1e9),
            (20.0, -1e9),
            (3e38, 3e38),
        ] {
            let mut canvas = Canvas::new(160, 100, WHITE);
            let mut e = entry("Crabby Paint Crabby Paint", 96.0, INK);
            e.x = x;
            e.y = y;
            assert_eq!(rasterize_entry(&mut canvas, &f, &e), 0, "({x}, {y})");
            assert!(canvas.pixels.iter().all(|p| *p == WHITE));
        }
        // Non-finite / out-of-range size: measure and raster
        // agree on the effective size and stay finite.
        for size in [f32::NAN, f32::INFINITY, -50.0, 100_000.0] {
            let mut e = entry("Crabby", 48.0, INK);
            e.size = size;
            let (w, h) = measure_entry(&f, &e);
            assert!(
                w.is_finite() && h.is_finite() && w > 0.0 && h > 0.0,
                "size {size}"
            );
            assert!(e.line_height().is_finite());
            let mut canvas = Canvas::new(640, 400, WHITE);
            assert!(rasterize_entry(&mut canvas, &f, &e) > 0, "size {size}");
        }
        // Bold touched count is distinct pixels, matching the
        // pixels that actually changed.
        let mut canvas = Canvas::new(320, 160, WHITE);
        let before = canvas.clone();
        let mut e = entry("Crabby", 48.0, INK);
        e.bold = true;
        let touched = rasterize_entry(&mut canvas, &f, &e);
        assert_eq!(touched, changed_pixels(&before, &canvas).len());
    }

    #[test]
    fn hand_built_entry_normalises_into_object_and_back() {
        let f = font();
        // Controls/CRLF/bidi in content and an overlong
        // family cannot create an object that changes across
        // save/reload.
        let mut e = entry("Crabby", 48.0, INK);
        e.text = "a\r\nb\u{202e}\tc".into();
        e.family = format!("{}\u{7}", "é".repeat(200));
        let obj = make_text_object(&e, &f, 320, 160).expect("object renders");
        assert_eq!(obj.text, "a\nb    c");
        assert!(obj.family.len() <= 256);
        assert!(obj.family.is_char_boundary(obj.family.len()));
        assert!(!obj.family.contains('\u{7}'));
        // Oversized document request refuses instead of
        // rasterizing into a clamped canvas.
        assert!(make_text_object(&entry("Crabby", 48.0, INK), &f, 8193, 160).is_none());
        assert!(make_text_object(&entry("Crabby", 48.0, INK), &f, 320, 65_536).is_none());
        // Content that normalises to blank makes no object.
        let mut e = entry("Crabby", 48.0, INK);
        e.text = "\u{202e} \u{feff}".into();
        assert!(make_text_object(&e, &f, 320, 160).is_none());
        // Re-opening a corrupt object sanitises it.
        let mut obj = make_text_object(&entry("Crabby", 48.0, INK), &f, 320, 160).unwrap();
        obj.x = f32::NAN;
        obj.text = "a\r\nb\u{202e}".into();
        obj.family = "Fam\u{7}ily".into();
        let reopened = entry_from_object(&obj);
        assert_eq!(reopened.x, 0.0);
        assert_eq!(reopened.text, "a\nb");
        assert_eq!(reopened.family, "Family");
    }
    #[test]
    fn ime_indices_remap_through_sanitizing_filter() {
        // Empty first item filtered: selected=1 meant "A".
        let c = CandidateList::new(vec!["".into(), "A".into(), "B".into()], 1, 1, 0);
        assert_eq!(c.items, vec!["A", "B"]);
        assert_eq!(c.selected, 0);
        assert_eq!(c.page()[0].1, "A");
        assert!(c.page()[0].2);
        // Control char before the clause shifts offsets.
        let comp = CompositionState::new("\u{7}abc", 4, Some((1, 3)), TEXT_MAX_CHARS);
        assert_eq!(comp.text, "abc");
        assert_eq!(comp.cursor, 3);
        assert_eq!(comp.selection, Some((0, 2)));
    }
}
