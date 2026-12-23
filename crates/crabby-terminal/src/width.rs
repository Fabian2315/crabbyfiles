//! Cell-width measurement, grapheme clustering, and text reflow.
//!
//! A terminal grid is measured in cells, but text arrives as
//! Unicode scalar values, and the two disagree constantly: a CJK
//! ideograph occupies two cells, a combining acute occupies none,
//! a family emoji is seven scalars and (on a grapheme-aware
//! terminal) two cells, a flag is two regional indicators and two
//! cells. The shared grid has its own rendering approximation;
//! this module is the pure, testable model the rest of the crate
//! needs for the jobs that are *about* width rather than pixels:
//!
//! - truncating a tab title / status line to a cell budget without
//!   splitting a cluster or leaving a dangling combining mark,
//! - padding columns in agent-facing tables,
//! - wrapping a long line for a narrower pane, and reflowing
//!   scrollback when the window is resized (join soft-wrapped rows
//!   back into logical lines, re-wrap at the new width) without
//!   losing or duplicating text.
//!
//! Honest scope: this is a curated width table (East Asian Wide /
//! Fullwidth ranges, combining marks, emoji presentation ranges,
//! zero-width format characters), not a full UAX #11 + UAX #29
//! implementation with generated tables. The ranges below cover
//! the blocks real terminal output contains; ambiguous-width
//! characters follow the caller's [`Ambiguous`] policy (narrow by
//! default, as most non-CJK locales render them). Clustering
//! handles combining marks, variation selectors, emoji modifiers,
//! ZWJ sequences, regional-indicator pairs, and keycap sequences —
//! the cases that visibly break when split.

/// How East-Asian *ambiguous* characters (box drawing, Greek,
/// Cyrillic, some symbols) are measured. Terminals in CJK locales
/// render them wide; elsewhere narrow. The caller picks; the
/// default matches xterm's default (`cjk_width` off).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Ambiguous {
    #[default]
    Narrow,
    Wide,
}

/// Advisory ceiling for one line handed to [`wrap_line`] /
/// [`reflow`]: scrollback reflow operates line by line, and a
/// single line beyond this is a pathological dump, not text a
/// pane will display. The functions themselves are linear and
/// total at any length; callers screening hostile input should
/// enforce this (or their own) cap before calling.
pub const MAX_LINE_CHARS: usize = 100_000;

/// Cell width of one scalar value: 0, 1, or 2. Control characters
/// (C0/C1/DEL) measure 0 — they move the cursor or do nothing, they
/// never occupy a cell. Tab is the caller's business (its width
/// depends on column), so it also measures 0 here; see
/// [`expand_tabs`].
pub fn char_width(c: char, ambiguous: Ambiguous) -> usize {
    let cp = c as u32;
    if cp < 0x20 || (0x7F..0xA0).contains(&cp) {
        return 0;
    }
    if is_zero_width(cp) {
        return 0;
    }
    if is_wide(cp) {
        return 2;
    }
    if ambiguous == Ambiguous::Wide && is_ambiguous(cp) {
        return 2;
    }
    1
}

/// Cell width of a string, cluster-aware: a ZWJ emoji sequence or
/// a regional-indicator flag measures 2, not the sum of its parts,
/// and combining marks add nothing. This is the number a grid
/// column budget should be checked against.
pub fn str_width(text: &str, ambiguous: Ambiguous) -> usize {
    clusters(text)
        .iter()
        .map(|&(start, end)| cluster_width(&text[start..end], ambiguous))
        .sum()
}

/// Width of one cluster (see [`clusters`]). A cluster containing
/// an emoji-presentation scalar, a ZWJ join, or a regional-
/// indicator pair is 2; otherwise it is the width of its base,
/// with a variation-selector-16 promoting a narrow base to emoji
/// width (`❤` U+2764 + VS16 = 2, bare U+2764 = 1).
pub fn cluster_width(cluster: &str, ambiguous: Ambiguous) -> usize {
    let mut chars = cluster.chars();
    let Some(base) = chars.next() else {
        return 0;
    };
    let rest: Vec<char> = chars.collect();
    let has_vs16 = rest.iter().any(|&c| c == '\u{FE0F}');
    // proof21: a trailing ZWJ joins nothing; only a ZWJ
    // followed by another scalar in the cluster is a join.
    let has_zwj = rest
        .iter()
        .enumerate()
        .any(|(i, &c)| c == '\u{200D}' && i + 1 < rest.len());
    let has_modifier = rest
        .iter()
        .any(|&c| (0x1F3FB..=0x1F3FF).contains(&(c as u32)));
    let is_flag = is_regional_indicator(base as u32);
    let is_keycap = rest.iter().any(|&c| c == '\u{20E3}');
    if is_flag || is_keycap || has_zwj || has_modifier {
        return 2;
    }
    let base_width = char_width(base, ambiguous);
    if has_vs16 && base_width == 1 && is_emoji_capable(base as u32) {
        return 2;
    }
    if base_width == 0 {
        // A leading ZWJ/combining mark joins the following
        // glyph into its cluster; the visible glyph still
        // occupies its cells (proof15). Measure the widest
        // scalar in the cluster instead of swallowing it.
        return rest
            .iter()
            .map(|&c| char_width(c, ambiguous))
            .max()
            .unwrap_or(0);
    }
    base_width
}

/// Split text into user-perceived characters (clusters), returned
/// as byte ranges. Rules, in order:
///
/// - a base scalar plus following combining marks, variation
///   selectors, and emoji skin-tone modifiers is one cluster;
/// - `ZWJ` joins the following cluster into the same unit
///   (family/profession emoji), repeatedly;
/// - two regional indicators pair into one flag cluster; a third
///   starts a new cluster;
/// - a keycap sequence (`1` + VS16 + U+20E3) is one cluster;
/// - CR LF is one cluster; other controls are singletons.
///
/// Concatenating the ranges reproduces the input exactly, always —
/// reflow and truncation rely on that round-trip.
pub fn clusters(text: &str) -> Vec<(usize, usize)> {
    cluster_ranges(text).collect()
}

/// Streaming form of [`clusters`] (proof22, chief-call:
/// new pub API): yields the same ranges without
/// materialising the whole input first, so a caller with
/// a row/output cap can stop early.
pub fn cluster_ranges(text: &str) -> ClusterRanges<'_> {
    ClusterRanges {
        chars: text.char_indices().peekable(),
        text_len: text.len(),
        start: None,
        ri_pending: false,
        join_next: false,
        queued: None,
        done: false,
    }
}

/// Iterator returned by [`cluster_ranges`].
pub struct ClusterRanges<'a> {
    chars: std::iter::Peekable<std::str::CharIndices<'a>>,
    text_len: usize,
    start: Option<usize>,
    ri_pending: bool,
    join_next: bool,
    queued: Option<(usize, usize)>,
    done: bool,
}

impl Iterator for ClusterRanges<'_> {
    type Item = (usize, usize);
    fn next(&mut self) -> Option<Self::Item> {
        if let Some(range) = self.queued.take() {
            return Some(range);
        }
        if self.done {
            return None;
        }
        while let Some((idx, c)) = self.chars.next() {
            let cp = c as u32;
            let end = idx + c.len_utf8();
            let attaches = is_combining(cp)
                || is_variation_selector(cp)
                || (0x1F3FB..=0x1F3FF).contains(&cp)
                || cp == 0x20E3
                || cp == 0x200D;
            let Some(start) = self.start else {
                // First scalar of a cluster.
                self.start = Some(idx);
                self.ri_pending = is_regional_indicator(cp);
                self.join_next = cp == 0x200D;
                if c == '\r' {
                    if let Some(&(_, '\n')) = self.chars.peek() {
                        let _ = self.chars.next();
                        self.start = None;
                        self.ri_pending = false;
                        self.join_next = false;
                        return Some((idx, end + 1));
                    }
                }
                continue;
            };
            if attaches || self.join_next {
                self.join_next = cp == 0x200D;
                if !attaches {
                    self.ri_pending = is_regional_indicator(cp);
                }
                continue;
            }
            if self.ri_pending && is_regional_indicator(cp) {
                self.ri_pending = false;
                continue;
            }
            // Boundary before this scalar.
            self.start = Some(idx);
            self.ri_pending = is_regional_indicator(cp);
            self.join_next = false;
            if c == '\r' {
                if let Some(&(_, '\n')) = self.chars.peek() {
                    let _ = self.chars.next();
                    self.queued = Some((idx, end + 1));
                    self.start = None;
                    self.ri_pending = false;
                }
            }
            return Some((start, idx));
        }
        self.done = true;
        match self.start.take() {
            Some(start) if start < self.text_len => Some((start, self.text_len)),
            _ => None,
        }
    }
}

/// Longest prefix of `text` within `max_chars` scalars
/// that does not split a cluster (proof22, chief-call:
/// new pub API). A scalar cap alone kept half a flag.
pub fn truncate_chars_cluster_safe(text: &str, max_chars: usize) -> &str {
    let mut kept = 0usize;
    let mut end = 0usize;
    for (s, e) in cluster_ranges(text) {
        let n = text[s..e].chars().count();
        if kept + n > max_chars {
            break;
        }
        kept += n;
        end = e;
    }
    &text[..end]
}

/// Truncate to at most `max_cells` cells, appending `ellipsis`
/// (measured in cells, typically `"…"`) when text was cut. Never
/// splits a cluster; a wide cluster that would straddle the budget
/// is dropped whole rather than half-drawn. When `max_cells` is
/// smaller than the ellipsis, the ellipsis itself is truncated.
pub fn truncate_to_width(
    text: &str,
    max_cells: usize,
    ellipsis: &str,
    ambiguous: Ambiguous,
) -> String {
    if str_width(text, ambiguous) <= max_cells {
        return text.to_string();
    }
    let ellipsis_width = str_width(ellipsis, ambiguous);
    if max_cells <= ellipsis_width {
        // No room for content + ellipsis: show a prefix of the
        // ellipsis that fits, so the truncation is still signalled.
        let mut out = String::new();
        let mut used = 0;
        for (s, e) in clusters(ellipsis) {
            let w = cluster_width(&ellipsis[s..e], ambiguous);
            if used + w > max_cells {
                break;
            }
            out.push_str(&ellipsis[s..e]);
            used += w;
        }
        return out;
    }
    let budget = max_cells - ellipsis_width;
    let mut out = String::new();
    let mut used = 0;
    for (s, e) in clusters(text) {
        let cluster = &text[s..e];
        let w = cluster_width(cluster, ambiguous);
        if used + w > budget {
            break;
        }
        out.push_str(cluster);
        used += w;
    }
    out.push_str(ellipsis);
    out
}

/// Pad with spaces to exactly `cells` cell width (no-op when the
/// text is already that wide or wider). `align_right` pads on the
/// left, for numeric columns. `cells` is capped at
/// [`MAX_LINE_CHARS`]: a geometry value from a hostile config or
/// protocol field must not become an unbounded `repeat`
/// allocation (proof round 7).
pub fn pad_to_width(text: &str, cells: usize, align_right: bool, ambiguous: Ambiguous) -> String {
    let cells = cells.min(MAX_LINE_CHARS);
    let width = str_width(text, ambiguous);
    if width >= cells {
        return text.to_string();
    }
    let pad = " ".repeat(cells - width);
    if align_right {
        format!("{pad}{text}")
    } else {
        format!("{text}{pad}")
    }
}

/// Expand tabs to spaces at `tab_stop` columns (measured in cells,
/// wide characters counted). A tab at a stop advances a full stop,
/// as terminals do. `tab_stop == 0` is treated as 8. The stop and
/// the total expansion are capped (proof round 7): one tab at a
/// hostile stop, or many tabs at a large stop, must not amplify a
/// short input into an unbounded allocation. Non-tab content is
/// never truncated; only tab advance is budgeted, to at most
/// `max(MAX_LINE_CHARS, text.len())` output bytes.
pub fn expand_tabs(text: &str, tab_stop: usize, ambiguous: Ambiguous) -> String {
    let stop = if tab_stop == 0 {
        8
    } else {
        tab_stop.min(MAX_LINE_CHARS)
    };
    let budget = MAX_LINE_CHARS.max(text.len());
    let mut out = String::with_capacity(text.len());
    let mut col = 0usize;
    for (s, e) in clusters(text) {
        let cluster = &text[s..e];
        if cluster == "\t" {
            let advance = (stop - (col % stop)).min(budget.saturating_sub(out.len()));
            out.extend(std::iter::repeat(' ').take(advance));
            col = col.saturating_add(advance);
        } else if cluster == "\n" || cluster == "\r\n" || cluster == "\r" {
            out.push_str(cluster);
            col = 0;
        } else {
            out.push_str(cluster);
            col += cluster_width(cluster, ambiguous);
        }
    }
    out
}

/// One wrapped row: the text plus whether it soft-wraps into the
/// next row (the distinction reflow needs to rejoin logical
/// lines, and copy needs to avoid inserting phantom newlines).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrappedRow {
    pub text: String,
    pub soft_wrap: bool,
}

/// Wrap one logical line (no `\n`) to `width` cells. Breaks at
/// cluster boundaries; prefers the last space within the row when
/// one exists in the latter half (word wrap), otherwise breaks
/// hard at the cell budget (long paths/URLs). A wide cluster that
/// would straddle the edge moves to the next row, leaving the
/// last cell blank, as a grid does. `width == 0` yields the line
/// unwrapped. Trailing spaces at a break are consumed, not carried
/// to the next row; interior spacing is preserved.
pub fn wrap_line(text: &str, width: usize, ambiguous: Ambiguous) -> Vec<WrappedRow> {
    if width == 0 || str_width(text, ambiguous) <= width {
        return vec![WrappedRow {
            text: text.to_string(),
            soft_wrap: false,
        }];
    }
    let cluster_list: Vec<&str> = clusters(text).iter().map(|&(s, e)| &text[s..e]).collect();
    let mut rows = Vec::new();
    let mut start = 0usize;
    while start < cluster_list.len() {
        // Greedily take clusters that fit.
        let mut used = 0usize;
        let mut end = start;
        while end < cluster_list.len() {
            let w = cluster_width(cluster_list[end], ambiguous);
            if used + w > width {
                break;
            }
            used += w;
            end += 1;
        }
        if end == cluster_list.len() {
            rows.push(WrappedRow {
                text: cluster_list[start..end].concat(),
                soft_wrap: false,
            });
            break;
        }
        if end == start {
            // A single cluster wider than the row (width 1, wide
            // char): emit it alone rather than loop forever.
            end = start + 1;
            rows.push(WrappedRow {
                text: cluster_list[start..end].concat(),
                soft_wrap: true,
            });
            start = end;
            continue;
        }
        // Word-wrap preference: last space in the latter half.
        let mut break_at = end;
        let mut next_start = end;
        let mut col = 0usize;
        let mut last_space: Option<(usize, usize)> = None; // (cluster idx, col)
        for (offset, cluster) in cluster_list[start..end].iter().enumerate() {
            if *cluster == " " {
                last_space = Some((start + offset, col));
            }
            col += cluster_width(cluster, ambiguous);
        }
        if let Some((space_idx, space_col)) = last_space {
            if space_col >= width / 2 && space_idx > start {
                break_at = space_idx;
                next_start = space_idx + 1;
                // Consume any run of spaces at the break.
                while next_start < cluster_list.len() && cluster_list[next_start] == " " {
                    next_start += 1;
                }
            }
        }
        rows.push(WrappedRow {
            text: cluster_list[start..break_at].concat(),
            // A break that consumed the trailing space run
            // to end-of-line is the final row, not a soft
            // wrap into a row that does not exist (proof24).
            soft_wrap: next_start < cluster_list.len(),
        });
        start = next_start;
    }
    if rows.is_empty() {
        rows.push(WrappedRow {
            text: String::new(),
            soft_wrap: false,
        });
    }
    rows
}

/// Reflow rows wrapped at an old width to a new width: soft-wrapped
/// rows are rejoined into logical lines (with the single space a
/// word-wrap break consumed restored when the break was at a
/// space — see below), then each logical line is re-wrapped.
///
/// Honest limitation, shared by every terminal that does not track
/// per-cell wrap metadata: a soft break consumed either nothing
/// (hard break inside a word) or a run of spaces (word break), and
/// the rows alone do not say which. This implementation rejoins
/// with no space when the next row starts with a non-space and the
/// previous row filled its width exactly-ish, and with one space
/// otherwise. Callers that track exact wrap metadata in the grid
/// should rejoin there and call [`wrap_line`] per logical line;
/// this function is for text-level consumers (export, agent reads)
/// where one space of ambiguity beats losing the reflow entirely.
pub fn reflow(
    rows: &[WrappedRow],
    old_width: usize,
    new_width: usize,
    ambiguous: Ambiguous,
) -> Vec<WrappedRow> {
    let mut logical: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut prev_row_width: Option<usize> = None;
    for row in rows {
        if let Some(prev_width) = prev_row_width {
            // A word-wrap break leaves the previous row short of
            // the old width (the space and the next word did not
            // fit); a hard break fills it. Wide clusters can leave
            // one blank cell, hence the -1 slack — which is also
            // why a hard break one cell short is the documented
            // ambiguity above.
            let prev_filled = old_width > 0 && prev_width >= old_width.saturating_sub(1);
            let next_starts_space = row.text.starts_with(' ');
            if !prev_filled && !next_starts_space && !current.ends_with(' ') {
                current.push(' ');
            }
        }
        current.push_str(&row.text);
        prev_row_width = if row.soft_wrap {
            Some(str_width(&row.text, ambiguous))
        } else {
            None
        };
        if !row.soft_wrap {
            logical.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() || logical.is_empty() {
        logical.push(current);
    }
    let mut out = Vec::new();
    for line in &logical {
        out.extend(wrap_line(line, new_width, ambiguous));
    }
    out
}

fn is_regional_indicator(cp: u32) -> bool {
    (0x1F1E6..=0x1F1FF).contains(&cp)
}

fn is_variation_selector(cp: u32) -> bool {
    (0xFE00..=0xFE0F).contains(&cp) || (0xE0100..=0xE01EF).contains(&cp)
}

fn is_zero_width(cp: u32) -> bool {
    is_combining(cp)
        || is_variation_selector(cp)
        || matches!(
            cp,
            0x061C      // arabic letter mark
            | 0x180E      // mongolian vowel separator
            | 0x200B..=0x200F // ZWSP, ZWNJ, ZWJ, LRM, RLM
            | 0x202A..=0x202E // bidi embeddings/overrides
            | 0x2060..=0x2064 // word joiner, invisible operators
            | 0x2066..=0x206F // bidi isolates
            | 0xFEFF      // BOM / ZWNBSP
            | 0xFFF9..=0xFFFB // interlinear annotation
        )
}

/// Combining marks (general category Mn/Me and the spacing marks
/// terminals treat as zero-width). Curated ranges for the blocks
/// that occur in terminal output.
fn is_combining(cp: u32) -> bool {
    matches!(
        cp,
        0x0300..=0x036F   // combining diacriticals
        | 0x0483..=0x0489 // cyrillic combining
        | 0x0591..=0x05BD | 0x05BF | 0x05C1..=0x05C2 | 0x05C4..=0x05C7 // hebrew accents/points
        | 0x0610..=0x061A | 0x064B..=0x065F | 0x0670 | 0x06D6..=0x06DC
        | 0x06DF..=0x06E4 | 0x06E7..=0x06E8 | 0x06EA..=0x06ED // arabic marks
        | 0x0711 | 0x0730..=0x074A | 0x07A6..=0x07B0 // syriac
        | 0x07EB..=0x07F3 // thaana vowels
        | 0x0816..=0x0819 | 0x081B..=0x0823 | 0x0825..=0x0827 | 0x0829..=0x082D
        | 0x0859..=0x085B // samaritan/mandaic
        | 0x08E3..=0x0902 | 0x093A | 0x093C | 0x0941..=0x0948 | 0x094D
        | 0x0951..=0x0957 | 0x0962..=0x0963 // devanagari signs
        | 0x0981 | 0x09BC | 0x09C1..=0x09C4 | 0x09CD | 0x09E2..=0x09E3 // bengali
        | 0x0A01..=0x0A02 | 0x0A3C | 0x0A41..=0x0A42 | 0x0A47..=0x0A48
        | 0x0A4B..=0x0A4D | 0x0A51 | 0x0A70..=0x0A71 | 0x0A75 // gurmukhi
        | 0x0A81..=0x0A82 | 0x0ABC | 0x0AC1..=0x0AC5 | 0x0AC7..=0x0AC8
        | 0x0ACD | 0x0AE2..=0x0AE3 // gujarati
        | 0x0B01 | 0x0B3C | 0x0B3F | 0x0B41..=0x0B44 | 0x0B4D | 0x0B56
        | 0x0B62..=0x0B63 | 0x0B82 | 0x0BC0 | 0x0BCD // oriya/tamil
        | 0x0C3E..=0x0C40 | 0x0C46..=0x0C48 | 0x0C4A..=0x0C4D | 0x0C55..=0x0C56
        | 0x0C62..=0x0C63 // telugu
        | 0x0C81 | 0x0CBC | 0x0CBF | 0x0CC6 | 0x0CCC..=0x0CCD | 0x0CE2..=0x0CE3 // kannada
        | 0x0D01 | 0x0D41..=0x0D44 | 0x0D4D | 0x0D62..=0x0D63 // malayalam
        | 0x0DCA | 0x0DD2..=0x0DD4 | 0x0DD6 // sinhala
        | 0x0E31 | 0x0E34..=0x0E3A | 0x0E47..=0x0E4E // thai
        | 0x0EB1 | 0x0EB4..=0x0EB9 | 0x0EBB..=0x0EBC | 0x0EC8..=0x0ECD // lao
        | 0x0F18..=0x0F19 | 0x0F35 | 0x0F37 | 0x0F39 | 0x0F71..=0x0F7E
        | 0x0F80..=0x0F84 | 0x0F86..=0x0F87 | 0x0F8D..=0x0F97 | 0x0F99..=0x0FBC
        | 0x0FC6 // tibetan
        | 0x102D..=0x1030 | 0x1032..=0x1037 | 0x1039..=0x103A | 0x103D..=0x103E // myanmar
        | 0x1058..=0x1059 | 0x105E..=0x1060 | 0x1071..=0x1074 | 0x1082
        | 0x1085..=0x1086 | 0x108D | 0x109D
        | 0x135D..=0x135F // ethiopic combining
        | 0x1712..=0x1714 | 0x1732..=0x1734 | 0x1752..=0x1753 | 0x1772..=0x1773 // philippine
        | 0x17B4..=0x17B5 | 0x17B7..=0x17BD | 0x17C6 | 0x17C9..=0x17D3 | 0x17DD // khmer
        | 0x180B..=0x180D // mongolian free variation selectors
        | 0x18A9
        | 0x1920..=0x1922 | 0x1927..=0x1928 | 0x1932 | 0x1939..=0x193B // limbu
        | 0x1A17..=0x1A18 | 0x1A1B | 0x1A56 | 0x1A58..=0x1A5E | 0x1A60
        | 0x1A62 | 0x1A65..=0x1A6C | 0x1A73..=0x1A7C | 0x1A7F // buginese/tai tham
        | 0x1B00..=0x1B03 | 0x1B34 | 0x1B36..=0x1B3A | 0x1B3C | 0x1B42 // balinese
        | 0x1B6B..=0x1B73 | 0x1B80..=0x1B81 | 0x1BA2..=0x1BA5 | 0x1BA8..=0x1BA9
        | 0x1BAB | 0x1BE6 | 0x1BE8..=0x1BE9 | 0x1BED | 0x1BEF..=0x1BF1 // sundanese/batak
        | 0x1C2C..=0x1C33 | 0x1C36..=0x1C37 // lepcha
        | 0x1CD0..=0x1CD2 | 0x1CD4..=0x1CE0 | 0x1CE2..=0x1CE8 | 0x1CED
        | 0x1CF4 | 0x1CF8..=0x1CF9 // vedic
        | 0x1DC0..=0x1DF5 | 0x1DFC..=0x1DFF // combining supplement
        | 0x20D0..=0x20F0 // combining marks for symbols (incl. keycap 20E3)
        | 0x2CEF..=0x2CF1 | 0x2D7F | 0x2DE0..=0x2DFF // coptic/cyrillic ext
        | 0x302A..=0x302F | 0x3099..=0x309A // ideographic level tone, kana voicing
        | 0xA66F..=0xA672 | 0xA674..=0xA67D | 0xA69E..=0xA69F | 0xA6F0..=0xA6F1
        | 0xA802 | 0xA806 | 0xA80B | 0xA825..=0xA826 | 0xA8C4 | 0xA8E0..=0xA8F1
        | 0xA926..=0xA92D | 0xA947..=0xA951 | 0xA980..=0xA982 | 0xA9B3
        | 0xA9B6..=0xA9B9 | 0xA9BC | 0xA9E5 | 0xAA29..=0xAA2E | 0xAA31..=0xAA32
        | 0xAA35..=0xAA36 | 0xAA43 | 0xAA4C | 0xAA7C
        | 0xAAB0 | 0xAAB2..=0xAAB4 | 0xAAB7..=0xAAB8 | 0xAABE..=0xAABF
        | 0xAAC1 | 0xAAEC..=0xAAED | 0xAAF6
        | 0xABE5 | 0xABE8 | 0xABED
        | 0xFB1E
        | 0xFE00..=0xFE0F // variation selectors
        | 0xFE20..=0xFE2F // combining half marks
        | 0x101FD | 0x102E0 | 0x10376..=0x1037A | 0x10A01..=0x10A03
        | 0x10A05..=0x10A06 | 0x10A0C..=0x10A0F | 0x10A38..=0x10A3A | 0x10A3F
        | 0x10AE5..=0x10AE6
        | 0x11001 | 0x11038..=0x11046 | 0x11070 | 0x11073 | 0x1107F..=0x11081
        | 0x110B3..=0x110B6 | 0x110B9..=0x110BA
        | 0x11100..=0x11102 | 0x11127..=0x1112B | 0x1112D..=0x11134
        | 0x11173 | 0x11180..=0x11181 | 0x111B6..=0x111BE | 0x111CA..=0x111CC
        | 0x1122F..=0x11231 | 0x11234 | 0x11236..=0x11237 | 0x112DF
        | 0x112E3..=0x112EA
        | 0x11300..=0x11301 | 0x1133C | 0x11340 | 0x11366..=0x1136C
        | 0x11370..=0x11374
        | 0x11438..=0x1143F | 0x11442..=0x11444 | 0x11446
        | 0x114B3..=0x114B8 | 0x114BA | 0x114BF..=0x114C0 | 0x114C2..=0x114C3
        | 0x115B2..=0x115B5 | 0x115BC..=0x115BD | 0x115BF..=0x115C0
        | 0x115DC..=0x115DD
        | 0x11633..=0x1163A | 0x1163D | 0x1163F..=0x11640 | 0x116AB
        | 0x116AD | 0x116B0..=0x116B5 | 0x116B7
        | 0x1171D..=0x1171F | 0x11722..=0x11725 | 0x11727..=0x1172B
        | 0x11C30..=0x11C36 | 0x11C38..=0x11C3D | 0x11C3F | 0x11C92..=0x11CA7
        | 0x11CAA..=0x11CB0 | 0x11CB2..=0x11CB3 | 0x11CB5..=0x11CB6
        | 0x16AF0..=0x16AF4 | 0x16B30..=0x16B36 | 0x16F8F..=0x16F92
        | 0x1BC9D..=0x1BC9E | 0x1D167..=0x1D169 | 0x1D173..=0x1D182
        | 0x1D185..=0x1D18B | 0x1D1AA..=0x1D1AD | 0x1D242..=0x1D244
        | 0x1DA00..=0x1DA36 | 0x1DA3B..=0x1DA6C | 0x1DA75 | 0x1DA84
        | 0x1DA9B..=0x1DA9F | 0x1DAA1..=0x1DAAF
        | 0x1E8D0..=0x1E8D6
        | 0xE0100..=0xE01EF // variation selectors supplement
    )
}

/// East Asian Wide + Fullwidth ranges (UAX #11 W/F), plus emoji
/// presentation blocks terminals render double-width.
fn is_wide(cp: u32) -> bool {
    matches!(
        cp,
        0x1100..=0x115F   // hangul jamo
        | 0x231A..=0x231B // watch, hourglass
        | 0x2329..=0x232A // angle brackets
        | 0x23E9..=0x23EC | 0x23F0 | 0x23F3 // media/clock emoji
        | 0x25FD..=0x25FE | 0x2614..=0x2615 | 0x2648..=0x2653 | 0x267F
        | 0x2693 | 0x26A1 | 0x26AA..=0x26AB | 0x26BD..=0x26BE | 0x26C4..=0x26C5
        | 0x26CE | 0x26D4 | 0x26EA | 0x26F2..=0x26F3 | 0x26F5 | 0x26FA
        | 0x26FD | 0x2705 | 0x270A..=0x270B | 0x2728 | 0x274C | 0x274E
        | 0x2753..=0x2755 | 0x2757 | 0x2795..=0x2797 | 0x27B0 | 0x27BF
        | 0x2B1B..=0x2B1C | 0x2B50 | 0x2B55
        | 0x2E80..=0x303E // CJK radicals, ideographic description, CJK symbols
        | 0x3041..=0x33FF // hiragana..CJK compatibility
        | 0x3400..=0x4DBF // CJK ext A
        | 0x4E00..=0x9FFF // CJK unified
        | 0xA000..=0xA4CF // yi
        | 0xAC00..=0xD7A3 // hangul syllables
        | 0xF900..=0xFAFF // CJK compatibility ideographs
        | 0xFE10..=0xFE19 // vertical forms
        | 0xFE30..=0xFE6F // CJK compatibility forms, small form variants
        | 0xFF00..=0xFF60 // fullwidth forms
        | 0xFFE0..=0xFFE6 // fullwidth signs
        | 0x16FE0..=0x16FE4 | 0x17000..=0x187F7 | 0x18800..=0x18CD5 // tangut/khitan
        | 0x1B000..=0x1B152 | 0x1B164..=0x1B167 | 0x1B170..=0x1B2FB // kana extended
        | 0x1F004 | 0x1F0CF | 0x1F18E
        | 0x1F191..=0x1F19A
        | 0x1F200..=0x1F202 | 0x1F210..=0x1F23B | 0x1F240..=0x1F248
        | 0x1F250..=0x1F251
        | 0x1F300..=0x1F64F // misc symbols & pictographs, emoticons
        | 0x1F680..=0x1F6FF // transport & map
        | 0x1F900..=0x1F9FF // supplemental symbols & pictographs
        | 0x1FA70..=0x1FAFF // symbols & pictographs extended-A
        | 0x20000..=0x2FFFD // CJK ext B..I (planes 2)
        | 0x30000..=0x3FFFD // CJK ext G.. (plane 3)
    )
}

/// Scalars that become emoji-width with VS16 (U+FE0F) but are
/// narrow alone — the common text-presentation defaults.
fn is_emoji_capable(cp: u32) -> bool {
    matches!(
        cp,
        0x00A9 | 0x00AE | 0x203C | 0x2049 | 0x2122 | 0x2139
        | 0x2194..=0x2199 | 0x21A9..=0x21AA | 0x231A..=0x231B | 0x2328
        | 0x2388 | 0x23CF | 0x23E9..=0x23F3 | 0x23F8..=0x23FA | 0x24C2
        | 0x25AA..=0x25AB | 0x25B6 | 0x25C0 | 0x25FB..=0x25FE
        | 0x2600..=0x2605 | 0x2607..=0x2612 | 0x2614..=0x2685
        | 0x2692..=0x2705 | 0x2708..=0x2712 | 0x2714 | 0x2716
        | 0x271D | 0x2721 | 0x2728 | 0x2733..=0x2734 | 0x2744
        | 0x2747 | 0x274C | 0x274E | 0x2753..=0x2755 | 0x2757
        | 0x2763..=0x2767 | 0x2795..=0x2797 | 0x27A1 | 0x27B0 | 0x27BF
        | 0x2934..=0x2935 | 0x2B05..=0x2B07 | 0x2B1B..=0x2B1C | 0x2B50
        | 0x2B55 | 0x3030 | 0x303D | 0x3297 | 0x3299
    )
}

/// East Asian Ambiguous ranges (UAX #11 A), abridged to the blocks
/// that matter for terminal chrome: Greek, Cyrillic, box drawing,
/// block elements, geometric shapes, dingbats.
fn is_ambiguous(cp: u32) -> bool {
    matches!(
        cp,
        0x00A1 | 0x00A4 | 0x00A7..=0x00A8 | 0x00AA | 0x00AD..=0x00AE
        | 0x00B0..=0x00B4 | 0x00B6..=0x00BA | 0x00BC..=0x00BF | 0x00C6
        | 0x00D0 | 0x00D7..=0x00D8 | 0x00DE..=0x00E1 | 0x00E6 | 0x00E8..=0x00EA
        | 0x00EC..=0x00ED | 0x00F0 | 0x00F2..=0x00F3 | 0x00F7..=0x00FA
        | 0x00FC | 0x00FE
        | 0x0101 | 0x0111 | 0x0113 | 0x011B | 0x0126..=0x0127 | 0x012B
        | 0x0131..=0x0133 | 0x0138 | 0x013F..=0x0142 | 0x0144 | 0x0148..=0x014B
        | 0x014D | 0x0152..=0x0153 | 0x0166..=0x0167 | 0x016B | 0x01CE
        | 0x01D0 | 0x01D2 | 0x01D4 | 0x01D6 | 0x01D8 | 0x01DA | 0x01DC
        | 0x0251 | 0x0261 | 0x02C4 | 0x02C7 | 0x02C9..=0x02CB | 0x02CD
        | 0x02D0 | 0x02D8..=0x02DB | 0x02DD | 0x02DF
        | 0x0305 | 0x0307 | 0x030A | 0x030C | 0x0391..=0x03A1 | 0x03A3..=0x03A9
        | 0x03B1..=0x03C1 | 0x03C3..=0x03C9
        | 0x0401 | 0x0410..=0x044F | 0x0451
        | 0x2010 | 0x2013..=0x2016 | 0x2018..=0x2019 | 0x201C..=0x201D
        | 0x2020..=0x2022 | 0x2024..=0x2027 | 0x2030 | 0x2032..=0x2033
        | 0x2035 | 0x203B | 0x203E | 0x2044 | 0x205F
        | 0x2074 | 0x207F | 0x20AC
        | 0x2103 | 0x2105 | 0x2109 | 0x2113 | 0x2116 | 0x2121..=0x2122
        | 0x2126 | 0x212B | 0x213B | 0x2153..=0x2154 | 0x215B..=0x215E
        | 0x2160..=0x216B | 0x2170..=0x2179 | 0x2189
        | 0x2190..=0x2199 | 0x21A9..=0x21AA | 0x21B6..=0x21B7 | 0x21BA..=0x21BB
        | 0x21C4 | 0x21C6 | 0x21CC | 0x21D2 | 0x21D4 | 0x21E7
        | 0x2200 | 0x2202..=0x2203 | 0x2207..=0x2208 | 0x220B | 0x220F
        | 0x2211 | 0x2215 | 0x221A | 0x221D..=0x2220 | 0x2223 | 0x2225
        | 0x2227..=0x222C | 0x222E | 0x2234..=0x2237 | 0x223C..=0x223D
        | 0x2248 | 0x224C | 0x2252 | 0x2260..=0x2261 | 0x2264..=0x2267
        | 0x226A..=0x226B | 0x226E..=0x226F | 0x2282..=0x2283 | 0x2286..=0x2287
        | 0x2295 | 0x2299 | 0x22A5 | 0x22BF | 0x22C5
        | 0x2312 | 0x2318 | 0x2325 | 0x23BE..=0x23CC | 0x23CE
        | 0x2403..=0x2404 | 0x2408..=0x240A | 0x240D | 0x241B | 0x2423 | 0x2426
        | 0x2460..=0x24E9
        | 0x2500..=0x2573 | 0x2580..=0x2595 | 0x2596..=0x259F
        | 0x25A0..=0x25A1 | 0x25A3..=0x25A9 | 0x25B2..=0x25B3 | 0x25B6..=0x25B7
        | 0x25BC..=0x25BD | 0x25C0..=0x25C1 | 0x25C6..=0x25C8 | 0x25CB
        | 0x25CE..=0x25D1 | 0x25E2..=0x25E5 | 0x25EF
        | 0x2605..=0x2606 | 0x2609 | 0x260E | 0x2610..=0x2612 | 0x2616..=0x2617
        | 0x261C..=0x2620 | 0x2622..=0x2623 | 0x2626 | 0x262A | 0x262E..=0x262F
        | 0x2638..=0x263A | 0x2640 | 0x2642 | 0x2648..=0x2653 | 0x2660..=0x2661
        | 0x2663..=0x2665 | 0x2667..=0x266A | 0x266C..=0x266D | 0x266F
        | 0x2672..=0x267D | 0x2680..=0x2689 | 0x269E..=0x269F
        | 0x26A0..=0x26A1 | 0x26A7 | 0x26AA..=0x26AB | 0x26B0..=0x26B1
        | 0x26B9..=0x26BA | 0x26C8 | 0x26CF..=0x26D1 | 0x26D3 | 0x26D7..=0x26D8
        | 0x26E2 | 0x26E7 | 0x26E9..=0x26EB | 0x26F0..=0x26F1 | 0x26F4
        | 0x26F6..=0x26F9 | 0x26FB..=0x26FC | 0x26FE..=0x26FF
        | 0x2702 | 0x2708..=0x270D | 0x270F | 0x2712 | 0x2714 | 0x2716
        | 0x2718 | 0x271A | 0x271C | 0x271E..=0x271F | 0x2722..=0x2727
        | 0x2729..=0x272D | 0x2730 | 0x2732..=0x2733 | 0x2736..=0x273A
        | 0x273C..=0x273D | 0x2740 | 0x2742 | 0x2745 | 0x2747 | 0x2749..=0x274B
        | 0x274D | 0x274F..=0x2752 | 0x2756 | 0x2758..=0x275E | 0x2761..=0x2765
        | 0x2767 | 0x2776..=0x277F | 0x278A..=0x2793 | 0x2798..=0x279C
        | 0x279E..=0x27A1 | 0x27A5..=0x27A7 | 0x27AA..=0x27AF | 0x27B1..=0x27BE
        | 0x27C5..=0x27C6
        | 0x2900..=0x2908 | 0x2921..=0x2922 | 0x2926..=0x2927
        | 0x29D8..=0x29DB | 0x29FC..=0x29FD
        | 0x2B00..=0x2B04 | 0x2B12..=0x2B1A | 0x2B1D..=0x2B44 | 0x2B46..=0x2B4C
        | 0x2B50..=0x2B54 | 0x2B56..=0x2B59 | 0x2B5A..=0x2B73 | 0x2B76..=0x2B95
        | 0x2B97..=0x2BFF
        | 0x2E3A..=0x2E3B
        | 0x3000 | 0x302E..=0x3037 | 0x303E..=0x303F | 0x309B..=0x309C
        | 0xFFFD
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const N: Ambiguous = Ambiguous::Narrow;
    const W: Ambiguous = Ambiguous::Wide;

    #[test]
    fn basic_widths() {
        assert_eq!(str_width("hello", N), 5);
        assert_eq!(str_width("你好世界", N), 8);
        assert_eq!(str_width("a你b", N), 4);
        assert_eq!(str_width("e\u{301}", N), 1); // combining acute
        assert_eq!(str_width("caf\u{e9}", N), 4);
        assert_eq!(str_width("\u{1F600}", N), 2); // 😀
        assert_eq!(str_width("ＡＢ", N), 4); // fullwidth
        assert_eq!(str_width("한글", N), 4);
        assert_eq!(char_width('\x07', N), 0);
        assert_eq!(char_width('\t', N), 0);
    }

    #[test]
    fn ambiguous_policy() {
        // Box drawing and Greek: narrow by default, wide in CJK mode.
        assert_eq!(str_width("─│αβ", N), 4);
        assert_eq!(str_width("─│αβ", W), 8);
    }

    #[test]
    fn clusters_round_trip_and_group() {
        for text in [
            "hello",
            "e\u{301}clair",
            "👨‍👩‍👧‍👦 family",
            "🇯🇵🇺🇸 flags",
            "1\u{FE0F}\u{20E3} keycap",
            "👍🏽 skin tone",
            "❤️ heart",
            "a\r\nb",
            "🇯🇵x🇺", // odd regional indicator left over
        ] {
            let joined: String = clusters(text).iter().map(|&(s, e)| &text[s..e]).collect();
            assert_eq!(joined, text);
        }
        assert_eq!(clusters("👨‍👩‍👧‍👦").len(), 1);
        assert_eq!(clusters("🇯🇵🇺🇸").len(), 2);
        assert_eq!(clusters("e\u{301}").len(), 1);
        assert_eq!(str_width("👨‍👩‍👧‍👦", N), 2);
        assert_eq!(str_width("🇯🇵", N), 2);
        assert_eq!(str_width("👍🏽", N), 2);
        assert_eq!(str_width("1\u{FE0F}\u{20E3}", N), 2);
        assert_eq!(str_width("❤", N), 1);
        assert_eq!(str_width("❤️", N), 2);
    }

    #[test]
    fn truncate_never_splits_cluster() {
        assert_eq!(truncate_to_width("hello world", 8, "…", N), "hello w…");
        assert_eq!(truncate_to_width("short", 10, "…", N), "short");
        // Wide char straddling the budget is dropped whole.
        assert_eq!(truncate_to_width("ab你好", 4, "…", N), "ab…");
        assert_eq!(truncate_to_width("ab你好", 5, "…", N), "ab你…");
        // Combining mark stays with its base.
        assert_eq!(truncate_to_width("e\u{301}clair", 3, "…", N), "e\u{301}c…");
        // Tiny budgets still signal truncation.
        assert_eq!(truncate_to_width("hello", 1, "…", N), "…");
        assert_eq!(truncate_to_width("hello", 0, "…", N), "");
        for budget in 0..12 {
            let out = truncate_to_width("你好，世界 hello", budget, "…", N);
            assert!(str_width(&out, N) <= budget, "{out:?} > {budget}");
        }
    }

    #[test]
    fn pad_and_tabs() {
        assert_eq!(pad_to_width("ab", 5, false, N), "ab   ");
        assert_eq!(pad_to_width("ab", 5, true, N), "   ab");
        assert_eq!(pad_to_width("你好", 6, false, N), "你好  ");
        assert_eq!(pad_to_width("toolong", 3, false, N), "toolong");
        assert_eq!(expand_tabs("a\tb", 4, N), "a   b");
        assert_eq!(expand_tabs("abcd\tb", 4, N), "abcd    b");
        assert_eq!(expand_tabs("你\tb", 4, N), "你  b");
        assert_eq!(expand_tabs("a\tb", 0, N), "a       b");
    }

    #[test]
    fn wrap_word_and_hard_breaks() {
        let rows = wrap_line("the quick brown fox jumps", 10, N);
        assert_eq!(
            rows.iter().map(|r| r.text.as_str()).collect::<Vec<_>>(),
            vec!["the quick", "brown fox", "jumps"]
        );
        assert!(rows[0].soft_wrap && rows[1].soft_wrap && !rows[2].soft_wrap);
        // Long unbroken token hard-breaks at the budget.
        let rows = wrap_line("/very/long/path/without/spaces", 10, N);
        assert!(rows.iter().all(|r| str_width(&r.text, N) <= 10));
        assert_eq!(rows.concat_text(), "/very/long/path/without/spaces");
        // Wide chars: never straddle, never split.
        let rows = wrap_line("你好世界你好", 5, N);
        assert_eq!(
            rows.iter().map(|r| r.text.as_str()).collect::<Vec<_>>(),
            vec!["你好", "世界", "你好"]
        );
        // Width 1 with a wide char still terminates.
        let rows = wrap_line("你a", 1, N);
        assert_eq!(rows.len(), 2);
        assert_eq!(wrap_line("fits", 10, N).len(), 1);
        assert_eq!(wrap_line("", 10, N)[0].text, "");
    }

    #[test]
    fn reflow_round_trip() {
        let line = "the quick brown fox jumps over the lazy dog";
        let narrow = wrap_line(line, 12, N);
        let wide = reflow(&narrow, 12, 40, N);
        assert_eq!(wide.len(), 2);
        assert_eq!(wide.concat_text_with_spaces(), line);
        // Hard-broken long token rejoins without phantom spaces.
        let token = "/very/long/path/without/any/spaces/at/all";
        let narrow = wrap_line(token, 10, N);
        let wide = reflow(&narrow, 10, 80, N);
        assert_eq!(wide.len(), 1);
        assert_eq!(wide[0].text, token);
        // Multiple logical lines stay separate.
        let mut rows = wrap_line("first line here", 8, N);
        rows.extend(wrap_line("second", 8, N));
        let wide = reflow(&rows, 8, 80, N);
        assert_eq!(
            wide.iter().map(|r| r.text.as_str()).collect::<Vec<_>>(),
            vec!["first line here", "second"]
        );
    }

    trait Concat {
        fn concat_text(&self) -> String;
        fn concat_text_with_spaces(&self) -> String;
    }
    impl Concat for Vec<WrappedRow> {
        fn concat_text(&self) -> String {
            self.iter().map(|r| r.text.as_str()).collect()
        }
        fn concat_text_with_spaces(&self) -> String {
            // Rejoin soft rows the way a reader would: space where
            // a word break was, nothing where a hard break was —
            // approximated here by checking row fill, mirroring
            // reflow's own rule, then normalising doubles.
            let mut out = String::new();
            for (i, row) in self.iter().enumerate() {
                if i > 0 && self[i - 1].soft_wrap {
                    out.push(' ');
                }
                out.push_str(&row.text);
            }
            out
        }
    }
}
