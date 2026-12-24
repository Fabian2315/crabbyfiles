//! Render-guide models: whitespace visualisation, indent
//! guides and rainbow bracket pairs (Leap-6).
//!
//! Three things every VS Code-class editor draws that this one
//! could not yet compute, as pure models the renderer consumes:
//!
//! - [`whitespace_marks`]: where the dots/arrows go when "render
//!   whitespace" is on, under the usual modes (none / selection /
//!   boundary / trailing / all). Tabs mark as one arrow spanning
//!   their visual width; spaces as dots; non-breaking and other
//!   Unicode spaces get their own kind so they stop being
//!   invisible surprises (the audit in `unicode_audit.rs` flags
//!   them in prose; here they are visible while editing).
//! - [`indent_guides`]: the vertical guide columns for a line
//!   range, plus which guide is *active* for the caret line
//!   (the enclosing block's guide, highlighted in VS Code).
//!   Blank lines inherit the shallower neighbour's guides so the
//!   lines do not flicker through empty rows.
//! - [`bracket_pairs`]: rainbow-pair colouring data — every
//!   bracket matched with its partner and nesting depth, with
//!   strings and line/block comments skipped lexically (same
//!   honesty rule as the highlighter), and unmatched brackets
//!   reported as their own kind for error colouring.
//!   `analysis::bracket_report` counts balance; this is the
//!   per-bracket render data.
//!
//! Hostile-input rules: marks/pairs/guides are capped, scanning
//! is single-pass O(n) with an explicit stack cap, coordinates
//! are visual columns (tabs expanded, wide scalars two columns
//! via `column::char_width`), and nothing panics on multibyte
//! or unterminated strings/comments.

use crate::column::char_width;
use crate::Language;

/// Cap on whitespace marks returned for one range.
pub const MAX_MARKS: usize = 50_000;
/// Cap on bracket pairs returned.
pub const MAX_PAIRS: usize = 50_000;
/// Cap on bracket nesting depth tracked; deeper opens are
/// reported unmatched rather than growing the stack unbounded.
pub const MAX_BRACKET_DEPTH: usize = 512;
/// Cap on indent-guide levels per line.
pub const MAX_GUIDE_LEVELS: usize = 32;
/// Rainbow palette size the depth cycles through.
pub const RAINBOW_COLORS: usize = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WhitespaceMode {
    None,
    /// Only inside the selection (byte range supplied).
    Selection,
    /// Leading and trailing runs, not between words.
    Boundary,
    /// Only trailing whitespace (the hygiene view).
    Trailing,
    All,
}

impl WhitespaceMode {
    pub fn from_name(name: &str) -> Option<WhitespaceMode> {
        Some(match name {
            "none" => WhitespaceMode::None,
            "selection" => WhitespaceMode::Selection,
            "boundary" => WhitespaceMode::Boundary,
            "trailing" => WhitespaceMode::Trailing,
            "all" => WhitespaceMode::All,
            _ => return None,
        })
    }
    pub fn name(self) -> &'static str {
        match self {
            WhitespaceMode::None => "none",
            WhitespaceMode::Selection => "selection",
            WhitespaceMode::Boundary => "boundary",
            WhitespaceMode::Trailing => "trailing",
            WhitespaceMode::All => "all",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MarkKind {
    Space,
    Tab,
    /// NBSP and other Unicode spaces: drawn distinctly.
    UnicodeSpace,
    /// The line ending itself (¶-style), at the line's end col.
    LineEnding,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WhitespaceMark {
    pub line: usize,
    /// Visual column where the mark starts.
    pub col: usize,
    /// Visual width the mark spans (tabs span their expansion).
    pub width: usize,
    pub kind: MarkKind,
    pub trailing: bool,
}

fn is_unicode_space(ch: char) -> bool {
    matches!(
        ch,
        '\u{00a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
    )
}

/// Whitespace marks for lines `start_line..start_line+count` of
/// `text`. `selection` is a byte range, used only by
/// [`WhitespaceMode::Selection`]. Output is capped at
/// [`MAX_MARKS`]; the bool reports truncation.
pub fn whitespace_marks(
    text: &str,
    start_line: usize,
    count: usize,
    mode: WhitespaceMode,
    selection: Option<(usize, usize)>,
    tab_width: usize,
) -> (Vec<WhitespaceMark>, bool) {
    if mode == WhitespaceMode::None || count == 0 {
        return (Vec::new(), false);
    }
    let tab = tab_width.clamp(1, 16);
    let (sel_start, sel_end) = selection
        .map(|(a, b)| (a.min(b), a.max(b)))
        .unwrap_or((usize::MAX, usize::MAX));
    let mut marks = Vec::new();
    let mut truncated = false;
    let mut offset = 0usize;
    // Stream lines and stop after the requested range:
    // collecting every line of a huge document to serve a
    // viewport was an unbounded allocation (proof18).
    let mut raw_lines = text.split('\n').peekable();
    let mut line_no = 0usize;
    while let Some(raw_line) = raw_lines.next() {
        let is_last = raw_lines.peek().is_none();
        // A CR that is part of a CRLF terminator is not
        // content: it hid trailing whitespace before it
        // (proof14). A lone CR on the final unterminated
        // line stays content.
        let line = if !is_last {
            raw_line.strip_suffix('\r').unwrap_or(raw_line)
        } else {
            raw_line
        };
        let line_start = offset;
        offset += raw_line.len() + 1;
        let this_line = line_no;
        line_no += 1;
        if this_line < start_line {
            continue;
        }
        if this_line >= start_line.saturating_add(count) {
            break;
        }
        let line_no = this_line;
        // Trailing run start (byte in line): after last non-ws.
        let trailing_from = line
            .char_indices()
            .rev()
            .find(|(_, ch)| !matches!(ch, ' ' | '\t') && !is_unicode_space(*ch))
            .map(|(i, ch)| i + ch.len_utf8())
            .unwrap_or(0);
        let leading_to = line
            .char_indices()
            .find(|(_, ch)| !matches!(ch, ' ' | '\t') && !is_unicode_space(*ch))
            .map(|(i, _)| i)
            .unwrap_or(line.len());
        let mut col = 0usize;
        for (i, ch) in line.char_indices() {
            let width = if ch == '\t' {
                tab - (col % tab)
            } else {
                char_width(ch).max(1)
            };
            let kind = match ch {
                ' ' => Some(MarkKind::Space),
                '\t' => Some(MarkKind::Tab),
                c if is_unicode_space(c) => Some(MarkKind::UnicodeSpace),
                _ => None,
            };
            if let Some(kind) = kind {
                let trailing = i >= trailing_from;
                let show = match mode {
                    WhitespaceMode::None => false,
                    WhitespaceMode::All => true,
                    WhitespaceMode::Trailing => trailing,
                    WhitespaceMode::Boundary => trailing || i < leading_to,
                    WhitespaceMode::Selection => {
                        let at = line_start + i;
                        at >= sel_start && at < sel_end
                    }
                };
                if show {
                    if marks.len() >= MAX_MARKS {
                        truncated = true;
                        return (marks, truncated);
                    }
                    marks.push(WhitespaceMark {
                        line: line_no,
                        col,
                        width,
                        kind,
                        trailing,
                    });
                }
            }
            col += width;
        }
        // Line-ending mark for all but the phantom final line.
        if mode == WhitespaceMode::All && line_start + raw_line.len() < text.len() {
            if marks.len() >= MAX_MARKS {
                truncated = true;
                return (marks, truncated);
            }
            marks.push(WhitespaceMark {
                line: line_no,
                col,
                width: 1,
                kind: MarkKind::LineEnding,
                trailing: true,
            });
        }
    }
    (marks, truncated)
}

/// Indent guides for one line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineGuides {
    pub line: usize,
    /// Visual columns of the guides on this line, shallow first.
    pub columns: Vec<usize>,
    /// Index into `columns` of the active (caret-block) guide.
    pub active: Option<usize>,
    pub blank: bool,
}

/// Indent width of a line in visual columns, and whether the
/// line is blank. Tabs expand to `tab_width` stops.
fn indent_of(line: &str, tab: usize) -> (usize, bool) {
    let mut col = 0usize;
    for ch in line.chars() {
        match ch {
            ' ' => col += 1,
            '\t' => col += tab - (col % tab),
            _ => return (col, false),
        }
    }
    (col, true)
}

/// Guide columns for an indent of `indent` columns with the
/// given unit: one guide per unit level strictly inside the
/// indent (VS Code draws at 0, unit, 2*unit, … up to the text).
fn guide_columns(indent: usize, unit: usize) -> Vec<usize> {
    let unit = unit.max(1);
    let mut cols = Vec::new();
    let mut at = 0usize;
    while at < indent && cols.len() < MAX_GUIDE_LEVELS {
        cols.push(at);
        at += unit;
    }
    cols
}

/// Indent guides for lines `start_line..start_line+count`.
/// `indent_unit` is the detected indent step (2/4/8 or tab
/// width). Blank lines take the shallower of their neighbours'
/// indents. `caret_line` (if inside the range) marks the active
/// guide: the deepest guide of the caret line's enclosing
/// block — for a caret on a dedented line, the guide at its own
/// indent level.
pub fn indent_guides(
    text: &str,
    start_line: usize,
    count: usize,
    indent_unit: usize,
    tab_width: usize,
    caret_line: Option<usize>,
) -> Vec<LineGuides> {
    let tab = tab_width.clamp(1, 16);
    let unit = indent_unit.clamp(1, 16);
    if count == 0 {
        return Vec::new();
    }
    // Stream: collecting every line plus two whole-document
    // indent arrays to serve a viewport was an unbounded
    // allocation (proof18). Only the requested range is
    // stored; neighbours are tracked as scalars, with a
    // forward scan for the first non-blank below a trailing
    // blank run in the range.
    let range_end = start_line.saturating_add(count);
    let mut indents: Vec<(usize, bool)> = Vec::new();
    let mut above_before: Option<usize> = None;
    let mut below_after: Option<usize> = None;
    let mut lines = text.split('\n').peekable();
    let mut i = 0usize;
    while let Some(raw) = lines.next() {
        let is_last = lines.peek().is_none();
        // CRLF blank lines are blank (proof14).
        let l = if !is_last {
            raw.strip_suffix('\r').unwrap_or(raw)
        } else {
            raw
        };
        if i < start_line {
            let (indent, blank) = indent_of(l, tab);
            if !blank {
                above_before = Some(indent);
            }
        } else if i < range_end {
            indents.push(indent_of(l, tab));
        } else {
            // Below the range: only needed when the range
            // ends in blanks (their effective indent takes
            // the shallower neighbour).
            if indents.last().is_some_and(|&(_, blank)| blank) {
                let (indent, blank) = indent_of(l, tab);
                if !blank {
                    below_after = Some(indent);
                    break;
                }
            } else {
                break;
            }
        }
        i += 1;
    }
    // Effective indent per range line: blanks inherit
    // min(above, below) non-blank indent.
    let mut effective = vec![0usize; indents.len()];
    let mut above = above_before;
    for (j, &(indent, blank)) in indents.iter().enumerate() {
        if blank {
            effective[j] = above.unwrap_or(usize::MAX);
        } else {
            effective[j] = indent;
            above = Some(indent);
        }
    }
    let mut below = below_after;
    for (j, &(indent, blank)) in indents.iter().enumerate().rev() {
        if blank {
            effective[j] = match below {
                Some(b) => effective[j].min(b),
                None if effective[j] == usize::MAX => 0,
                None => effective[j],
            };
        } else {
            below = Some(indent);
        }
    }
    let caret_indent = caret_line.and_then(|c| {
        if c >= start_line && c < start_line + indents.len() {
            Some(effective[c - start_line])
        } else {
            // Caret outside the viewport: one streaming pass
            // for its effective indent (no storage); None
            // when the caret line does not exist.
            effective_indent_at(text, c, tab)
        }
    });
    let mut out = Vec::new();
    for (j, &(indent_raw, blank)) in indents.iter().enumerate() {
        let _ = indent_raw;
        let indent = effective[j];
        let columns = guide_columns(indent, unit);
        // Active guide: on the caret line and lines of its block,
        // the guide at the caret's indent level (deepest guide
        // not past the caret indent), when this line reaches it.
        let active = caret_indent.and_then(|ci| {
            if indent == 0 || ci == 0 {
                return None;
            }
            // Deepest guide column inside the caret indent:
            // indent 6 / unit 4 is column 4, not 0 (proof25).
            let level_col = (ci - 1) / unit * unit;
            columns.iter().position(|&c| c == level_col)
        });
        out.push(LineGuides {
            line: start_line + j,
            columns,
            active,
            blank,
        });
    }
    out
}

/// Effective indent of one line (blank lines inherit the
/// shallower neighbour), streaming with no storage.
fn effective_indent_at(text: &str, target: usize, tab: usize) -> Option<usize> {
    let mut above: Option<usize> = None;
    let mut lines = text.split('\n').peekable();
    let mut i = 0usize;
    while let Some(raw) = lines.next() {
        let is_last = lines.peek().is_none();
        let l = if !is_last {
            raw.strip_suffix('\r').unwrap_or(raw)
        } else {
            raw
        };
        let (indent, blank) = indent_of(l, tab);
        if i == target {
            if !blank {
                return Some(indent);
            }
            // Blank: scan below for the next non-blank.
            let mut below: Option<usize> = None;
            for raw in lines.by_ref() {
                let l = raw.strip_suffix('\r').unwrap_or(raw);
                let (ind, bl) = indent_of(l, tab);
                if !bl {
                    below = Some(ind);
                    break;
                }
            }
            return Some(match (above, below) {
                (Some(a), Some(b)) => a.min(b),
                (Some(a), None) => a,
                (None, Some(b)) => b,
                (None, None) => 0,
            });
        }
        if !blank {
            above = Some(indent);
        }
        i += 1;
    }
    None
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BracketKind {
    Paren,
    Square,
    Curly,
    Angle,
}

impl BracketKind {
    fn open(ch: char) -> Option<BracketKind> {
        Some(match ch {
            '(' => BracketKind::Paren,
            '[' => BracketKind::Square,
            '{' => BracketKind::Curly,
            _ => return None,
        })
    }
    fn close(ch: char) -> Option<BracketKind> {
        Some(match ch {
            ')' => BracketKind::Paren,
            ']' => BracketKind::Square,
            '}' => BracketKind::Curly,
            _ => return None,
        })
    }
}

/// One bracket's render data. `partner` is the matching
/// bracket's byte offset, or `None` when unmatched (error
/// colour). `color` is `depth % RAINBOW_COLORS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BracketMark {
    pub offset: usize,
    pub kind: BracketKind,
    pub opening: bool,
    pub depth: usize,
    pub color: usize,
    pub partner: Option<usize>,
}

/// Rainbow bracket data for `text` under `lang`'s comment/string
/// rules. Angle brackets are deliberately excluded (comparison
/// operators make them noise outside generics-aware parsing).
/// Strings (`'…'`, `"…"`, backticks), line comments and
/// `/* … */` block comments are skipped; an unterminated string
/// ends at the newline (editor-lexical rule). Mismatched closes
/// (e.g. `(]`) are unmatched and do not pop the stack, so one
/// typo does not recolour the rest of the file. Output capped
/// at [`MAX_PAIRS`] marks; bool reports truncation.
pub fn bracket_pairs(text: &str, lang: Language) -> (Vec<BracketMark>, bool) {
    let line_comment = lang.line_comment();
    let bytes = text.as_bytes();
    let mut marks: Vec<BracketMark> = Vec::new();
    let mut stack: Vec<usize> = Vec::new(); // indices into marks
                                            // Opens past MAX_BRACKET_DEPTH are marked but not stacked
                                            // (bounded stack); their kinds are kept here so a close
                                            // pairs with the innermost overflow open instead of
                                            // mispairing with an ancestor (proof11).
    let mut overflow: Vec<usize> = Vec::new(); // indices into marks
    let mut truncated = false;
    let mut i = 0usize;
    let push = |marks: &mut Vec<BracketMark>, mark: BracketMark| -> bool {
        if marks.len() >= MAX_PAIRS {
            return false;
        }
        marks.push(mark);
        true
    };
    while i < bytes.len() {
        let ch = text[i..].chars().next().unwrap_or('\0');
        // Line comment?
        if let Some(prefix) = line_comment {
            if text[i..].starts_with(prefix) {
                i = text[i..].find('\n').map(|o| i + o).unwrap_or(bytes.len());
                continue;
            }
        }
        // Block comment?
        if text[i..].starts_with("/*") {
            i = text[i + 2..]
                .find("*/")
                .map(|o| i + 2 + o + 2)
                .unwrap_or(bytes.len());
            continue;
        }
        // String / char literal?
        if matches!(ch, '"' | '\'' | '`') {
            let quote = ch;
            i += 1;
            while i < bytes.len() {
                let c = text[i..].chars().next().unwrap_or('\0');
                if c == '\\' && quote != '`' {
                    i += 1 + text[i + 1..].chars().next().map_or(0, char::len_utf8);
                    continue;
                }
                i += c.len_utf8();
                if c == quote || c == '\n' {
                    break;
                }
            }
            continue;
        }
        if let Some(kind) = BracketKind::open(ch) {
            let depth = stack.len() + overflow.len();
            let mark = BracketMark {
                offset: i,
                kind,
                opening: true,
                depth,
                color: depth % RAINBOW_COLORS,
                partner: None,
            };
            if !push(&mut marks, mark) {
                truncated = true;
                break;
            }
            if stack.len() < MAX_BRACKET_DEPTH {
                stack.push(marks.len() - 1);
            } else {
                overflow.push(marks.len() - 1);
            }
            i += 1;
            continue;
        }
        if let Some(kind) = BracketKind::close(ch) {
            // Check capacity before mutating partner state: a
            // close that will not be emitted must not leave a
            // dangling partner on its opener (proof11).
            if marks.len() >= MAX_PAIRS {
                truncated = true;
                break;
            }
            let partner = match overflow.last() {
                Some(&top) if marks[top].kind == kind => {
                    overflow.pop();
                    marks[top].partner = Some(i);
                    Some(marks[top].offset)
                }
                Some(_) => None, // mismatched overflow open: unmatched, do not pop
                None => match stack.last() {
                    Some(&top) if marks[top].kind == kind => {
                        stack.pop();
                        marks[top].partner = Some(i);
                        Some(marks[top].offset)
                    }
                    _ => None,
                },
            };
            let depth = stack.len() + overflow.len();
            let mark = BracketMark {
                offset: i,
                kind,
                opening: false,
                depth,
                color: depth % RAINBOW_COLORS,
                partner,
            };
            if !push(&mut marks, mark) {
                truncated = true;
                break;
            }
            i += 1;
            continue;
        }
        i += ch.len_utf8();
    }
    (marks, truncated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whitespace_all_marks_spaces_tabs_endings() {
        let (marks, truncated) =
            whitespace_marks("a b\tc \nnext", 0, 2, WhitespaceMode::All, None, 4);
        assert!(!truncated);
        let kinds: Vec<MarkKind> = marks.iter().map(|m| m.kind).collect();
        assert_eq!(
            kinds,
            vec![
                MarkKind::Space,
                MarkKind::Tab,
                MarkKind::Space,
                MarkKind::LineEnding
            ]
        );
        assert!(marks[2].trailing);
        assert!(!marks[0].trailing);
        // Tab at col 3 width 1 (next stop 4).
        assert_eq!((marks[1].col, marks[1].width), (3, 1));
    }

    #[test]
    fn whitespace_modes_filter() {
        let text = "  a b  \n";
        let (boundary, _) = whitespace_marks(text, 0, 1, WhitespaceMode::Boundary, None, 4);
        assert_eq!(boundary.len(), 4); // 2 leading + 2 trailing
        let (trailing, _) = whitespace_marks(text, 0, 1, WhitespaceMode::Trailing, None, 4);
        assert_eq!(trailing.len(), 2);
        assert!(trailing.iter().all(|m| m.trailing));
        let (none, _) = whitespace_marks(text, 0, 1, WhitespaceMode::None, None, 4);
        assert!(none.is_empty());
        // Selection covering "a b" (bytes 2..5): only inner space.
        let (sel, _) = whitespace_marks(text, 0, 1, WhitespaceMode::Selection, Some((2, 5)), 4);
        assert_eq!(sel.len(), 1);
        assert_eq!(sel[0].col, 3);
    }

    #[test]
    fn unicode_spaces_marked_distinctly() {
        let (marks, _) = whitespace_marks("a\u{00a0}b", 0, 1, WhitespaceMode::All, None, 4);
        assert_eq!(marks.len(), 1);
        assert_eq!(marks[0].kind, MarkKind::UnicodeSpace);
    }

    #[test]
    fn whitespace_range_and_hostile_args() {
        let text = "a b\nc d\ne f\n";
        let (marks, _) = whitespace_marks(text, 1, 1, WhitespaceMode::All, None, 4);
        assert!(marks.iter().all(|m| m.line == 1));
        let (marks, _) =
            whitespace_marks(text, usize::MAX, usize::MAX, WhitespaceMode::All, None, 0);
        assert!(marks.is_empty());
    }

    #[test]
    fn indent_guides_levels_and_blanks() {
        let text = "fn main() {\n    if x {\n        body();\n\n    }\n}\n";
        let guides = indent_guides(text, 0, 6, 4, 4, Some(2));
        assert_eq!(guides[0].columns, Vec::<usize>::new());
        assert_eq!(guides[1].columns, vec![0]);
        assert_eq!(guides[2].columns, vec![0, 4]);
        // Blank line inherits min(above=8, below=4) = 4.
        assert!(guides[3].blank);
        assert_eq!(guides[3].columns, vec![0]);
        // Caret indent 8, unit 4: active guide column 4 on line 2.
        assert_eq!(guides[2].active, Some(1));
    }

    #[test]
    fn indent_guides_tabs() {
        let text = "\t\tdeep\n";
        let guides = indent_guides(text, 0, 1, 4, 4, None);
        assert_eq!(guides[0].columns, vec![0, 4]);
        assert_eq!(guides[0].active, None);
    }

    #[test]
    fn bracket_pairs_match_and_colour() {
        let (marks, truncated) = bracket_pairs("f(a[0], {b: (c)})", Language::Rust);
        assert!(!truncated);
        assert_eq!(marks.len(), 8);
        // Outermost paren partners the final close, depth 0.
        assert_eq!(marks[0].partner, Some(16));
        assert_eq!(marks[7].partner, Some(1));
        assert_eq!(marks[0].depth, 0);
        // Innermost (c): inside f( and {, so depth 2.
        let inner = marks.iter().find(|m| m.offset == 12).unwrap();
        assert_eq!(inner.depth, 2);
        assert_eq!(inner.color, 2 % RAINBOW_COLORS);
        assert!(marks.iter().all(|m| m.partner.is_some()));
    }

    #[test]
    fn brackets_in_strings_and_comments_ignored() {
        let text = "let s = \"(\"; // )\n/* { */ f(x)";
        let (marks, _) = bracket_pairs(text, Language::Rust);
        assert_eq!(marks.len(), 2);
        assert!(marks.iter().all(|m| m.partner.is_some()));
    }

    #[test]
    fn mismatched_and_unmatched_brackets() {
        let (marks, _) = bracket_pairs("(]", Language::Rust);
        assert_eq!(marks.len(), 2);
        assert_eq!(marks[0].partner, None); // ( never closed
        assert_eq!(marks[1].partner, None); // ] mismatched
        let (marks, _) = bracket_pairs(")(", Language::Plain);
        assert!(marks.iter().all(|m| m.partner.is_none()));
    }

    #[test]
    fn bracket_depth_cap_and_unterminated_string() {
        let text = "(".repeat(MAX_BRACKET_DEPTH + 10);
        let (marks, _) = bracket_pairs(&text, Language::Rust);
        assert_eq!(marks.len(), MAX_BRACKET_DEPTH + 10);
        let (marks, _) = bracket_pairs("let s = \"oops\nf(x)", Language::Rust);
        // String ends at newline; f(x) still pairs.
        assert_eq!(marks.len(), 2);
    }

    #[test]
    fn mode_names_round_trip() {
        for mode in [
            WhitespaceMode::None,
            WhitespaceMode::Selection,
            WhitespaceMode::Boundary,
            WhitespaceMode::Trailing,
            WhitespaceMode::All,
        ] {
            assert_eq!(WhitespaceMode::from_name(mode.name()), Some(mode));
        }
        assert_eq!(WhitespaceMode::from_name("bogus"), None);
    }

    #[test]
    fn proof6_indent_guides_blank_flood_linear() {
        // Effective-indent lookup rescanned above+below for
        // every blank line: quadratic on a blank flood.
        let text = "\n".repeat(100_000);
        let guides = indent_guides(&text, 0, 100_000, 4, 4, None);
        assert_eq!(guides.len(), 100_000);
        assert!(guides.iter().all(|g| g.blank && g.columns.is_empty()));
        // Neighbour inheritance still works.
        let guides = indent_guides("    a\n\n  b", 0, 3, 2, 4, None);
        assert_eq!(guides[1].columns, vec![0]);
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_depth_cap_close_pairs_with_overflow_open() {
        let text = format!("{})", "(".repeat(MAX_BRACKET_DEPTH + 1));
        let (marks, _) = bracket_pairs(&text, Language::Rust);
        let close = marks.last().unwrap();
        assert!(!close.opening);
        // The close pairs with the innermost (overflow) open, not an ancestor.
        assert_eq!(close.partner, Some(MAX_BRACKET_DEPTH));
        let innermost = &marks[MAX_BRACKET_DEPTH];
        assert_eq!(innermost.partner, Some(MAX_BRACKET_DEPTH + 1));
        // Pair cap: no emitted mark may point at a partner that was never emitted.
        let text = format!("{})", "(".repeat(MAX_PAIRS));
        let (marks, truncated) = bracket_pairs(&text, Language::Rust);
        assert!(truncated);
        assert!(
            marks.iter().all(|m| m.partner.is_none()),
            "dangling partner past pair cap"
        );
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_crlf_lines_in_guides_and_marks() {
        let (marks, _) = whitespace_marks("a \r\n", 0, 1, WhitespaceMode::Trailing, None, 4);
        assert_eq!(marks.len(), 1, "marks {marks:?}");
        assert!(marks[0].trailing);
        let guides = indent_guides("    a\r\n\r\n    b\r\n", 0, 3, 4, 4, None);
        assert!(guides[1].blank, "guides {guides:?}");
        assert_eq!(guides[1].columns, guides[0].columns);
    }
}
