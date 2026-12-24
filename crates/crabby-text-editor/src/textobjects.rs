//! Text objects + expand/shrink selection (Leap-7).
//!
//! Vim's `iw`/`a"`/`i{`/`it` and VS Code's expand-selection
//! are the same idea: named ranges around the caret that
//! selection commands operate on. The editor had bracket
//! expand-selection (`analysis.rs::select_inside_brackets`)
//! and word select on double-click, but no general model.
//! This module supplies it as pure functions over `&str`
//! returning byte ranges:
//!
//! - [`TextObjectKind::Word`] — alphanumeric + `_` run
//!   (whitespace run when the caret is on whitespace, like
//!   vim's `iw`);
//! - [`TextObjectKind::BigWord`] — non-whitespace run (`iW`);
//! - [`TextObjectKind::Sentence`] — prose sentence, with the
//!   usual abbreviation guard (`Dr. Smith` is one sentence);
//! - [`TextObjectKind::Paragraph`] — blank-line-separated
//!   block (`ip`/`ap`);
//! - quote objects (`i"`/`a'`/`` i` ``) on the caret's line,
//!   honouring backslash escapes;
//! - bracket objects (`i(`/`a[`/`i{`/`a<`) with nesting —
//!   note: lexical, brackets inside strings/comments count,
//!   the same honesty rule as folding/outline;
//! - [`TextObjectKind::Tag`] — innermost enclosing HTML/XML
//!   element (`it`/`at`), same-name nesting counted, void
//!   and self-closing tags never enclose.
//!
//! [`Scope::Inner`] excludes the delimiters (and, for
//! sentence/paragraph, surrounding blank space);
//! [`Scope::Around`] includes them (for sentence/paragraph:
//! trailing whitespace/blank lines, vim-style).
//!
//! [`expand_selection`] is the ladder on top: given the
//! current range, find the smallest text object strictly
//! containing it; [`SelectionHistory`] remembers the ladder
//! so shrink walks back down. Carets clamp to char
//! boundaries; every scan is linear and allocation-light.

/// The named ranges selection commands can target.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TextObjectKind {
    Word,
    BigWord,
    Sentence,
    Paragraph,
    SingleQuote,
    DoubleQuote,
    Backtick,
    Paren,
    Bracket,
    Brace,
    Angle,
    Tag,
}

impl TextObjectKind {
    pub fn from_name(s: &str) -> Option<TextObjectKind> {
        // iW/aW are case-significant (vim): lowercasing first
        // made them unreachable and returned Word (proof13).
        match s.trim() {
            "iW" | "aW" => return Some(TextObjectKind::BigWord),
            _ => {}
        }
        Some(match s.trim().to_ascii_lowercase().as_str() {
            "word" | "iw" | "aw" => TextObjectKind::Word,
            "bigword" | "big_word" | "iW" | "aW" => TextObjectKind::BigWord,
            "sentence" | "is" | "as" => TextObjectKind::Sentence,
            "paragraph" | "ip" | "ap" => TextObjectKind::Paragraph,
            "single_quote" | "i'" | "a'" => TextObjectKind::SingleQuote,
            "double_quote" | "i\"" | "a\"" => TextObjectKind::DoubleQuote,
            "backtick" | "i`" | "a`" => TextObjectKind::Backtick,
            "paren" | "i(" | "a(" | "i)" | "a)" => TextObjectKind::Paren,
            "bracket" | "i[" | "a[" | "i]" | "a]" => TextObjectKind::Bracket,
            "brace" | "i{" | "a{" | "i}" | "a}" => TextObjectKind::Brace,
            "angle" | "i<" | "a<" | "i>" | "a>" => TextObjectKind::Angle,
            "tag" | "it" | "at" => TextObjectKind::Tag,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            TextObjectKind::Word => "word",
            TextObjectKind::BigWord => "big_word",
            TextObjectKind::Sentence => "sentence",
            TextObjectKind::Paragraph => "paragraph",
            TextObjectKind::SingleQuote => "single_quote",
            TextObjectKind::DoubleQuote => "double_quote",
            TextObjectKind::Backtick => "backtick",
            TextObjectKind::Paren => "paren",
            TextObjectKind::Brace => "brace",
            TextObjectKind::Bracket => "bracket",
            TextObjectKind::Angle => "angle",
            TextObjectKind::Tag => "tag",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    Inner,
    Around,
}

fn clamp_boundary(text: &str, offset: usize) -> usize {
    let mut at = offset.min(text.len());
    while at > 0 && !text.is_char_boundary(at) {
        at -= 1;
    }
    at
}

fn is_word_char(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

/// The byte range of the `kind`/`scope` text object at
/// `caret`, or `None` when the caret is not inside one
/// (e.g. `i(` with no enclosing parens).
pub fn text_object(
    text: &str,
    caret: usize,
    kind: TextObjectKind,
    scope: Scope,
) -> Option<(usize, usize)> {
    let caret = clamp_boundary(text, caret);
    match kind {
        TextObjectKind::Word => word_object(text, caret, false, scope),
        TextObjectKind::BigWord => word_object(text, caret, true, scope),
        TextObjectKind::Sentence => sentence_object(text, caret, scope),
        TextObjectKind::Paragraph => paragraph_object(text, caret, scope),
        TextObjectKind::SingleQuote => quote_object(text, caret, '\'', scope),
        TextObjectKind::DoubleQuote => quote_object(text, caret, '"', scope),
        TextObjectKind::Backtick => quote_object(text, caret, '`', scope),
        TextObjectKind::Paren => bracket_object(text, caret, '(', ')', scope),
        TextObjectKind::Bracket => bracket_object(text, caret, '[', ']', scope),
        TextObjectKind::Brace => bracket_object(text, caret, '{', '}', scope),
        TextObjectKind::Angle => bracket_object(text, caret, '<', '>', scope),
        TextObjectKind::Tag => tag_object(text, caret, scope),
    }
}

fn word_object(text: &str, caret: usize, big: bool, scope: Scope) -> Option<(usize, usize)> {
    if text.is_empty() {
        return None;
    }
    // The character the caret is "on": the one after it, or
    // the last one at end of text.
    let at = if caret < text.len() {
        caret
    } else {
        text.char_indices().next_back().map(|(i, _)| i)?
    };
    let ch = text[at..].chars().next()?;
    let class = |c: char| -> u8 {
        if big {
            if c.is_whitespace() {
                0
            } else {
                1
            }
        } else if is_word_char(c) {
            1
        } else if c.is_whitespace() {
            0
        } else {
            2 // punctuation run
        }
    };
    let want = class(ch);
    let mut start = at;
    for (i, c) in text[..at].char_indices().rev() {
        if class(c) != want {
            break;
        }
        start = i;
    }
    let mut end = at + ch.len_utf8();
    for c in text[end..].chars() {
        if class(c) != want {
            break;
        }
        end += c.len_utf8();
    }
    if scope == Scope::Around && want != 0 {
        // Vim `aw`/`aW` (proof16: scope was dropped, making
        // Around identical to Inner): include the trailing
        // whitespace run, or the leading one when there is
        // no trailing whitespace (last word on the line).
        let mut extended = end;
        for c in text[end..].chars() {
            if !c.is_whitespace() || c == '\n' {
                break;
            }
            extended += c.len_utf8();
        }
        if extended > end {
            end = extended;
        } else {
            for (i, c) in text[..start].char_indices().rev() {
                if !c.is_whitespace() || c == '\n' {
                    break;
                }
                start = i;
            }
        }
    }
    Some((start, end))
}

const ABBREVIATIONS: &[&str] = &[
    "mr", "mrs", "ms", "dr", "prof", "sr", "jr", "st", "vs", "etc", "fig", "no", "vol", "pp", "al",
    "approx", "dept", "est", "inc", "ltd", "co", "e.g", "i.e",
];

/// Sentence boundaries: positions just after a terminator
/// (`.`, `!`, `?`, `…`) plus any closing quotes/brackets,
/// where what follows is whitespace + an uppercase/digit/
/// quote or the end of text. Abbreviations and initials
/// (`J. R. R. Tolkien`) do not end sentences.
fn sentence_ends(text: &str) -> Vec<usize> {
    let bytes = text.as_bytes();
    let mut ends = Vec::new();
    let mut i = 0usize;
    while i < text.len() {
        let ch = text[i..].chars().next().unwrap();
        if matches!(ch, '.' | '!' | '?' | '…') {
            // Ellipsis / repeated terminators count once.
            let mut j = i + ch.len_utf8();
            while j < text.len() {
                let c = text[j..].chars().next().unwrap();
                if matches!(c, '.' | '!' | '?') {
                    j += c.len_utf8();
                } else {
                    break;
                }
            }
            // Decimal numbers and abbreviations (only for '.').
            if ch == '.' {
                // Bounded scan (abbreviations <= 6 chars,
                // initials 1): scanning the whole prefix
                // per dot made "a.a.a..." quadratic with
                // an allocation per dot.
                let prev_word: String = text[..i]
                    .chars()
                    .rev()
                    .take_while(|c| c.is_alphanumeric() || *c == '.')
                    .take(7)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect();
                let lower = prev_word.trim_end_matches('.').to_ascii_lowercase();
                let digit_before = bytes
                    .get(i.wrapping_sub(1))
                    .is_some_and(|b| b.is_ascii_digit());
                let digit_after = bytes.get(j).is_some_and(|b| b.is_ascii_digit());
                if (digit_before && digit_after)
                    || ABBREVIATIONS.contains(&lower.as_str())
                    || (prev_word.chars().count() == 1
                        && prev_word.chars().next().is_some_and(|c| c.is_uppercase()))
                {
                    i = j;
                    continue;
                }
            }
            // Closing quotes/brackets belong to the sentence.
            while j < text.len() {
                let c = text[j..].chars().next().unwrap();
                if matches!(c, '"' | '\'' | ')' | ']' | '}' | '”' | '’') {
                    j += c.len_utf8();
                } else {
                    break;
                }
            }
            // Must be followed by whitespace+capital/digit/
            // quote, a paragraph break, or end of text.
            let rest = &text[j..];
            let is_end = if rest.is_empty() {
                true
            } else if rest.starts_with("\n\n") {
                true
            } else if rest.starts_with(char::is_whitespace) {
                let next = rest.trim_start().chars().next();
                matches!(next, Some(c) if c.is_uppercase() || c.is_ascii_digit() || matches!(c, '"' | '\'' | '(' | '“'))
            } else {
                false
            };
            if is_end {
                ends.push(j);
            }
            i = j;
        } else {
            i += ch.len_utf8();
        }
    }
    ends
}

fn sentence_object(text: &str, caret: usize, scope: Scope) -> Option<(usize, usize)> {
    if text.trim().is_empty() {
        return None;
    }
    let ends = sentence_ends(text);
    // Sentence containing the caret: first end past it.
    let end = ends
        .iter()
        .copied()
        .find(|&e| caret < e)
        .unwrap_or(text.len());
    let start = ends
        .iter()
        .copied()
        .filter(|&e| e <= caret)
        .next_back()
        .unwrap_or(0);
    // Inner trims surrounding whitespace; Around keeps the
    // trailing whitespace up to the next sentence.
    let inner_start = start + (text[start..end].len() - text[start..end].trim_start().len());
    let inner_end = end - (text[inner_start..end].len() - text[inner_start..end].trim_end().len());
    if inner_start >= inner_end {
        return None;
    }
    match scope {
        Scope::Inner => Some((inner_start, inner_end)),
        Scope::Around => {
            let mut around_end = end;
            while around_end < text.len() {
                let c = text[around_end..].chars().next().unwrap();
                if c == ' ' || c == '\t' {
                    around_end += c.len_utf8();
                } else {
                    break;
                }
            }
            Some((inner_start, around_end.max(inner_end)))
        }
    }
}

fn paragraph_object(text: &str, caret: usize, scope: Scope) -> Option<(usize, usize)> {
    if text.is_empty() {
        return None;
    }
    // Line spans (start, end-without-newline).
    let mut lines: Vec<(usize, usize)> = Vec::new();
    let mut start = 0usize;
    for (i, b) in text.bytes().enumerate() {
        if b == b'\n' {
            lines.push((start, i));
            start = i + 1;
        }
    }
    lines.push((start, text.len()));
    let caret_line = lines
        .iter()
        .position(|&(s, e)| caret >= s && caret <= e)
        .unwrap_or(lines.len() - 1);
    let blank = |idx: usize| text[lines[idx].0..lines[idx].1].trim().is_empty();
    if blank(caret_line) {
        // On a blank line: the blank run itself (vim selects
        // it for ip too).
        let mut first = caret_line;
        while first > 0 && blank(first - 1) {
            first -= 1;
        }
        let mut last = caret_line;
        while last + 1 < lines.len() && blank(last + 1) {
            last += 1;
        }
        return Some((lines[first].0, lines[last].1));
    }
    let mut first = caret_line;
    while first > 0 && !blank(first - 1) {
        first -= 1;
    }
    let mut last = caret_line;
    while last + 1 < lines.len() && !blank(last + 1) {
        last += 1;
    }
    let inner = (lines[first].0, lines[last].1);
    match scope {
        Scope::Inner => Some(inner),
        Scope::Around => {
            // Include trailing blank lines; if none, leading.
            let mut end_line = last;
            while end_line + 1 < lines.len() && blank(end_line + 1) {
                end_line += 1;
            }
            if end_line > last {
                // Up to (not including) the newline before the
                // next paragraph, or end of text.
                let end = if end_line + 1 < lines.len() {
                    lines[end_line + 1].0
                } else {
                    text.len()
                };
                Some((inner.0, end))
            } else {
                let mut start_line = first;
                while start_line > 0 && blank(start_line - 1) {
                    start_line -= 1;
                }
                Some((lines[start_line].0, inner.1))
            }
        }
    }
}

fn quote_object(text: &str, caret: usize, quote: char, scope: Scope) -> Option<(usize, usize)> {
    let line_start = text[..caret].rfind('\n').map_or(0, |i| i + 1);
    let line_end = text[caret..].find('\n').map_or(text.len(), |i| caret + i);
    let line = &text[line_start..line_end];
    // Unescaped quote positions on the line.
    let mut positions: Vec<usize> = Vec::new();
    let mut escaped = false;
    for (i, c) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if c == '\\' {
            escaped = true;
        } else if c == quote {
            positions.push(line_start + i);
        }
    }
    // Pair them in order: (0,1), (2,3), …
    let mut pairs = positions.chunks_exact(2);
    let chosen = pairs
        .by_ref()
        .find(|p| caret >= p[0] && caret <= p[1] + quote.len_utf8())
        .or_else(|| {
            // Caret before a pair on the line selects that pair
            // (vim behaviour for i" ahead of the string).
            positions.chunks_exact(2).find(|p| caret < p[0])
        })?;
    let (open, close) = (chosen[0], chosen[1]);
    match scope {
        Scope::Inner => Some((open + quote.len_utf8(), close)),
        Scope::Around => Some((open, close + quote.len_utf8())),
    }
}

fn bracket_object(
    text: &str,
    caret: usize,
    open: char,
    close: char,
    scope: Scope,
) -> Option<(usize, usize)> {
    // Scan left for the innermost unmatched opener before (or
    // at) the caret, then right for its closer. A caret on
    // the opener itself counts as inside.
    let mut depth = 0usize;
    let mut open_at: Option<usize> = None;
    for (i, c) in text[..caret.min(text.len())].char_indices().rev() {
        if c == close {
            depth += 1;
        } else if c == open {
            if depth == 0 {
                open_at = Some(i);
                break;
            }
            depth -= 1;
        }
    }
    // Caret directly on an opener with nothing enclosing:
    // that opener is the object.
    if open_at.is_none() {
        if text[caret..].starts_with(open) {
            open_at = Some(caret);
        } else {
            return None;
        }
    }
    let open_at = open_at.unwrap();
    let mut depth = 0usize;
    for (i, c) in text[open_at..].char_indices() {
        if c == open {
            depth += 1;
        } else if c == close {
            depth -= 1;
            if depth == 0 {
                let close_at = open_at + i;
                return Some(match scope {
                    Scope::Inner => (open_at + open.len_utf8(), close_at),
                    Scope::Around => (open_at, close_at + close.len_utf8()),
                });
            }
        }
    }
    None
}

#[derive(Clone, Debug)]
struct TagSpan {
    open_start: usize,
    open_end: usize,    // just past '>' of the opening tag
    close_start: usize, // start of '</name>'
    close_end: usize,   // just past '>' of the closing tag
}

/// Parse a tag starting at byte `lt` (which holds '<').
/// Returns (name, is_closing, is_self_closing, end_past_gt).
fn parse_tag(text: &str, lt: usize) -> Option<(String, bool, bool, usize)> {
    let rest = &text[lt + 1..];
    let (closing, rest) = match rest.strip_prefix('/') {
        Some(r) => (true, r),
        None => (false, rest),
    };
    let name_len = rest
        .char_indices()
        .take_while(|(_, c)| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ':' | '.'))
        .map(|(i, c)| i + c.len_utf8())
        .last()
        .unwrap_or(0);
    if name_len == 0 || !rest.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    let name = rest[..name_len].to_ascii_lowercase();
    // Find '>' honouring quoted attribute values.
    let after_name = lt + 1 + usize::from(closing) + name_len;
    let mut quote: Option<char> = None;
    for (i, c) in text[after_name..].char_indices() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c == '>' => {
                let end = after_name + i + 1;
                let self_closing = text[after_name..after_name + i].trim_end().ends_with('/');
                return Some((name, closing, self_closing, end));
            }
            None if c == '<' => return None,
            None => {}
        }
    }
    None
}

fn tag_object(text: &str, caret: usize, scope: Scope) -> Option<(usize, usize)> {
    // Collect matched element spans with a stack; keep the
    // innermost one containing the caret (in its content or
    // its tags).
    let mut stack: Vec<(String, usize, usize)> = Vec::new(); // name, open_start, open_end
                                                             // Open-tag counts: a mismatched closer must not rescan
                                                             // the whole stack (closers x depth on a tag flood).
    let mut open_counts: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    let mut best: Option<TagSpan> = None;
    let mut i = 0usize;
    while i < text.len() {
        if text.as_bytes()[i] == b'<' {
            if text[i..].starts_with("<!--") {
                match text[i..].find("-->") {
                    Some(end) => {
                        i += end + 3;
                        continue;
                    }
                    None => break,
                }
            }
            if let Some((name, closing, self_closing, end)) = parse_tag(text, i) {
                if closing {
                    // Pop to the matching opener, if any;
                    // unmatched openers above it are abandoned
                    // (malformed nesting degrades, not panics).
                    let found = if open_counts.get(&name).copied().unwrap_or(0) > 0 {
                        stack.iter().rposition(|(n, _, _)| *n == name)
                    } else {
                        None
                    };
                    if let Some(pos) = found {
                        let (_, open_start, open_end) = stack[pos].clone();
                        for (n, _, _) in &stack[pos..] {
                            if let Some(c) = open_counts.get_mut(n) {
                                *c -= 1;
                            }
                        }
                        stack.truncate(pos);
                        let span = TagSpan {
                            open_start,
                            open_end,
                            close_start: i,
                            close_end: end,
                        };
                        if caret >= span.open_start && caret <= span.close_end {
                            let better = match &best {
                                None => true,
                                Some(b) => {
                                    span.close_end - span.open_start < b.close_end - b.open_start
                                }
                            };
                            if better {
                                best = Some(span);
                            }
                        }
                    }
                } else if !self_closing && !crate::emmet::is_void(&name) {
                    if stack.len() < 512 {
                        *open_counts.entry(name.clone()).or_insert(0) += 1;
                        stack.push((name, i, end));
                    }
                }
                i = end;
                continue;
            }
        }
        i += text[i..].chars().next().map_or(1, |c| c.len_utf8());
    }
    let span = best?;
    Some(match scope {
        Scope::Inner => (span.open_end, span.close_start),
        Scope::Around => (span.open_start, span.close_end),
    })
}

/// Expand-selection ladder: the smallest text object that
/// strictly contains `current`. Candidates are word, quote
/// and bracket inners/arounds, tag inner/around, sentence,
/// paragraph, then the whole document. Returns `None` when
/// `current` already is the whole document (or empty text).
pub fn expand_selection(text: &str, current: (usize, usize)) -> Option<(usize, usize)> {
    if text.is_empty() {
        return None;
    }
    let (start, end) = (
        clamp_boundary(text, current.0.min(current.1)),
        clamp_boundary(text, current.0.max(current.1)),
    );
    if start == 0 && end == text.len() {
        return None;
    }
    // Probe from the middle of the current range (or its
    // start for a caret) so enclosing objects are found even
    // when the range already touches a delimiter.
    let probe = if start == end {
        start
    } else {
        clamp_boundary(text, start + (end - start) / 2)
    };
    // BigWord is deliberately not a ladder rung: a
    // non-whitespace run crosses delimiters (`f("hello`),
    // after which no quote/bracket object contains it and
    // the ladder would jump straight to the whole document.
    let kinds = [
        TextObjectKind::Word,
        TextObjectKind::SingleQuote,
        TextObjectKind::DoubleQuote,
        TextObjectKind::Backtick,
        TextObjectKind::Paren,
        TextObjectKind::Bracket,
        TextObjectKind::Brace,
        TextObjectKind::Angle,
        TextObjectKind::Tag,
        TextObjectKind::Sentence,
        TextObjectKind::Paragraph,
    ];
    let mut candidates: Vec<(usize, usize)> = Vec::new();
    for kind in kinds {
        for scope in [Scope::Inner, Scope::Around] {
            if let Some(range) = text_object(text, probe, kind, scope) {
                if range.0 <= start && range.1 >= end && range != (start, end) {
                    candidates.push(range);
                }
            }
        }
    }
    candidates.push((0, text.len()));
    candidates.sort_by_key(|&(s, e)| (e - s, s));
    candidates.into_iter().next()
}

/// The expand/shrink ladder state: each expansion pushes the
/// previous range; shrink pops it.
#[derive(Clone, Debug, Default)]
pub struct SelectionHistory {
    stack: Vec<(usize, usize)>,
}

/// Cap on remembered ladder steps.
pub const MAX_SELECTION_HISTORY: usize = 64;

impl SelectionHistory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Expand `current` one step, remembering it for shrink.
    pub fn expand(&mut self, text: &str, current: (usize, usize)) -> Option<(usize, usize)> {
        let next = expand_selection(text, current)?;
        if self.stack.len() >= MAX_SELECTION_HISTORY {
            self.stack.remove(0);
        }
        self.stack.push(current);
        Some(next)
    }

    /// Walk one step back down the ladder.
    pub fn shrink(&mut self) -> Option<(usize, usize)> {
        self.stack.pop()
    }

    pub fn clear(&mut self) {
        self.stack.clear();
    }

    pub fn depth(&self) -> usize {
        self.stack.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obj(text: &str, caret: usize, kind: TextObjectKind, scope: Scope) -> String {
        let (s, e) = text_object(text, caret, kind, scope).unwrap();
        text[s..e].to_string()
    }

    #[test]
    fn word_objects() {
        let text = "hello, brave_world!";
        assert_eq!(obj(text, 2, TextObjectKind::Word, Scope::Inner), "hello");
        assert_eq!(
            obj(text, 9, TextObjectKind::Word, Scope::Inner),
            "brave_world"
        );
        // Punctuation run.
        assert_eq!(obj(text, 5, TextObjectKind::Word, Scope::Inner), ",");
        // Whitespace run.
        assert_eq!(obj("a  b", 1, TextObjectKind::Word, Scope::Inner), "  ");
        // BigWord spans punctuation.
        assert_eq!(
            obj(text, 2, TextObjectKind::BigWord, Scope::Inner),
            "hello,"
        );
        // Caret at end.
        assert_eq!(obj("abc", 3, TextObjectKind::Word, Scope::Inner), "abc");
        assert!(text_object("", 0, TextObjectKind::Word, Scope::Inner).is_none());
    }

    #[test]
    fn sentence_objects() {
        let text = "Dr. Smith went home. He was tired! Did he sleep? Yes.";
        assert_eq!(
            obj(text, 5, TextObjectKind::Sentence, Scope::Inner),
            "Dr. Smith went home."
        );
        assert_eq!(
            obj(text, 25, TextObjectKind::Sentence, Scope::Inner),
            "He was tired!"
        );
        assert_eq!(
            obj(text, 25, TextObjectKind::Sentence, Scope::Around),
            "He was tired! "
        );
        // Decimal is not a sentence end.
        let text = "Pi is 3.14 roughly. Done.";
        assert_eq!(
            obj(text, 2, TextObjectKind::Sentence, Scope::Inner),
            "Pi is 3.14 roughly."
        );
        // Initials.
        let text = "J. R. R. Tolkien wrote books. Many books.";
        assert_eq!(
            obj(text, 5, TextObjectKind::Sentence, Scope::Inner),
            "J. R. R. Tolkien wrote books."
        );
    }

    #[test]
    fn paragraph_objects() {
        let text = "one\ntwo\n\nthree\n\n\nfour";
        assert_eq!(
            obj(text, 1, TextObjectKind::Paragraph, Scope::Inner),
            "one\ntwo"
        );
        assert_eq!(
            obj(text, 1, TextObjectKind::Paragraph, Scope::Around),
            "one\ntwo\n\n"
        );
        assert_eq!(
            obj(text, 10, TextObjectKind::Paragraph, Scope::Inner),
            "three"
        );
        assert_eq!(
            obj(text, 17, TextObjectKind::Paragraph, Scope::Inner),
            "four"
        );
    }

    #[test]
    fn quote_objects() {
        let text = "let s = \"hello world\"; let t = 'x';";
        assert_eq!(
            obj(text, 12, TextObjectKind::DoubleQuote, Scope::Inner),
            "hello world"
        );
        assert_eq!(
            obj(text, 12, TextObjectKind::DoubleQuote, Scope::Around),
            "\"hello world\""
        );
        assert_eq!(
            obj(text, 33, TextObjectKind::SingleQuote, Scope::Inner),
            "x"
        );
        // Caret before the string selects it (vim-style).
        assert_eq!(
            obj(text, 0, TextObjectKind::DoubleQuote, Scope::Inner),
            "hello world"
        );
        // Escaped quotes do not end the object.
        let text = "\"a \\\"b\\\" c\"";
        assert_eq!(
            obj(text, 3, TextObjectKind::DoubleQuote, Scope::Inner),
            "a \\\"b\\\" c"
        );
        // Unpaired quote: no object.
        assert!(text_object("a \"b", 3, TextObjectKind::DoubleQuote, Scope::Inner).is_none());
        // Quotes do not span lines.
        assert!(text_object("\"a\nb\"", 1, TextObjectKind::DoubleQuote, Scope::Inner).is_none());
    }

    #[test]
    fn bracket_objects_nest() {
        let text = "f(g(x), [1, {2}])";
        assert_eq!(obj(text, 4, TextObjectKind::Paren, Scope::Inner), "x");
        assert_eq!(
            obj(text, 2, TextObjectKind::Paren, Scope::Inner),
            "g(x), [1, {2}]"
        );
        assert_eq!(
            obj(text, 2, TextObjectKind::Paren, Scope::Around),
            "(g(x), [1, {2}])"
        );
        assert_eq!(
            obj(text, 10, TextObjectKind::Bracket, Scope::Inner),
            "1, {2}"
        );
        assert_eq!(obj(text, 14, TextObjectKind::Brace, Scope::Inner), "2");
        assert_eq!(obj("Vec<T>", 4, TextObjectKind::Angle, Scope::Inner), "T");
        // Caret on the opener.
        assert_eq!(
            obj(text, 1, TextObjectKind::Paren, Scope::Inner),
            "g(x), [1, {2}]"
        );
        // Unbalanced: none.
        assert!(text_object("(x", 1, TextObjectKind::Paren, Scope::Inner).is_none());
        assert!(text_object("x)", 1, TextObjectKind::Paren, Scope::Inner).is_none());
    }

    #[test]
    fn tag_objects() {
        let text = "<div class=\"a\"><p>hello <b>world</b></p></div>";
        assert_eq!(obj(text, 28, TextObjectKind::Tag, Scope::Inner), "world");
        assert_eq!(
            obj(text, 28, TextObjectKind::Tag, Scope::Around),
            "<b>world</b>"
        );
        assert_eq!(
            obj(text, 20, TextObjectKind::Tag, Scope::Inner),
            "hello <b>world</b>"
        );
        // Same-name nesting.
        let text = "<div><div>inner</div>outer</div>";
        assert_eq!(obj(text, 11, TextObjectKind::Tag, Scope::Inner), "inner");
        assert_eq!(
            obj(text, 22, TextObjectKind::Tag, Scope::Inner),
            "<div>inner</div>outer"
        );
        // Void / self-closing never enclose; comments skipped.
        let text = "<p>a<br>b</p><!-- </p> -->";
        assert_eq!(obj(text, 4, TextObjectKind::Tag, Scope::Inner), "a<br>b");
        // Attribute with '>' inside quotes.
        let text = "<a title=\"x > y\">link</a>";
        assert_eq!(obj(text, 18, TextObjectKind::Tag, Scope::Inner), "link");
        assert!(text_object("plain", 2, TextObjectKind::Tag, Scope::Inner).is_none());
    }

    #[test]
    fn expand_ladder() {
        let text = "let s = f(\"hello world\");";
        // Caret in `hello` -> word -> quote inner -> quote
        // around -> paren inner -> paren around -> sentence/
        // paragraph -> whole. Just check monotonic growth and
        // termination at the whole document.
        let mut history = SelectionHistory::new();
        let mut current = (12, 12);
        let mut sizes = Vec::new();
        while let Some(next) = history.expand(text, current) {
            assert!(next.0 <= current.0 && next.1 >= current.1);
            assert!(next.1 - next.0 > current.1 - current.0);
            sizes.push(next);
            current = next;
        }
        assert_eq!(current, (0, text.len()));
        assert!(sizes.len() >= 4);
        // Shrink walks back to the caret.
        while let Some(prev) = history.shrink() {
            current = prev;
        }
        assert_eq!(current, (12, 12));
        assert!(history.shrink().is_none());
    }

    #[test]
    fn expand_first_step_is_word() {
        let text = "hello world";
        assert_eq!(expand_selection(text, (2, 2)), Some((0, 5)));
        // Around-word is a real rung since proof16 (aw
        // includes the trailing space).
        assert_eq!(expand_selection(text, (0, 5)), Some((0, 6)));
        assert_eq!(expand_selection(text, (0, 6)), Some((0, 11)));
        assert_eq!(expand_selection(text, (0, 11)), None);
        assert_eq!(expand_selection("", (0, 0)), None);
    }

    #[test]
    fn kind_names_round_trip() {
        for kind in [
            TextObjectKind::Word,
            TextObjectKind::BigWord,
            TextObjectKind::Sentence,
            TextObjectKind::Paragraph,
            TextObjectKind::SingleQuote,
            TextObjectKind::DoubleQuote,
            TextObjectKind::Backtick,
            TextObjectKind::Paren,
            TextObjectKind::Bracket,
            TextObjectKind::Brace,
            TextObjectKind::Angle,
            TextObjectKind::Tag,
        ] {
            assert_eq!(TextObjectKind::from_name(kind.name()), Some(kind));
        }
        assert_eq!(TextObjectKind::from_name("bogus"), None);
    }

    #[test]
    fn hostile_offsets() {
        let text = "🦀 (x) \"y\"";
        for caret in [0, 1, 2, 5, 100, usize::MAX] {
            for kind in [
                TextObjectKind::Word,
                TextObjectKind::Paren,
                TextObjectKind::Tag,
            ] {
                if let Some((s, e)) = text_object(text, caret, kind, Scope::Inner) {
                    assert!(text.is_char_boundary(s) && text.is_char_boundary(e));
                    assert!(s <= e && e <= text.len());
                }
            }
        }
        assert!(expand_selection(text, (5, usize::MAX)).is_some());
        assert!(expand_selection(text, (usize::MAX, 0)).is_none());
    }

    #[test]
    fn proof5_sentence_object_dot_flood_is_linear() {
        // "a.a.a..." made sentence_ends rescan the whole prefix
        // for every dot (quadratic + allocation per dot).
        let text = "a.".repeat(100_000);
        let obj = text_object(&text, 0, TextObjectKind::Sentence, Scope::Inner);
        assert!(obj.is_some());
    }
    #[test]
    fn proof7_tag_object_mismatched_closer_flood() {
        // Each mismatched closer rescanned the (512-deep) open
        // stack: closers x depth work on a tag flood.
        let mut text = "<div>".repeat(512);
        text.push_str(&"</span>".repeat(240_000));
        let _ = text_object(&text, 0, TextObjectKind::Tag, Scope::Inner);
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    #[test]
    fn proof13_big_word_names_not_lowercased_away() {
        assert_eq!(
            TextObjectKind::from_name("iW"),
            Some(TextObjectKind::BigWord)
        );
        assert_eq!(
            TextObjectKind::from_name("aW"),
            Some(TextObjectKind::BigWord)
        );
        assert_eq!(TextObjectKind::from_name("iw"), Some(TextObjectKind::Word));
        assert_eq!(TextObjectKind::from_name("aw"), Some(TextObjectKind::Word));
    }
}
