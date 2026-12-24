//! Prose reflow + style lint (Leap-8).
//!
//! `analysis::rewrap_text` already greedy-wraps paragraphs
//! preserving quote/list prefixes. This module adds the
//! balanced (minimum-raggedness) wrap, a reflow that can
//! choose greedy vs balanced per paragraph, sentence
//! splitting that knows abbreviations, a style linter with
//! positioned findings, and the safe mechanical fixes for
//! the rules that have one.
//!
//! Honesty notes: width is measured in chars (the crate's
//! existing convention — no East-Asian wide-char table is
//! claimed). The linter is a set of mechanical rules, not
//! a grammar checker; every rule can be switched off, and
//! fenced code blocks are skipped by both lint and fixes.
//!
//! Hostile-input rules: word count for the balanced DP is
//! capped (it is O(n^2) in words), findings are capped,
//! and all scanning is char-boundary safe.

/// Most words one balanced wrap will optimise; beyond it
/// the wrap falls back to greedy (documented, not silent:
/// see [`WrapOutcome::fell_back`]).
pub const MAX_BALANCED_WORDS: usize = 2_000;
/// Most findings one lint returns.
pub const MAX_STYLE_FINDINGS: usize = 500;
/// Most text one lint/fix scans.
pub const MAX_PROSE_BYTES: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WrapMode {
    Greedy,
    Balanced,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrapOutcome {
    pub lines: Vec<String>,
    /// Balanced was requested but the paragraph exceeded
    /// the DP cap, so greedy ran instead.
    pub fell_back: bool,
}

fn clamp_width(width: usize) -> usize {
    width.clamp(8, 500)
}

/// Greedy word wrap: pack each line as full as it goes.
/// Words longer than the width get their own line whole
/// (never split mid-word).
pub fn wrap_greedy(words: &[&str], width: usize) -> Vec<String> {
    let width = clamp_width(width);
    let mut lines: Vec<String> = Vec::new();
    let mut line = String::new();
    let mut line_chars = 0usize;
    for word in words {
        let w = word.chars().count();
        if line_chars == 0 {
            line.push_str(word);
            line_chars = w;
        } else if line_chars + 1 + w <= width {
            line.push(' ');
            line.push_str(word);
            line_chars += 1 + w;
        } else {
            lines.push(std::mem::take(&mut line));
            line.push_str(word);
            line_chars = w;
        }
    }
    if !line.is_empty() || lines.is_empty() {
        lines.push(line);
    }
    lines
}

/// Balanced word wrap: choose breaks minimising total
/// squared slack over all but the last line (classic
/// Knuth-Plass-lite without hyphenation). Falls back to
/// greedy past [`MAX_BALANCED_WORDS`].
pub fn wrap_balanced(words: &[&str], width: usize) -> WrapOutcome {
    let width = clamp_width(width);
    if words.len() > MAX_BALANCED_WORDS {
        return WrapOutcome {
            lines: wrap_greedy(words, width),
            fell_back: true,
        };
    }
    let n = words.len();
    if n == 0 {
        return WrapOutcome {
            lines: vec![String::new()],
            fell_back: false,
        };
    }
    let lens: Vec<usize> = words.iter().map(|w| w.chars().count()).collect();
    // prefix[i] = chars of words[..i] plus one space each.
    let mut prefix = vec![0usize; n + 1];
    for i in 0..n {
        prefix[i + 1] = prefix[i] + lens[i] + 1;
    }
    let line_len = |from: usize, to: usize| -> usize {
        // words[from..to] joined by single spaces.
        prefix[to] - prefix[from] - 1
    };
    // cost[i] = best cost for words[i..]; next[i] = break.
    let mut cost = vec![u64::MAX; n + 1];
    let mut next = vec![n; n + 1];
    cost[n] = 0;
    for i in (0..n).rev() {
        let mut j = i + 1;
        while j <= n {
            let len = line_len(i, j);
            // A single overlong word is allowed alone.
            if len > width && j > i + 1 {
                break;
            }
            let slack = width.saturating_sub(len) as u64;
            let line_cost = if j == n { 0 } else { slack * slack };
            let total = line_cost.saturating_add(cost[j]);
            if total < cost[i] {
                cost[i] = total;
                next[i] = j;
            }
            j += 1;
        }
    }
    let mut lines = Vec::new();
    let mut i = 0usize;
    while i < n {
        let j = next[i].max(i + 1).min(n);
        lines.push(words[i..j].join(" "));
        i = j;
    }
    WrapOutcome {
        lines,
        fell_back: false,
    }
}

pub fn wrap_words(words: &[&str], width: usize, mode: WrapMode) -> WrapOutcome {
    match mode {
        WrapMode::Greedy => WrapOutcome {
            lines: wrap_greedy(words, width),
            fell_back: false,
        },
        WrapMode::Balanced => wrap_balanced(words, width),
    }
}

/// Raggedness of wrapped lines: sum of squared slack over
/// all but the last line (the balanced objective), for
/// comparing wraps.
pub fn raggedness(lines: &[String], width: usize) -> u64 {
    let width = clamp_width(width);
    lines
        .iter()
        .take(lines.len().saturating_sub(1))
        .map(|l| {
            let slack = width.saturating_sub(l.chars().count()) as u64;
            slack * slack
        })
        .sum()
}

/// Reflow prose paragraphs to `width`, preserving each
/// paragraph's indent, `> ` quote prefix (on every line)
/// and list marker (hanging indent). Blank lines and
/// fenced code pass through; final-newline presence is
/// preserved. Balanced mode uses [`wrap_balanced`] per
/// paragraph.
/// Fence marker if the line opens/closes a fenced code
/// block: (char, run length). Only the same char with a
/// run at least as long closes (proof21: a ```` fence was
/// closed by a ``` line inside it, so code was reflowed /
/// linted / auto-fixed as prose); 4+ spaces of indent is
/// indented code, not a fence.
fn fence_marker(line: &str) -> Option<(char, usize)> {
    let t = line.trim_start_matches(' ');
    if line.len() - t.len() > 3 {
        return None;
    }
    let first = t.chars().next()?;
    if first != '`' && first != '~' {
        return None;
    }
    let run = t.chars().take_while(|&c| c == first).count();
    (run >= 3).then_some((first, run))
}

/// Advance fence state for one line; true when the line is
/// a fence marker (opening, or closing with a long-enough
/// run of the same char).
fn fence_step(in_fence: &mut Option<(char, usize)>, line: &str) -> bool {
    match (*in_fence, fence_marker(line)) {
        (None, Some(marker)) => {
            *in_fence = Some(marker);
            true
        }
        (Some((open, open_run)), Some((c, run))) if c == open && run >= open_run => {
            *in_fence = None;
            true
        }
        _ => false,
    }
}

fn is_atx_heading(line: &str) -> bool {
    let t = line.trim_start_matches(' ');
    if line.len() - t.len() > 3 {
        return false;
    }
    let hashes = t.bytes().take_while(|&b| b == b'#').count();
    (1..=6).contains(&hashes)
        && t.as_bytes()
            .get(hashes)
            .is_none_or(|b| matches!(b, b' ' | b'\t'))
}

pub fn reflow_text(text: &str, width: usize, mode: WrapMode) -> String {
    let width = clamp_width(width);
    if text.is_empty() {
        return String::new();
    }
    let final_newline = text.ends_with('\n');
    let body = text.strip_suffix('\n').unwrap_or(text);
    let src: Vec<&str> = body.split('\n').collect();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0usize;
    let mut in_fence: Option<(char, usize)> = None;
    while i < src.len() {
        let line = src[i];
        if fence_step(&mut in_fence, line) {
            out.push(line.to_string());
            i += 1;
            continue;
        }
        // A heading is its own block: gathering it into the
        // following paragraph merged title and body text.
        if in_fence.is_some() || line.trim().is_empty() || is_atx_heading(line) {
            out.push(line.to_string());
            i += 1;
            continue;
        }
        let mut j = i + 1;
        while j < src.len() {
            let next = src[j];
            if next.trim().is_empty()
                || fence_marker(next).is_some()
                || is_atx_heading(next)
                || list_prefix(next).is_some()
            {
                break;
            }
            j += 1;
        }
        out.extend(reflow_paragraph(&src[i..j], width, mode));
        i = j;
    }
    let mut result = out.join("\n");
    if final_newline {
        result.push('\n');
    }
    result
}

/// `(indent, marker)` if the line starts a list item
/// (`- `, `* `, `+ `, `1. `, `2) `).
fn list_prefix(line: &str) -> Option<(&str, &str)> {
    let indent_len = line.len() - line.trim_start_matches([' ', '\t']).len();
    let (indent, rest) = line.split_at(indent_len);
    for marker in ["- ", "* ", "+ "] {
        if let Some(stripped) = rest.strip_prefix(marker) {
            let _ = stripped;
            return Some((indent, &rest[..2]));
        }
    }
    let digits: usize = rest.chars().take_while(|c| c.is_ascii_digit()).count();
    if digits > 0 && digits <= 9 {
        let after = &rest[digits..];
        if after.starts_with(". ") || after.starts_with(") ") {
            return Some((indent, &rest[..digits + 2]));
        }
    }
    None
}

fn reflow_paragraph(para: &[&str], width: usize, mode: WrapMode) -> Vec<String> {
    let first = para[0];
    let indent_len = first.len() - first.trim_start_matches([' ', '\t']).len();
    let indent = &first[..indent_len];
    let after_indent = &first[indent_len..];

    // Quote prefix, possibly nested (`> > `).
    let mut quote = String::new();
    let mut rest = after_indent;
    while let Some(stripped) = rest.strip_prefix('>') {
        quote.push('>');
        rest = stripped.strip_prefix(' ').unwrap_or(stripped);
        if !rest.is_empty() {
            quote.push(' ');
        }
    }
    if !quote.is_empty() {
        let mut words: Vec<&str> = Vec::new();
        for (n, line) in para.iter().enumerate() {
            let mut l = line.trim_start_matches([' ', '\t']);
            if n == 0 {
                l = rest;
            } else {
                while let Some(s) = l.strip_prefix('>') {
                    l = s.strip_prefix(' ').unwrap_or(s);
                }
            }
            words.extend(l.split_whitespace());
        }
        let prefix = format!("{indent}{quote}");
        return wrap_with_prefix(&words, width, mode, &prefix, &prefix);
    }

    if let Some((list_indent, marker)) = list_prefix(first) {
        let mut words: Vec<&str> = Vec::new();
        for (n, line) in para.iter().enumerate() {
            let l = if n == 0 {
                &line[list_indent.len() + marker.len()..]
            } else {
                line.trim()
            };
            words.extend(l.split_whitespace());
        }
        let first_prefix = format!("{list_indent}{marker}");
        let hanging = " ".repeat(first_prefix.chars().count());
        return wrap_with_prefix(&words, width, mode, &first_prefix, &hanging);
    }

    let mut words: Vec<&str> = Vec::new();
    for line in para {
        words.extend(line.split_whitespace());
    }
    wrap_with_prefix(&words, width, mode, indent, indent)
}

/// Longest prefix reflow repeats on every wrapped line.
/// Copying an unbounded first-line indent/quote prefix onto
/// every line amplified ~120KB of input into ~1GB.
const MAX_REFLOW_PREFIX_CHARS: usize = 256;

fn bound_prefix(prefix: &str) -> String {
    prefix.chars().take(MAX_REFLOW_PREFIX_CHARS).collect()
}

fn wrap_with_prefix(
    words: &[&str],
    width: usize,
    mode: WrapMode,
    first_prefix: &str,
    rest_prefix: &str,
) -> Vec<String> {
    let first_prefix = bound_prefix(first_prefix);
    let rest_prefix = bound_prefix(rest_prefix);
    let (first_prefix, rest_prefix) = (first_prefix.as_str(), rest_prefix.as_str());
    if words.is_empty() {
        return vec![first_prefix.trim_end().to_string()];
    }
    let prefix_chars = first_prefix
        .chars()
        .count()
        .max(rest_prefix.chars().count());
    let inner = width.saturating_sub(prefix_chars).max(8);
    let outcome = wrap_words(words, inner, mode);
    outcome
        .lines
        .into_iter()
        .enumerate()
        .map(|(i, line)| {
            let prefix = if i == 0 { first_prefix } else { rest_prefix };
            if line.is_empty() {
                prefix.trim_end().to_string()
            } else {
                format!("{prefix}{line}")
            }
        })
        .collect()
}

// ------------------------------------------------------------------
// Sentence splitting
// ------------------------------------------------------------------

const ABBREVIATIONS: &[&str] = &[
    "mr", "mrs", "ms", "dr", "prof", "sr", "jr", "st", "vs", "etc", "e.g", "i.e", "fig", "no",
    "vol", "pp", "approx", "dept", "est",
];

/// Split prose into sentences with byte offsets. Handles
/// common abbreviations (`Dr.`, `e.g.`), decimals (`3.14`),
/// ellipses and closing quotes/brackets after the stop.
pub fn split_sentences(text: &str) -> Vec<(usize, String)> {
    let mut out: Vec<(usize, String)> = Vec::new();
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < chars.len() {
        let (offset, c) = chars[i];
        if matches!(c, '.' | '!' | '?') {
            // Ellipsis: consume the run, treat as one stop.
            let mut end = i;
            if c == '.' {
                while end + 1 < chars.len() && chars[end + 1].1 == '.' {
                    end += 1;
                }
            }
            let is_ellipsis = end > i;
            // Decimal point between digits is not a stop.
            let prev_digit = i > 0 && chars[i - 1].1.is_ascii_digit();
            let next_digit = end + 1 < chars.len() && chars[end + 1].1.is_ascii_digit();
            if prev_digit && next_digit && !is_ellipsis {
                i = end + 1;
                continue;
            }
            if c == '.' && !is_ellipsis {
                // Abbreviation / initial check on the word
                // before the stop.
                // Bounded scan: abbreviations are at most
                // 6 chars and initials 1, so a longer word
                // can be neither. Taking the whole prefix
                // here made "a.a.a..." quadratic (the word
                // scan includes '.'), with an allocation
                // per dot.
                let before = &text[start..offset];
                let word: String = before
                    .chars()
                    .rev()
                    .take_while(|ch| ch.is_alphabetic() || *ch == '.')
                    .take(7)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect();
                let lower = word.to_lowercase();
                if ABBREVIATIONS.contains(&lower.as_str())
                    || (word.chars().count() == 1
                        && word
                            .chars()
                            .next()
                            .map(|ch| ch.is_uppercase())
                            .unwrap_or(false))
                {
                    i = end + 1;
                    continue;
                }
            }
            // Include closing quotes/brackets.
            let mut j = end + 1;
            while j < chars.len() && matches!(chars[j].1, '"' | '\'' | ')' | ']' | '”' | '’') {
                j += 1;
            }
            // A stop only ends a sentence when followed by
            // whitespace/end (not `word.Next` in a URL-ish
            // token, which prose rarely means as a break —
            // except after ! or ?).
            let followed = j >= chars.len() || chars[j].1.is_whitespace();
            if followed {
                let end_offset = if j < chars.len() {
                    chars[j].0
                } else {
                    text.len()
                };
                let sentence = text[start..end_offset].trim();
                if !sentence.is_empty() {
                    let lead =
                        text[start..end_offset].len() - text[start..end_offset].trim_start().len();
                    out.push((start + lead, sentence.to_string()));
                }
                start = end_offset;
                i = j;
                continue;
            }
        }
        i += 1;
    }
    let tail = text[start..].trim();
    if !tail.is_empty() {
        let lead = text[start..].len() - text[start..].trim_start().len();
        out.push((start + lead, tail.to_string()));
    }
    out
}

// ------------------------------------------------------------------
// Style lint
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StyleRule {
    DoubleSpace,
    TrailingWhitespace,
    LongLine,
    RepeatedWord,
    LowercaseAfterPeriod,
    SpaceBeforePunctuation,
    MissingFinalNewline,
    MultipleBlankLines,
}

impl StyleRule {
    pub fn name(self) -> &'static str {
        match self {
            StyleRule::DoubleSpace => "double-space",
            StyleRule::TrailingWhitespace => "trailing-whitespace",
            StyleRule::LongLine => "long-line",
            StyleRule::RepeatedWord => "repeated-word",
            StyleRule::LowercaseAfterPeriod => "lowercase-after-period",
            StyleRule::SpaceBeforePunctuation => "space-before-punctuation",
            StyleRule::MissingFinalNewline => "missing-final-newline",
            StyleRule::MultipleBlankLines => "multiple-blank-lines",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StyleOptions {
    pub max_line_chars: usize,
    /// Allow the two-space sentence convention (`.  Next`).
    pub allow_sentence_double_space: bool,
    pub check_double_space: bool,
    pub check_trailing_whitespace: bool,
    pub check_long_lines: bool,
    pub check_repeated_words: bool,
    pub check_capitalisation: bool,
    pub check_punctuation_spacing: bool,
    pub check_final_newline: bool,
    pub check_blank_lines: bool,
}

impl Default for StyleOptions {
    fn default() -> Self {
        StyleOptions {
            max_line_chars: 100,
            allow_sentence_double_space: false,
            check_double_space: true,
            check_trailing_whitespace: true,
            check_long_lines: true,
            check_repeated_words: true,
            check_capitalisation: true,
            check_punctuation_spacing: true,
            check_final_newline: true,
            check_blank_lines: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StyleFinding {
    pub rule: StyleRule,
    pub offset: usize,
    pub line: usize,
    pub col: usize,
    pub message: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StyleReport {
    pub findings: Vec<StyleFinding>,
    pub truncated: bool,
    pub lines_checked: usize,
}

impl StyleReport {
    pub fn count(&self, rule: StyleRule) -> usize {
        self.findings.iter().filter(|f| f.rule == rule).count()
    }
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty() && !self.truncated
    }
}

/// Lint prose style. Fenced code blocks are skipped.
/// Positions are byte offset + 0-based line/col-in-chars.
pub fn lint_style(text: &str, options: &StyleOptions) -> StyleReport {
    let mut report = StyleReport::default();
    let mut text = text;
    if text.len() > MAX_PROSE_BYTES {
        let mut cut = MAX_PROSE_BYTES;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text = &text[..cut];
        report.truncated = true;
    }
    let push = |report: &mut StyleReport,
                rule: StyleRule,
                offset: usize,
                line: usize,
                col: usize,
                message: String| {
        if report.findings.len() >= MAX_STYLE_FINDINGS {
            report.truncated = true;
            return;
        }
        report.findings.push(StyleFinding {
            rule,
            offset,
            line,
            col,
            message,
        });
    };

    let mut in_fence: Option<(char, usize)> = None;
    let mut blank_run = 0usize;
    let mut line_offset = 0usize;
    let lines: Vec<&str> = text.split('\n').collect();
    let line_total = if text.ends_with('\n') {
        lines.len().saturating_sub(1)
    } else {
        lines.len()
    };
    for (line_idx, line) in lines
        .iter()
        .take(line_total.max(usize::from(!text.is_empty())))
        .enumerate()
    {
        report.lines_checked += 1;
        let this_offset = line_offset;
        line_offset += line.len() + 1;
        if fence_step(&mut in_fence, line) {
            blank_run = 0;
            continue;
        }
        if in_fence.is_some() {
            continue;
        }
        if line.trim().is_empty() {
            // A whitespace-only line is trailing whitespace
            // too (proof25: it escaped lint and fixing).
            if options.check_trailing_whitespace && !line.is_empty() {
                push(
                    &mut report,
                    StyleRule::TrailingWhitespace,
                    this_offset,
                    line_idx,
                    0,
                    "trailing whitespace".to_string(),
                );
            }
            blank_run += 1;
            if options.check_blank_lines && blank_run == 3 {
                push(
                    &mut report,
                    StyleRule::MultipleBlankLines,
                    this_offset,
                    line_idx,
                    0,
                    "more than two consecutive blank lines".to_string(),
                );
            }
            continue;
        }
        blank_run = 0;
        let chars: Vec<char> = line.chars().collect();
        let first_non_space = chars
            .iter()
            .position(|&ch| ch != ' ')
            .unwrap_or(chars.len());
        // Byte offset of each char index, for O(1) positions
        // (a hostile megabyte-long line must stay linear).
        let mut byte_offsets: Vec<usize> = Vec::with_capacity(chars.len() + 1);
        let mut acc = 0usize;
        for &ch in &chars {
            byte_offsets.push(acc);
            acc += ch.len_utf8();
        }
        byte_offsets.push(acc);

        if options.check_trailing_whitespace
            && line.ends_with([' ', '\t'])
            && !line.trim().is_empty()
        {
            let col = line.trim_end().chars().count();
            push(
                &mut report,
                StyleRule::TrailingWhitespace,
                this_offset + line.trim_end().len(),
                line_idx,
                col,
                "trailing whitespace".to_string(),
            );
        }
        if options.check_long_lines && chars.len() > options.max_line_chars {
            push(
                &mut report,
                StyleRule::LongLine,
                this_offset,
                line_idx,
                options.max_line_chars,
                format!(
                    "line is {} chars (limit {})",
                    chars.len(),
                    options.max_line_chars
                ),
            );
        }
        // Per-char rules.
        let mut byte_pos = 0usize;
        let mut prev_word: Option<(String, usize)> = None;
        let mut word_start: Option<usize> = None;
        for (ci, &c) in chars.iter().enumerate() {
            let next = chars.get(ci + 1).copied();
            if options.check_double_space && c == ' ' && next == Some(' ') {
                // Only flag the first space of a run, and
                // skip leading indentation.
                let prev = if ci == 0 { None } else { Some(chars[ci - 1]) };
                let in_indent = ci < first_non_space;
                let sentence_gap = matches!(prev, Some('.' | '!' | '?'));
                if prev != Some(' ')
                    && !in_indent
                    && !(sentence_gap && options.allow_sentence_double_space)
                {
                    push(
                        &mut report,
                        StyleRule::DoubleSpace,
                        this_offset + byte_pos,
                        line_idx,
                        ci,
                        "double space".to_string(),
                    );
                }
            }
            if options.check_punctuation_spacing
                && c == ' '
                && matches!(next, Some(',' | '.' | ';' | ':' | '!' | '?'))
            {
                // Not the quote/list marker or an ellipsis.
                push(
                    &mut report,
                    StyleRule::SpaceBeforePunctuation,
                    this_offset + byte_pos,
                    line_idx,
                    ci,
                    "space before punctuation".to_string(),
                );
            }
            if options.check_capitalisation && matches!(c, '.' | '!' | '?') && next == Some(' ') {
                if let Some(&after) = chars.get(ci + 2) {
                    if after.is_lowercase() {
                        // Abbreviation guard: word before stop.
                        let word_before: String = chars[..ci]
                            .iter()
                            .rev()
                            .take_while(|ch| ch.is_alphabetic() || **ch == '.')
                            .collect::<Vec<_>>()
                            .into_iter()
                            .rev()
                            .collect();
                        if !ABBREVIATIONS.contains(&word_before.to_lowercase().as_str())
                            && word_before.chars().count() > 1
                        {
                            push(
                                &mut report,
                                StyleRule::LowercaseAfterPeriod,
                                this_offset + byte_pos + c.len_utf8() + 1,
                                line_idx,
                                ci + 2,
                                "lowercase letter after sentence stop".to_string(),
                            );
                        }
                    }
                }
            }
            // Repeated-word tracking.
            if c.is_alphabetic() || c == '\'' {
                if word_start.is_none() {
                    word_start = Some(ci);
                }
            } else if let Some(ws) = word_start.take() {
                let word: String = chars[ws..ci].iter().collect::<String>().to_lowercase();
                if options.check_repeated_words {
                    if let Some((prev, _)) = &prev_word {
                        if *prev == word && word.chars().count() > 1 {
                            push(
                                &mut report,
                                StyleRule::RepeatedWord,
                                this_offset + byte_offsets[ws],
                                line_idx,
                                ws,
                                format!("repeated word '{word}'"),
                            );
                        }
                    }
                }
                prev_word = Some((word, ws));
            }
            byte_pos += c.len_utf8();
        }
        // Word at end of line for repeated check.
        if let Some(ws) = word_start {
            let word: String = chars[ws..].iter().collect::<String>().to_lowercase();
            if options.check_repeated_words {
                if let Some((prev, _)) = &prev_word {
                    if *prev == word && word.chars().count() > 1 {
                        push(
                            &mut report,
                            StyleRule::RepeatedWord,
                            this_offset + byte_offsets[ws],
                            line_idx,
                            ws,
                            format!("repeated word '{word}'"),
                        );
                    }
                }
            }
        }
    }
    if options.check_final_newline && !text.is_empty() && !text.ends_with('\n') {
        let last_line = report.lines_checked.saturating_sub(1);
        push(
            &mut report,
            StyleRule::MissingFinalNewline,
            text.len(),
            last_line,
            0,
            "file does not end with a newline".to_string(),
        );
    }
    report
}

/// Apply the safe mechanical fixes: trailing whitespace,
/// double spaces (honouring the sentence-gap option),
/// space before punctuation, capitalisation after a
/// sentence stop, and a final newline. Fenced code is
/// untouched. Returns the fixed text and fix count.
/// Long lines / repeated words / blank runs are reported
/// by the linter but never auto-fixed (they need judgement).
pub fn apply_style_fixes(text: &str, options: &StyleOptions) -> (String, usize) {
    if text.len() > MAX_PROSE_BYTES {
        return (text.to_string(), 0);
    }
    let mut fixes = 0usize;
    let mut in_fence: Option<(char, usize)> = None;
    let final_newline = text.ends_with('\n');
    let body = text.strip_suffix('\n').unwrap_or(text);
    let mut out_lines: Vec<String> = Vec::new();
    for line in body.split('\n') {
        if fence_step(&mut in_fence, line) {
            out_lines.push(line.to_string());
            continue;
        }
        if in_fence.is_some() {
            out_lines.push(line.to_string());
            continue;
        }
        let mut fixed = line.to_string();
        if options.check_trailing_whitespace {
            let trimmed = fixed.trim_end();
            if trimmed.len() != fixed.len() {
                fixes += 1;
                fixed = trimmed.to_string();
            }
        }
        if options.check_punctuation_spacing {
            let mut rebuilt = String::with_capacity(fixed.len());
            let chars: Vec<char> = fixed.chars().collect();
            // Incremental indent tracking: rescanning the
            // prefix per candidate was quadratic on a space
            // flood. prefix_all_spaces describes chars[..i].
            let mut prefix_all_spaces = true;
            for (i, &c) in chars.iter().enumerate() {
                if c == ' '
                    && matches!(chars.get(i + 1), Some(',' | '.' | ';' | ':' | '!' | '?'))
                    && i > 0
                    && !prefix_all_spaces
                {
                    fixes += 1;
                    continue;
                }
                if c != ' ' {
                    prefix_all_spaces = false;
                }
                rebuilt.push(c);
            }
            fixed = rebuilt;
        }
        if options.check_double_space {
            let mut rebuilt = String::with_capacity(fixed.len());
            let chars: Vec<char> = fixed.chars().collect();
            // Incremental state instead of rescanning back
            // over the whole space run per space (quadratic
            // on a space flood): whether chars[..=i] is all
            // spaces, and the last non-space before i.
            let mut prefix_all_spaces = true;
            let mut prev_non_space: Option<char> = None;
            for (i, &c) in chars.iter().enumerate() {
                if c == ' ' && chars.get(i + 1) == Some(&' ') {
                    let in_indent = prefix_all_spaces;
                    let sentence_gap = matches!(prev_non_space, Some('.' | '!' | '?'));
                    if !in_indent && !(sentence_gap && options.allow_sentence_double_space) {
                        fixes += 1;
                        continue;
                    }
                }
                if c != ' ' {
                    prefix_all_spaces = false;
                    prev_non_space = Some(c);
                }
                rebuilt.push(c);
            }
            fixed = rebuilt;
        }
        if options.check_capitalisation {
            let chars: Vec<char> = fixed.chars().collect();
            let mut rebuilt: Vec<char> = chars.clone();
            for i in 0..chars.len().saturating_sub(2) {
                if matches!(chars[i], '.' | '!' | '?')
                    && chars[i + 1] == ' '
                    && chars[i + 2].is_lowercase()
                {
                    // Bounded scan: abbreviations are short,
                    // and an unbounded backward scan per stop
                    // was quadratic on "a.a.a.\u{2026} b" text.
                    // A word longer than the bound is not an
                    // abbreviation, which the checks below
                    // already conclude from the truncated form.
                    let word_before: String = chars[..i]
                        .iter()
                        .rev()
                        .take(32)
                        .take_while(|ch| ch.is_alphabetic() || **ch == '.')
                        .collect::<Vec<_>>()
                        .into_iter()
                        .rev()
                        .collect();
                    if !ABBREVIATIONS.contains(&word_before.to_lowercase().as_str())
                        && word_before.chars().count() > 1
                    {
                        let upper: Vec<char> = chars[i + 2].to_uppercase().collect();
                        if upper.len() == 1 {
                            rebuilt[i + 2] = upper[0];
                            fixes += 1;
                        }
                    }
                }
            }
            fixed = rebuilt.into_iter().collect();
        }
        out_lines.push(fixed);
    }
    let mut result = out_lines.join("\n");
    if final_newline {
        result.push('\n');
    } else if options.check_final_newline && !result.is_empty() {
        result.push('\n');
        fixes += 1;
    }
    (result, fixes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn greedy_and_balanced_wrap() {
        let words = ["aaa", "bb", "cc", "ddddd"];
        assert_eq!(wrap_greedy(&words, 8), vec!["aaa bb", "cc ddddd"]);
        let balanced = wrap_balanced(&words, 8);
        assert!(!balanced.fell_back);
        // Balanced evens the raggedness vs greedy here.
        assert!(raggedness(&balanced.lines, 8) <= raggedness(&wrap_greedy(&words, 8), 8));
        for line in &balanced.lines {
            assert!(line.chars().count() <= 8, "{line}");
        }
        assert_eq!(wrap_greedy(&[], 20), vec![""]);
        assert_eq!(wrap_greedy(&["superlongword"], 8), vec!["superlongword"]);
        let many: Vec<&str> = vec!["word"; MAX_BALANCED_WORDS + 1];
        assert!(wrap_balanced(&many, 40).fell_back);
    }

    #[test]
    fn balanced_is_never_worse_than_greedy() {
        let text = "the quick brown fox jumps over the lazy dog and then \
                    runs far away into the deep green forest beyond";
        let words: Vec<&str> = text.split_whitespace().collect();
        for width in [16, 24, 32, 48] {
            let greedy = wrap_greedy(&words, width);
            let balanced = wrap_balanced(&words, width).lines;
            assert!(
                raggedness(&balanced, width) <= raggedness(&greedy, width),
                "width {width}"
            );
            // Same words, same order.
            assert_eq!(balanced.join(" "), greedy.join(" "));
        }
    }

    #[test]
    fn reflow_preserves_prefixes() {
        let text = "> this is a quoted passage that goes on and on\n> and wraps here\n\n- a list item with quite a lot of text in it yes\n\nplain paragraph text that should wrap nicely too\n";
        let out = reflow_text(text, 32, WrapMode::Balanced);
        for line in out.lines() {
            assert!(line.chars().count() <= 32, "{line:?}");
        }
        assert!(out.lines().filter(|l| l.starts_with("> ")).count() >= 2);
        assert!(out.contains("- a list"));
        assert!(out.ends_with('\n'));
        let greedy = reflow_text(text, 32, WrapMode::Greedy);
        assert!(greedy.contains("> this"));
        // Fences untouched.
        let fenced = "```\nthis  code   stays\n```\n";
        assert_eq!(reflow_text(fenced, 20, WrapMode::Greedy), fenced);
    }

    #[test]
    fn sentence_splitting() {
        let s = split_sentences("Dr. Smith paid 3.14 dollars. Really? Yes! e.g. this one.");
        let texts: Vec<&str> = s.iter().map(|(_, t)| t.as_str()).collect();
        assert_eq!(
            texts,
            vec![
                "Dr. Smith paid 3.14 dollars.",
                "Really?",
                "Yes!",
                "e.g. this one."
            ]
        );
        assert_eq!(split_sentences("no stop here").len(), 1);
        assert_eq!(split_sentences("Wait... what?").len(), 2);
        assert!(split_sentences("").is_empty());
    }

    #[test]
    fn lint_finds_positioned_issues() {
        let text = "Hello  world. this is the the test , ok \nshort\n";
        let report = lint_style(text, &StyleOptions::default());
        assert_eq!(report.count(StyleRule::DoubleSpace), 1);
        assert_eq!(report.count(StyleRule::LowercaseAfterPeriod), 1);
        assert_eq!(report.count(StyleRule::RepeatedWord), 1);
        assert_eq!(report.count(StyleRule::SpaceBeforePunctuation), 1);
        assert_eq!(report.count(StyleRule::TrailingWhitespace), 1);
        let repeated = report
            .findings
            .iter()
            .find(|f| f.rule == StyleRule::RepeatedWord)
            .unwrap();
        assert_eq!(&text[repeated.offset..repeated.offset + 3], "the");
        // Long line + missing final newline + blank run.
        let long = format!("{}\n\n\n\nend", "x".repeat(120));
        let report = lint_style(&long, &StyleOptions::default());
        assert_eq!(report.count(StyleRule::LongLine), 1);
        assert_eq!(report.count(StyleRule::MissingFinalNewline), 1);
        assert_eq!(report.count(StyleRule::MultipleBlankLines), 1);
        // Sentence double-space convention can be allowed.
        let opts = StyleOptions {
            allow_sentence_double_space: true,
            ..Default::default()
        };
        assert_eq!(
            lint_style("One.  Two.\n", &opts).count(StyleRule::DoubleSpace),
            0
        );
        // Fences skipped.
        assert!(lint_style("```\nbad  code , here\n```\n", &StyleOptions::default()).is_clean());
    }

    #[test]
    fn style_fixes_are_safe_and_idempotent() {
        let text = "Hello  world. this , ok  \nnext line";
        let (fixed, count) = apply_style_fixes(text, &StyleOptions::default());
        assert_eq!(fixed, "Hello world. This, ok\nnext line\n");
        assert!(count >= 4);
        let (again, count2) = apply_style_fixes(&fixed, &StyleOptions::default());
        assert_eq!(again, fixed);
        assert_eq!(count2, 0);
        // Indentation preserved.
        let (fixed, _) = apply_style_fixes("    indented  text\n", &StyleOptions::default());
        assert_eq!(fixed, "    indented text\n");
        // Fence untouched.
        let fenced = "```\nkeep  this ,\n```\n";
        assert_eq!(
            apply_style_fixes(fenced, &StyleOptions::default()).0,
            fenced
        );
    }

    #[test]
    fn prose_hostile_inputs() {
        for s in ["", " ", "é😀 test. next", "....", "> ", "- ", "```"] {
            let _ = lint_style(s, &StyleOptions::default());
            let _ = apply_style_fixes(s, &StyleOptions::default());
            let _ = reflow_text(s, 20, WrapMode::Balanced);
            let _ = split_sentences(s);
        }
        let big = "word ".repeat(300_000);
        assert!(lint_style(&big, &StyleOptions::default()).truncated);
    }

    #[test]
    fn proof5_split_sentences_dot_flood_is_linear() {
        let text = "a.".repeat(100_000);
        let out = split_sentences(&text);
        assert_eq!(out.len(), 1);
    }
    #[test]
    fn proof8_style_fixes_space_flood_linear_and_reflow_prefix_bounded() {
        // Double-space fix rescanned backwards over the whole
        // space run for every space (and the indent check
        // scanned the run forwards): quadratic on a space flood.
        let text = format!(".{}x", " ".repeat(400_000));
        let (fixed, _) = apply_style_fixes(&text, &StyleOptions::default());
        assert_eq!(fixed, ". x\n");
        let text = format!("{}x", " ".repeat(400_000));
        let (fixed, _) = apply_style_fixes(&text, &StyleOptions::default());
        assert!(fixed.trim_end().ends_with('x'));
        // A huge first-line indent was copied onto every
        // wrapped line: ~120KB in, ~1GB out.
        let text = format!("{}a\n{}", " ".repeat(100_000), "a\n".repeat(10_000));
        let out = reflow_text(&text, 8, WrapMode::Greedy);
        assert!(
            out.len() < 4_000_000,
            "reflow prefix amplification: {} bytes",
            out.len()
        );
    }
    #[test]
    fn proof12_reflow_keeps_heading_separate() {
        let text = "# Title\nbody text that is long enough to wrap around here\n";
        let out = reflow_text(text, 20, WrapMode::Greedy);
        assert!(out.starts_with("# Title\n"), "{out:?}");
        assert!(!out.contains("Title body"), "{out:?}");
    }
    #[test]
    fn proof12_style_fix_preserves_deep_indent() {
        let text = format!("{}x  y\n", " ".repeat(100));
        assert_eq!(
            lint_style(&text, &StyleOptions::default()).count(StyleRule::DoubleSpace),
            1
        );
        let (fixed, _) = apply_style_fixes(&text, &StyleOptions::default());
        assert_eq!(fixed, format!("{}x y\n", " ".repeat(100)));
    }
    #[test]
    fn proof12_tilde_fence_is_code() {
        let text = "~~~\nkeep  this , code\n~~~\n";
        assert!(lint_style(text, &StyleOptions::default()).is_clean());
        assert_eq!(apply_style_fixes(text, &StyleOptions::default()).0, text);
        assert_eq!(reflow_text(text, 20, WrapMode::Greedy), text);
    }
}
