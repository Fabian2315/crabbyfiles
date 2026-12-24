//! Document analysis depth (Leap-3): the reporting and
//! prose-shaping operations earlier passes did not grow —
//! document statistics with readability scores, a text-hygiene
//! / line-ending report with conversion, paragraph rewrap,
//! delimiter-column and align-on-character alignment, a
//! bracket-depth report with enclosing-pair selection, and a
//! non-mutating find/replace preview (plain and regex, with
//! capture-group expansion shown per match).
//!
//! Shared rules, matching `transforms.rs`:
//! - Pure functions over `&str` first; `Document` methods are
//!   thin wrappers so the GUI, palette and agent surfaces can
//!   share one implementation. Line commands act on the
//!   selected lines, or the whole document when nothing is
//!   selected; the phantom line after a trailing newline is
//!   never treated as a real line.
//! - Every mutation is exactly one undo step; a no-op takes
//!   no undo step and does not dirty the buffer.
//! - Reporting never mutates and never invents: readability
//!   scores are `None` when there is nothing to score, a
//!   replace preview shows exactly what replace-all would
//!   write (including identical replacements), and bracket
//!   recovery reports mismatches instead of guessing pairs.
//! - Bounded work: preview entries and unmatched-bracket
//!   offset lists are capped (totals are still exact), stored
//!   preview text is truncated on a char boundary, and every
//!   scan is linear in the input. Hostile text (NULs, bidi
//!   controls, combining marks, huge lines, non-boundary
//!   offsets) cannot panic these paths.
//! - Honest limits: syllable counting and sentence splitting
//!   are English heuristics, readability formulas assume
//!   prose (they are meaningless on code), rewrap collapses
//!   runs of whitespace inside a paragraph, and alignment
//!   measures width in chars, not terminal cells, so wide
//!   CJK/emoji cells will not line up visually.

use std::collections::HashSet;

use crate::encoding::{self, LineEnding};
use crate::{highlight, Document, Language, TokenKind};

/// Cap on entries materialised in a [`ReplacePreview`]; the
/// totals in the preview stay exact past the cap.
pub const MAX_PREVIEW_ENTRIES: usize = 500;
/// Cap on unmatched-bracket offsets stored in a
/// [`BracketReport`]; the counts stay exact past the cap.
pub const MAX_UNMATCHED_OFFSETS: usize = 1_000;
/// Cap on bytes of matched/replacement text stored per
/// preview entry (truncated on a char boundary, flagged).
const MAX_PREVIEW_TEXT_BYTES: usize = 1_024;

// ------------------------------------------------------------------
// Document statistics + readability
// ------------------------------------------------------------------

/// Counts and readability scores for a document or selection.
///
/// A "word" is a whitespace-separated token containing at
/// least one alphanumeric character, so `"--"` and `"*"` do
/// not inflate the count. Scores follow the published
/// formulas and are `None` when there are no words.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DocumentStats {
    pub bytes: usize,
    pub chars: usize,
    pub chars_no_whitespace: usize,
    pub letters: usize,
    pub digits: usize,
    pub lines: usize,
    pub blank_lines: usize,
    pub paragraphs: usize,
    pub words: usize,
    pub unique_words: usize,
    pub sentences: usize,
    pub syllables: usize,
    /// Words of three or more syllables (Fog/SMOG input).
    pub complex_words: usize,
    pub avg_word_chars: f64,
    pub avg_sentence_words: f64,
    pub avg_syllables_per_word: f64,
    /// unique / total words, 0.0 when there are no words.
    pub lexical_diversity: f64,
    /// Longest word (alphanumeric core, capped at 64 chars).
    pub longest_word: String,
    pub longest_sentence_words: usize,
    /// Estimated reading time at 200 words per minute.
    pub reading_time_secs: f64,
    /// Estimated speaking time at 150 words per minute.
    pub speaking_time_secs: f64,
    /// Flesch Reading Ease (higher is easier; not clamped).
    pub flesch_reading_ease: Option<f64>,
    pub flesch_kincaid_grade: Option<f64>,
    pub gunning_fog: Option<f64>,
    /// SMOG grade; only meaningful with >= 30 sentences, but
    /// computed whenever there is at least one sentence.
    pub smog_grade: Option<f64>,
    pub coleman_liau: Option<f64>,
    pub automated_readability_index: Option<f64>,
}

/// Estimate the syllable count of one English word.
///
/// Vowel-group heuristic with the usual silent-`e`, `-le`,
/// `-ed`/`-es` adjustments. Non-letters are ignored; a token
/// with no letters counts as one syllable (a number is read
/// aloud as at least one beat), and any word counts at
/// least one.
pub fn count_syllables(word: &str) -> usize {
    let letters: Vec<char> = word
        .chars()
        .filter(|c| c.is_alphabetic())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if letters.is_empty() {
        return 1;
    }
    if letters.len() <= 3 {
        return 1;
    }
    let is_vowel = |c: char| matches!(c, 'a' | 'e' | 'i' | 'o' | 'u' | 'y');
    let mut groups = 0usize;
    let mut prev_vowel = false;
    for &c in &letters {
        let v = is_vowel(c);
        if v && !prev_vowel {
            groups += 1;
        }
        prev_vowel = v;
    }
    let ends = |s: &str| {
        let tail: String = letters.iter().collect();
        tail.ends_with(s)
    };
    // Silent final e ("make"), but not consonant+le ("table")
    // and not -ee/-ye/-oe ("agree", "dye", "shoe").
    if ends("e") && !ends("ee") && !ends("ye") && !ends("oe") {
        let le = ends("le") && letters.len() > 2 && !is_vowel(letters[letters.len() - 3]);
        if !le && groups > 1 {
            groups -= 1;
        }
    }
    // -ed / -es after a non-sibilant is usually silent
    // ("walked", "makes"), but "wanted"/"horses" keep it.
    if (ends("ed") && !ends("ted") && !ends("ded"))
        || (ends("es")
            && !ends("ses")
            && !ends("xes")
            && !ends("zes")
            && !ends("ches")
            && !ends("shes"))
    {
        if groups > 1 {
            groups -= 1;
        }
    }
    groups.max(1)
}

/// Abbreviations whose trailing period does not end a
/// sentence (compared lower-cased, without the period).
const ABBREVIATIONS: &[&str] = &[
    "mr", "mrs", "ms", "dr", "prof", "sr", "jr", "st", "vs", "etc", "fig", "no", "vol", "pp",
    "approx", "dept", "est", "inc", "ltd", "co", "e.g", "i.e", "a.m", "p.m", "u.s", "u.k",
];

/// Split `text` into sentences for counting purposes.
///
/// A terminator (`.`, `!`, `?`, `…`, or a run of them) ends a
/// sentence when followed by whitespace, a closing quote or
/// bracket, or end of text. Decimals (`3.14`), initials
/// (`J. R. R.`), and known abbreviations do not split. A
/// trailing fragment containing a word still counts as a
/// sentence. Returns word counts per sentence.
fn sentence_word_counts(text: &str) -> Vec<usize> {
    let chars: Vec<char> = text.chars().collect();
    let mut counts = Vec::new();
    let mut words_in_sentence = 0usize;
    let mut i = 0usize;
    // Word tracking: a word starts at an alphanumeric that
    // follows whitespace (or the start).
    let mut in_word = false;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            in_word = false;
            i += 1;
            continue;
        }
        if c.is_alphanumeric() && !in_word {
            words_in_sentence += 1;
            in_word = true;
        }
        if matches!(c, '.' | '!' | '?' | '…') {
            // Consume a run of terminators ("?!", "...").
            let mut j = i;
            while j < chars.len() && matches!(chars[j], '.' | '!' | '?' | '…') {
                j += 1;
            }
            let run_len = j - i;
            // Decimal point: digit '.' digit.
            let decimal = c == '.'
                && run_len == 1
                && i > 0
                && chars[i - 1].is_ascii_digit()
                && j < chars.len()
                && chars[j].is_ascii_digit();
            // Abbreviation / initial before a single period.
            let abbrev = c == '.' && run_len == 1 && {
                // Bounded backward scan: abbreviations are at
                // most 6 chars and initials 1, so a longer
                // token cannot match. Scanning to the start
                // of the text per period was quadratic on
                // "a.a.a..." floods.
                let mut k = i;
                while k > 0 && i - k < 8 && (chars[k - 1].is_alphabetic() || chars[k - 1] == '.') {
                    k -= 1;
                }
                let token: String = chars[k..i].iter().collect::<String>().to_lowercase();
                // If the scan stopped on the bound with more
                // token behind it, this is a long word, not
                // an abbreviation or initial.
                let truncated_token =
                    k > 0 && (chars[k - 1].is_alphabetic() || chars[k - 1] == '.');
                !truncated_token && (token.len() == 1 || ABBREVIATIONS.contains(&token.as_str()))
            };
            // What follows: end, whitespace, or a closer then
            // whitespace/end. "word.Next" without a space is
            // not a sentence break in running prose (it is a
            // filename or a typo more often than a sentence).
            let mut k = j;
            while k < chars.len() && matches!(chars[k], '"' | '\'' | '”' | '’' | ')' | ']' | '}')
            {
                k += 1;
            }
            let boundary = k >= chars.len() || chars[k].is_whitespace();
            if boundary && !decimal && !abbrev && words_in_sentence > 0 {
                counts.push(words_in_sentence);
                words_in_sentence = 0;
                in_word = false;
            }
            i = j;
            continue;
        }
        i += 1;
    }
    if words_in_sentence > 0 {
        counts.push(words_in_sentence);
    }
    counts
}

/// Full statistics for `text`. Linear time; the unique-word
/// set is the only allocation that grows with vocabulary.
pub fn analyze_text(text: &str) -> DocumentStats {
    let mut stats = DocumentStats {
        bytes: text.len(),
        ..Default::default()
    };
    let mut unique: HashSet<String> = HashSet::new();
    let mut word_chars_total = 0usize;
    // True length of the longest word: the stored value is
    // truncated to 64 chars, and comparing against it let
    // a later 65-char word replace a 100-char one (proof14).
    let mut longest_word_chars = 0usize;
    for c in text.chars() {
        stats.chars += 1;
        if !c.is_whitespace() {
            stats.chars_no_whitespace += 1;
        }
        if c.is_alphabetic() {
            stats.letters += 1;
        }
        if c.is_ascii_digit() {
            stats.digits += 1;
        }
    }
    // Lines: a trailing newline does not add a phantom line
    // here (unlike Document::line_count, which models the
    // caret's last line). Empty text has zero lines.
    if !text.is_empty() {
        let mut in_paragraph = false;
        for line in text.split('\n') {
            stats.lines += 1;
            if line.trim().is_empty() {
                stats.blank_lines += 1;
                in_paragraph = false;
            } else if !in_paragraph {
                stats.paragraphs += 1;
                in_paragraph = true;
            }
        }
        if text.ends_with('\n') {
            // split() yielded the phantom after the final \n.
            stats.lines -= 1;
            stats.blank_lines = stats.blank_lines.saturating_sub(1);
        }
    }
    for token in text.split_whitespace() {
        let core: String = token
            .trim_matches(|c: char| !c.is_alphanumeric())
            .to_string();
        if !core.chars().any(|c| c.is_alphanumeric()) {
            continue;
        }
        stats.words += 1;
        let core_chars = core.chars().count();
        word_chars_total += core_chars;
        if core_chars > longest_word_chars {
            longest_word_chars = core_chars;
            stats.longest_word = core.chars().take(64).collect();
        }
        unique.insert(core.to_lowercase());
        let syl = count_syllables(&core);
        stats.syllables += syl;
        if syl >= 3 {
            stats.complex_words += 1;
        }
    }
    stats.unique_words = unique.len();
    let sentences = sentence_word_counts(text);
    stats.sentences = sentences.len();
    stats.longest_sentence_words = sentences.iter().copied().max().unwrap_or(0);

    if stats.words > 0 {
        let words = stats.words as f64;
        let sentences_f = stats.sentences.max(1) as f64;
        stats.avg_word_chars = word_chars_total as f64 / words;
        stats.avg_sentence_words = words / sentences_f;
        stats.avg_syllables_per_word = stats.syllables as f64 / words;
        stats.lexical_diversity = stats.unique_words as f64 / words;
        stats.reading_time_secs = words / 200.0 * 60.0;
        stats.speaking_time_secs = words / 150.0 * 60.0;

        let asl = words / sentences_f; // avg sentence length
        let asw = stats.syllables as f64 / words;
        stats.flesch_reading_ease = Some(206.835 - 1.015 * asl - 84.6 * asw);
        stats.flesch_kincaid_grade = Some(0.39 * asl + 11.8 * asw - 15.59);
        let complex_pct = stats.complex_words as f64 / words * 100.0;
        stats.gunning_fog = Some(0.4 * (asl + complex_pct));
        stats.smog_grade =
            Some(1.0430 * (stats.complex_words as f64 * 30.0 / sentences_f).sqrt() + 3.1291);
        // Coleman-Liau / ARI work per 100 words.
        let letters_per_100 = stats.letters as f64 / words * 100.0;
        let sentences_per_100 = sentences_f / words * 100.0;
        stats.coleman_liau = Some(0.0588 * letters_per_100 - 0.296 * sentences_per_100 - 15.8);
        stats.automated_readability_index =
            Some(4.71 * (stats.chars_no_whitespace as f64 / words) + 0.5 * asl - 21.43);
    }
    stats
}

// ------------------------------------------------------------------
// Text hygiene + line-ending conversion reporting
// ------------------------------------------------------------------

/// Whitespace/encoding hygiene report for `text` as-is
/// (unlike a `Document`, whose text is LF-normalised, this
/// accepts CRLF/CR input and reports what is actually there).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HygieneReport {
    pub crlf: usize,
    pub lf: usize,
    pub cr: usize,
    /// `Mixed` when more than one ending kind is present.
    pub dominant: LineEnding,
    /// Concrete majority kind (what a save would write).
    pub majority: LineEnding,
    pub lines: usize,
    pub blank_lines: usize,
    pub trailing_whitespace_lines: usize,
    pub tab_indented_lines: usize,
    pub space_indented_lines: usize,
    /// Lines whose indent mixes tabs and spaces.
    pub mixed_indent_lines: usize,
    pub final_newline: bool,
    /// Control characters other than \n, \r, \t.
    pub control_chars: usize,
    /// U+FFFD replacement characters (decode damage).
    pub replacement_chars: usize,
    pub non_ascii_chars: usize,
    pub longest_line_chars: usize,
    /// 0-based index of the longest line (first on ties).
    pub longest_line_index: usize,
}

impl Default for LineEnding {
    fn default() -> Self {
        LineEnding::Lf
    }
}

/// Hygiene report for `text`. Linear time.
pub fn hygiene_report(text: &str) -> HygieneReport {
    let (crlf, lf, cr) = encoding::line_ending_counts(text);
    let mut report = HygieneReport {
        crlf,
        lf,
        cr,
        dominant: encoding::detect_line_ending(text),
        majority: encoding::majority_line_ending(text),
        final_newline: text.ends_with('\n') || text.ends_with('\r'),
        ..Default::default()
    };
    for c in text.chars() {
        match c {
            '\u{fffd}' => report.replacement_chars += 1,
            '\n' | '\r' | '\t' => {}
            c if c.is_control() => report.control_chars += 1,
            _ => {}
        }
        if !c.is_ascii() {
            report.non_ascii_chars += 1;
        }
    }
    if text.is_empty() {
        return report;
    }
    // Normalise endings only for line splitting; the counts
    // above already captured the original kinds.
    let normalised = text.replace("\r\n", "\n").replace('\r', "\n");
    let mut lines: Vec<&str> = normalised.split('\n').collect();
    if normalised.ends_with('\n') {
        lines.pop(); // phantom after final newline
    }
    report.lines = lines.len();
    for (idx, line) in lines.iter().enumerate() {
        if line.trim().is_empty() {
            report.blank_lines += 1;
        }
        if line.ends_with(' ') || line.ends_with('\t') {
            report.trailing_whitespace_lines += 1;
        }
        let indent: &str = &line[..line.len() - line.trim_start().len()];
        let has_tab = indent.contains('\t');
        let has_space = indent.contains(' ');
        if has_tab && has_space {
            report.mixed_indent_lines += 1;
        } else if has_tab {
            report.tab_indented_lines += 1;
        } else if has_space && !line.trim().is_empty() {
            report.space_indented_lines += 1;
        }
        let len = line.chars().count();
        if len > report.longest_line_chars {
            report.longest_line_chars = len;
            report.longest_line_index = idx;
        }
    }
    report
}

/// Convert every line ending in `text` to `target`
/// (`Mixed` means LF, matching `LineEnding::as_str`).
/// Returns the converted text and how many endings actually
/// changed kind, so a UI can say "converted 12 endings" or
/// honestly report a no-op.
pub fn convert_line_endings(text: &str, target: LineEnding) -> (String, usize) {
    let want = match target {
        LineEnding::CrLf => "\r\n",
        LineEnding::Cr => "\r",
        LineEnding::Lf | LineEnding::Mixed => "\n",
    };
    let mut out = String::with_capacity(text.len());
    let mut changed = 0usize;
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\r' => {
                let crlf = i + 1 < bytes.len() && bytes[i + 1] == b'\n';
                let found = if crlf { "\r\n" } else { "\r" };
                if found != want {
                    changed += 1;
                }
                out.push_str(want);
                i += if crlf { 2 } else { 1 };
            }
            b'\n' => {
                if want != "\n" {
                    changed += 1;
                }
                out.push_str(want);
                i += 1;
            }
            _ => {
                // Copy one char (never split a multibyte char:
                // \r and \n are ASCII and cannot appear inside
                // a multibyte sequence, but slicing by byte
                // would still be wrong to *emit* per byte).
                let ch_len = text[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                out.push_str(&text[i..i + ch_len]);
                i += ch_len;
            }
        }
    }
    (out, changed)
}

// ------------------------------------------------------------------
// Paragraph rewrap (hard wrap)
// ------------------------------------------------------------------

/// List-marker prefix of a line: (indent, marker width in
/// chars incl. following space). Recognises `-`, `*`, `+`,
/// `1.`, `1)` markers. Returns `None` for plain lines.
fn list_marker(line: &str) -> Option<(usize, usize)> {
    let indent = line.len() - line.trim_start_matches([' ', '\t']).len();
    let rest = &line[indent..];
    let mut chars = rest.char_indices();
    let (_, first) = chars.next()?;
    let marker_end = if matches!(first, '-' | '*' | '+') {
        first.len_utf8()
    } else if first.is_ascii_digit() {
        let digits: usize = rest
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .map(|c| c.len_utf8())
            .sum();
        if digits > 9 {
            return None;
        }
        match rest[digits..].chars().next() {
            Some('.' | ')') => digits + 1,
            _ => return None,
        }
    } else {
        return None;
    };
    // Marker must be followed by whitespace (or end of line,
    // an empty item) so "-5 degrees" is not a list.
    match rest[marker_end..].chars().next() {
        None => Some((indent, marker_end)),
        Some(c) if c.is_whitespace() => {
            let spaces: usize = rest[marker_end..].chars().take_while(|c| *c == ' ').count();
            Some((indent, marker_end + spaces.max(1)))
        }
        _ => None,
    }
}

/// Wrap one paragraph's words to `width` columns with
/// `first_prefix` on the first line and `rest_prefix` on
/// continuation lines. A word longer than the available
/// width gets its own line unsplit.
fn wrap_words(words: &[&str], width: usize, first_prefix: &str, rest_prefix: &str) -> Vec<String> {
    // Bound the repeated prefix: copying a huge first-line
    // indent/quote prefix onto every wrapped line amplified
    // ~120KB of input into ~1GB of output. Ordinary indents
    // are far below this bound.
    const MAX_REWRAP_PREFIX_CHARS: usize = 256;
    let first_bounded: String = first_prefix.chars().take(MAX_REWRAP_PREFIX_CHARS).collect();
    let rest_bounded: String = rest_prefix.chars().take(MAX_REWRAP_PREFIX_CHARS).collect();
    let (first_prefix, rest_prefix) = (first_bounded.as_str(), rest_bounded.as_str());
    let mut lines = Vec::new();
    let mut prefix = first_prefix;
    let mut line = String::from(prefix);
    let mut line_chars = prefix.chars().count();
    let mut has_word = false;
    for word in words {
        let word_chars = word.chars().count();
        if has_word && line_chars + 1 + word_chars > width {
            lines.push(line);
            prefix = rest_prefix;
            line = String::from(prefix);
            line_chars = prefix.chars().count();
            has_word = false;
        }
        if has_word {
            line.push(' ');
            line_chars += 1;
        }
        line.push_str(word);
        line_chars += word_chars;
        has_word = true;
    }
    if has_word || lines.is_empty() {
        lines.push(line.trim_end().to_string());
    }
    lines
}

/// Hard-wrap prose paragraphs in `text` to `width` columns
/// (clamped to at least 8). Blank lines separate paragraphs
/// and are preserved; each paragraph keeps its first line's
/// indent, list items get a hanging indent, and `> ` quote
/// prefixes are kept on every wrapped line. Fenced code
/// blocks (``` ``` ```) and table rows (lines starting with
/// `|` or containing ` | `) pass through untouched, since
/// rewrapping them would destroy their meaning. Runs of
/// whitespace inside a paragraph collapse to single spaces.
/// The presence/absence of a final newline is preserved.
pub fn rewrap_text(text: &str, width: usize) -> String {
    let width = width.max(8);
    if text.is_empty() {
        return String::new();
    }
    let final_newline = text.ends_with('\n');
    let body = text.strip_suffix('\n').unwrap_or(text);
    let src: Vec<&str> = body.split('\n').collect();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0usize;
    // (char, run): tilde fences and long fences pass
    // through too (proof21: only ``` toggled, so ~~~ and
    // ```` blocks were rewrapped as prose).
    let mut in_fence: Option<(char, usize)> = None;
    while i < src.len() {
        let line = src[i];
        let trimmed = line.trim_start_matches(' ');
        let marker = if line.len() - trimmed.len() <= 3
            && (trimmed.starts_with("```") || trimmed.starts_with("~~~"))
        {
            let c = trimmed.chars().next().unwrap();
            Some((c, trimmed.chars().take_while(|&x| x == c).count()))
        } else {
            None
        };
        let is_marker = match (in_fence, marker) {
            (None, Some(m)) => {
                in_fence = Some(m);
                true
            }
            (Some((open, open_run)), Some((c, run))) if c == open && run >= open_run => {
                in_fence = None;
                true
            }
            _ => false,
        };
        if is_marker {
            out.push(line.to_string());
            i += 1;
            continue;
        }
        if in_fence.is_some() || line.trim().is_empty() || is_table_row(line) {
            out.push(line.to_string());
            i += 1;
            continue;
        }
        // Gather one paragraph: consecutive non-blank lines
        // that are not fence/table rows, stopping before a
        // new list item (each item wraps independently).
        let first = line;
        let mut j = i + 1;
        while j < src.len() {
            let next = src[j];
            if next.trim().is_empty()
                || {
                    let t = next.trim_start_matches(' ');
                    next.len() - t.len() <= 3 && (t.starts_with("```") || t.starts_with("~~~"))
                }
                || is_table_row(next)
                || list_marker(next).is_some()
            {
                break;
            }
            j += 1;
        }
        let para = &src[i..j];
        out.extend(rewrap_paragraph(para, first, width));
        i = j;
    }
    let mut result = out.join("\n");
    if final_newline {
        result.push('\n');
    }
    result
}

fn is_table_row(line: &str) -> bool {
    let t = line.trim_start();
    t.starts_with('|') || line.contains(" | ")
}

fn rewrap_paragraph(para: &[&str], first: &str, width: usize) -> Vec<String> {
    let indent_len = first.len() - first.trim_start_matches([' ', '\t']).len();
    let indent = &first[..indent_len];
    let after_indent = &first[indent_len..];
    // Quote prefix: "> " (possibly repeated "> > ").
    let mut quote = String::new();
    let mut rest = after_indent;
    while let Some(stripped) = rest.strip_prefix('>') {
        quote.push('>');
        rest = stripped;
        if let Some(stripped) = rest.strip_prefix(' ') {
            quote.push(' ');
            rest = stripped;
        }
    }
    if !quote.is_empty() {
        // Strip the quote marker from every line before
        // joining; continuation lines may omit it.
        let mut words: Vec<&str> = Vec::new();
        for (n, line) in para.iter().enumerate() {
            let mut l = line.trim_start_matches([' ', '\t']);
            if n > 0 {
                while let Some(s) = l.strip_prefix('>') {
                    l = s.strip_prefix(' ').unwrap_or(s);
                }
            } else {
                l = rest;
            }
            words.extend(l.split_whitespace());
        }
        let prefix = format!("{indent}{quote}");
        // Ensure exactly one space after the quote marker.
        let prefix = if prefix.ends_with(' ') {
            prefix
        } else {
            format!("{prefix} ")
        };
        return wrap_words(&words, width, &prefix, &prefix);
    }
    if let Some((_, marker_width)) = list_marker(first) {
        let mut words: Vec<&str> = Vec::new();
        for (n, line) in para.iter().enumerate() {
            let l = if n == 0 {
                // Drop indent + marker from the first line.
                let cut = (indent_len + marker_width).min(line.len());
                // cut is on a boundary: indent and marker are
                // ASCII by construction of list_marker.
                &line[cut..]
            } else {
                line.trim()
            };
            words.extend(l.split_whitespace());
        }
        let marker_text = &first[indent_len..(indent_len + marker_width).min(first.len())];
        let first_prefix = format!("{indent}{}", marker_text.trim_end());
        let first_prefix = if words.is_empty() {
            first_prefix
        } else {
            format!("{first_prefix} ")
        };
        let hanging = " ".repeat(indent.chars().count() + marker_width);
        return wrap_words(&words, width, &first_prefix, &hanging);
    }
    let mut words: Vec<&str> = Vec::new();
    for line in para {
        words.extend(line.split_whitespace());
    }
    wrap_words(&words, width, indent, indent)
}

// ------------------------------------------------------------------
// Column alignment
// ------------------------------------------------------------------

fn char_width(s: &str) -> usize {
    s.chars().count()
}

/// Pad `s` with spaces to `width` chars (no truncation).
fn pad_to(s: &str, width: usize) -> String {
    let w = char_width(s);
    if w >= width {
        s.to_string()
    } else {
        format!("{s}{}", " ".repeat(width - w))
    }
}

/// Is this cell a Markdown table separator (`---`, `:--`,
/// `--:`, `:-:`)? Returns (left_colon, right_colon).
fn separator_cell(cell: &str) -> Option<(bool, bool)> {
    let t = cell.trim();
    if t.is_empty() || !t.chars().all(|c| c == '-' || c == ':') {
        return None;
    }
    if !t.contains('-') {
        return None;
    }
    Some((t.starts_with(':'), t.ends_with(':') && t.len() > 1))
}

/// Align delimiter-separated columns in `text`: each line is
/// split on `delimiter`, cells are trimmed, and every column
/// except the last is padded to the widest cell in that
/// column, joined as `cell<delim> cell`. Blank lines and
/// lines without the delimiter pass through untouched, so a
/// table embedded in prose aligns without mangling the prose
/// (rows with fewer cells simply end early). Markdown
/// separator rows are regenerated at the column width with
/// their alignment colons preserved. Leading indent of the
/// first row is kept per-row. Width is measured in chars.
///
/// A whitespace or newline delimiter returns `text`
/// unchanged (aligning on spaces would need a different
/// contract; see [`align_on_text`] for `=`/`:` alignment).
/// Cap on total padding bytes alignment may add across all
/// rows/columns: one hostile wide cell otherwise pads every
/// other row to its width (rows x width output from a small
/// input). Pad widths scale down past the budget; cells
/// themselves are never truncated.
pub const MAX_ALIGN_PAD_BYTES: usize = 16 * 1024 * 1024;

pub fn align_columns_text(text: &str, delimiter: char) -> String {
    if delimiter.is_whitespace() || delimiter == '\n' || delimiter == '\r' {
        return text.to_string();
    }
    let final_newline = text.ends_with('\n');
    let body = text.strip_suffix('\n').unwrap_or(text);
    let lines: Vec<&str> = body.split('\n').collect();
    // Parse rows: Some((indent, cells)) for lines containing
    // the delimiter, None for pass-through lines.
    let mut rows: Vec<Option<(String, Vec<String>)>> = Vec::new();
    let mut widths: Vec<usize> = Vec::new();
    for line in &lines {
        if line.trim().is_empty() || !line.contains(delimiter) {
            rows.push(None);
            continue;
        }
        let indent_len = line.len() - line.trim_start().len();
        let indent = line[..indent_len].to_string();
        // A leading/trailing delimiter (Markdown `| a | b |`)
        // produces empty edge cells; remember and restore
        // them instead of treating them as real columns.
        let cells: Vec<String> = line[indent_len..]
            .split(delimiter)
            .map(|c| c.trim().to_string())
            .collect();
        for (idx, cell) in cells.iter().enumerate() {
            // Separator cells do not drive the width; they
            // are regenerated to fit.
            if separator_cell(cell).is_some() {
                continue;
            }
            if widths.len() <= idx {
                widths.resize(idx + 1, 0);
            }
            widths[idx] = widths[idx].max(char_width(cell));
        }
        rows.push(Some((indent, cells)));
    }
    if widths.is_empty() {
        return text.to_string();
    }
    // Padding budget (see MAX_ALIGN_PAD_BYTES).
    let data_rows = rows.iter().filter(|r| r.is_some()).count().max(1);
    let per_col = (MAX_ALIGN_PAD_BYTES / data_rows / widths.len()).max(1);
    for w in &mut widths {
        *w = (*w).min(per_col);
    }
    let mut out: Vec<String> = Vec::new();
    for (line, row) in lines.iter().zip(rows.iter()) {
        let Some((indent, cells)) = row else {
            out.push(line.to_string());
            continue;
        };
        let mut parts: Vec<String> = Vec::new();
        for (idx, cell) in cells.iter().enumerate() {
            let width = widths.get(idx).copied().unwrap_or(0);
            let last = idx + 1 == cells.len();
            if let Some((left, right)) = separator_cell(cell) {
                // Regenerate dashes at column width (min 3,
                // the Markdown convention), colons kept.
                let total = width.max(3);
                let dashes = total
                    .saturating_sub(usize::from(left) + usize::from(right))
                    .max(1);
                let sep = format!(
                    "{}{}{}",
                    if left { ":" } else { "" },
                    "-".repeat(dashes),
                    if right { ":" } else { "" }
                );
                parts.push(if last { sep } else { pad_to(&sep, width) });
            } else if last {
                parts.push(cell.clone());
            } else {
                parts.push(pad_to(cell, width));
            }
        }
        // Join: "cell<delim> cell". Edge empty cells (from a
        // leading/trailing delimiter) collapse to just the
        // delimiter plus the single space, giving the
        // canonical "| a | b |" shape.
        let mut joined = String::from(indent.as_str());
        for (idx, part) in parts.iter().enumerate() {
            if idx > 0 {
                // Markdown tables pad both sides of the pipe:
                // "| name | age |", not "| name| age|".
                if delimiter == '|' && !parts[idx - 1].is_empty() {
                    joined.push(' ');
                }
                joined.push(delimiter);
                if !part.is_empty() || idx + 1 < parts.len() {
                    joined.push(' ');
                }
            }
            joined.push_str(part);
        }
        out.push(joined.trim_end().to_string());
    }
    let mut result = out.join("\n");
    if final_newline {
        result.push('\n');
    }
    result
}

/// Align the first occurrence of `ch` on each line (the
/// classic align-`=` / align-`:` command): the text before
/// `ch` is trimmed of trailing whitespace and padded so
/// every `ch` starts in the same column, followed by one
/// space and the trimmed remainder. Lines without `ch`,
/// blank lines, and lines where `ch` is the first
/// non-whitespace character pass through untouched.
/// Whitespace/newline `ch` returns `text` unchanged.
pub fn align_on_text(text: &str, ch: char) -> String {
    if ch.is_whitespace() {
        return text.to_string();
    }
    let final_newline = text.ends_with('\n');
    let body = text.strip_suffix('\n').unwrap_or(text);
    let lines: Vec<&str> = body.split('\n').collect();
    let mut parsed: Vec<Option<(String, String)>> = Vec::new();
    let mut width = 0usize;
    for line in &lines {
        let found = line.find(ch).filter(|&at| {
            // Not the first non-whitespace char, and not part
            // of a doubled operator start ("==" aligning on
            // the second '=' would be nonsense; the first
            // '=' of "==" is still alignable).
            !line[..at].trim().is_empty()
        });
        match found {
            Some(at) => {
                let before = line[..at].trim_end().to_string();
                let after = line[at + ch.len_utf8()..].trim_start().to_string();
                width = width.max(char_width(&before));
                parsed.push(Some((before, after)));
            }
            None => parsed.push(None),
        }
    }
    if width == 0 {
        return text.to_string();
    }
    // Padding budget (see MAX_ALIGN_PAD_BYTES).
    let data_rows = parsed.iter().filter(|r| r.is_some()).count().max(1);
    let width = width.min((MAX_ALIGN_PAD_BYTES / data_rows).max(1));
    let mut out: Vec<String> = Vec::new();
    for (line, row) in lines.iter().zip(parsed.iter()) {
        match row {
            Some((before, after)) => {
                let mut s = pad_to(before, width);
                s.push(' ');
                s.push(ch);
                if !after.is_empty() {
                    s.push(' ');
                    s.push_str(after);
                }
                out.push(s);
            }
            None => out.push(line.to_string()),
        }
    }
    let mut result = out.join("\n");
    if final_newline {
        result.push('\n');
    }
    result
}

// ------------------------------------------------------------------
// Bracket depth / enclosing pair
// ------------------------------------------------------------------

/// Bracket structure report for a document. Brackets inside
/// string/comment tokens (per the lexical highlighter, same
/// masking as `bracket_match`) are ignored. A closer that
/// does not match the innermost opener is counted as
/// mismatched and ignored (recovery), so hostile text yields
/// the pairs that are unambiguous and nothing invented.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BracketReport {
    /// Matched (open, close) byte-offset pairs, in the order
    /// their closers were seen.
    pub pairs: Vec<(usize, usize)>,
    pub max_depth: usize,
    pub unmatched_open_count: usize,
    pub unmatched_close_count: usize,
    /// First [`MAX_UNMATCHED_OFFSETS`] unmatched opener
    /// offsets (count above stays exact).
    pub unmatched_open: Vec<usize>,
    pub unmatched_close: Vec<usize>,
    /// Byte offset of the first mismatched closer, if any.
    pub first_mismatch: Option<usize>,
}

impl BracketReport {
    pub fn is_balanced(&self) -> bool {
        self.unmatched_open_count == 0 && self.unmatched_close_count == 0
    }
}

/// Mask of bytes inside string/comment tokens.
fn string_comment_mask(text: &str, lang: Language) -> Vec<bool> {
    let mut masked = vec![false; text.len()];
    let mut line_start = 0usize;
    for line_spans in highlight(text, lang) {
        for span in line_spans {
            if matches!(span.kind, TokenKind::String | TokenKind::Comment) {
                let a = (line_start + span.start).min(text.len());
                let b = (line_start + span.end).min(text.len());
                masked[a..b].fill(true);
            }
        }
        line_start += text[line_start..]
            .find('\n')
            .map(|off| off + 1)
            .unwrap_or(text.len() - line_start);
    }
    masked
}

fn opener_for(close: char) -> Option<char> {
    match close {
        ')' => Some('('),
        ']' => Some('['),
        '}' => Some('{'),
        _ => None,
    }
}

/// Full bracket report for `text` under `lang` masking.
pub fn bracket_report(text: &str, lang: Language) -> BracketReport {
    let masked = string_comment_mask(text, lang);
    let mut report = BracketReport::default();
    let mut stack: Vec<(char, usize)> = Vec::new();
    for (i, c) in text.char_indices() {
        if masked.get(i).copied().unwrap_or(false) {
            continue;
        }
        match c {
            '(' | '[' | '{' => {
                stack.push((c, i));
                report.max_depth = report.max_depth.max(stack.len());
            }
            ')' | ']' | '}' => {
                let want = opener_for(c).unwrap();
                if let Some(&(open, at)) = stack.last() {
                    if open == want {
                        stack.pop();
                        report.pairs.push((at, i));
                        continue;
                    }
                }
                report.unmatched_close_count += 1;
                if report.first_mismatch.is_none() {
                    report.first_mismatch = Some(i);
                }
                if report.unmatched_close.len() < MAX_UNMATCHED_OFFSETS {
                    report.unmatched_close.push(i);
                }
            }
            _ => {}
        }
    }
    report.unmatched_open_count = stack.len();
    report.unmatched_open = stack
        .iter()
        .take(MAX_UNMATCHED_OFFSETS)
        .map(|&(_, at)| at)
        .collect();
    report
}

/// Bracket nesting depth immediately before byte `offset`
/// (clamped to a char boundary): how many matched-so-far
/// openers enclose that point. Mismatched closers are
/// ignored, matching [`bracket_report`] recovery.
pub fn bracket_depth_at(text: &str, offset: usize, lang: Language) -> usize {
    let mut end = offset.min(text.len());
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let masked = string_comment_mask(text, lang);
    let mut stack: Vec<char> = Vec::new();
    for (i, c) in text[..end].char_indices() {
        if masked.get(i).copied().unwrap_or(false) {
            continue;
        }
        match c {
            '(' | '[' | '{' => stack.push(c),
            ')' | ']' | '}' => {
                if stack.last() == opener_for(c).as_ref() {
                    stack.pop();
                }
            }
            _ => {}
        }
    }
    stack.len()
}

/// The innermost matched bracket pair enclosing byte
/// `offset` (clamped to a char boundary), as (open, close)
/// byte offsets. An offset exactly on an opener is enclosed
/// by that pair; an offset exactly on a closer is enclosed
/// by that pair too. `None` at top level or when the
/// enclosing brackets never match.
pub fn enclosing_bracket_pair(text: &str, offset: usize, lang: Language) -> Option<(usize, usize)> {
    let mut at = offset.min(text.len());
    while at > 0 && !text.is_char_boundary(at) {
        at -= 1;
    }
    let report = bracket_report(text, lang);
    report
        .pairs
        .iter()
        .filter(|&&(open, close)| open <= at && at <= close)
        // Innermost = smallest span.
        .min_by_key(|&&(open, close)| close - open)
        .copied()
}

// ------------------------------------------------------------------
// Find/replace preview (non-mutating)
// ------------------------------------------------------------------

/// One previewed replacement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplacePreviewEntry {
    /// Byte range of the match in the current text.
    pub range: (usize, usize),
    /// 0-based line of the match start.
    pub line: usize,
    /// Matched text (truncated at
    /// [`MAX_PREVIEW_TEXT_BYTES`] on a char boundary).
    pub matched: String,
    /// What replace-all would write here, capture groups
    /// already expanded (same truncation).
    pub replacement: String,
    /// True when `matched` or `replacement` was truncated
    /// for display; the real replacement is not truncated.
    pub text_truncated: bool,
    /// False when the replacement equals the matched text
    /// (replace-all would count it but change nothing).
    pub changed: bool,
}

/// Non-mutating preview of a replace-all: exactly what
/// `replace_all` / `replace_all_regex` would do, per match,
/// without touching the document, undo stack, or dirty flag.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReplacePreview {
    pub entries: Vec<ReplacePreviewEntry>,
    pub total_matches: usize,
    pub changed: usize,
    pub unchanged: usize,
    /// True when `entries` was capped and does not list
    /// every match (totals remain exact).
    pub entries_truncated: bool,
    /// Net byte-length change replace-all would cause.
    pub net_byte_delta: i64,
}

fn truncate_preview(s: &str) -> (String, bool) {
    if s.len() <= MAX_PREVIEW_TEXT_BYTES {
        return (s.to_string(), false);
    }
    let mut end = MAX_PREVIEW_TEXT_BYTES;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    (s[..end].to_string(), true)
}

/// Build a preview from exact totals plus at most
/// MAX_PREVIEW_ENTRIES materialised items. Callers must not
/// clone the replacement per match first: matches x
/// replacement length was an unbounded allocation for a
/// non-mutating preview.
fn build_preview(
    text: &str,
    total_matches: usize,
    changed: usize,
    net_byte_delta: i64,
    // (range, display-truncated replacement, replacement
    // was truncated, entry changed) — callers truncate
    // before storing (proof25).
    items: Vec<((usize, usize), String, bool, bool)>,
) -> ReplacePreview {
    let mut preview = ReplacePreview {
        total_matches,
        changed,
        unchanged: total_matches - changed,
        entries_truncated: total_matches > items.len(),
        net_byte_delta,
        ..Default::default()
    };
    // Matches arrive in document order; track the line
    // incrementally instead of rescanning per match.
    let mut line = 0usize;
    let mut scanned_to = 0usize;
    for (range, replacement, t2, changed) in items {
        let matched_full = &text[range.0..range.1];
        if range.0 >= scanned_to {
            line += text[scanned_to..range.0]
                .bytes()
                .filter(|&b| b == b'\n')
                .count();
            scanned_to = range.0;
        }
        let (matched, t1) = truncate_preview(matched_full);
        preview.entries.push(ReplacePreviewEntry {
            range,
            line,
            matched,
            replacement,
            text_truncated: t1 || t2,
            changed,
        });
    }
    preview
}

// ------------------------------------------------------------------
// Document wrappers
// ------------------------------------------------------------------

impl Document {
    /// Line span a Leap-3 line command acts on: selected
    /// lines, or the whole document when nothing is selected
    /// (same rule as `transforms.rs`).
    fn analysis_line_span(&self) -> (usize, usize) {
        let (first, last) = if self.has_selection() {
            self.command_line_span()
        } else {
            (0, self.line_count() - 1)
        };
        let last = if last > first && self.line_text(last).is_empty() && self.text.ends_with('\n') {
            last - 1
        } else {
            last
        };
        (first, last)
    }

    /// Statistics for the selection when there is one, else
    /// the whole document (status-bar / word-count dialog).
    pub fn statistics(&self) -> DocumentStats {
        if self.has_selection() {
            analyze_text(self.selected_text())
        } else {
            analyze_text(&self.text)
        }
    }

    /// Hygiene report for the document text (LF-normalised
    /// in memory, so line-ending counts describe the buffer;
    /// use [`hygiene_report`] on raw text for file bytes).
    pub fn hygiene(&self) -> HygieneReport {
        hygiene_report(&self.text)
    }

    /// Hard-wrap the selected lines (or whole document) to
    /// `width` columns. One undo step; false when nothing
    /// changes. See [`rewrap_text`] for what is preserved.
    pub fn rewrap(&mut self, width: usize) -> bool {
        let (first, last) = self.analysis_line_span();
        let (s, _) = self.line_range(first);
        let (_, e) = self.line_range(last);
        let wrapped = rewrap_text(&self.text[s..e], width);
        let lines: Vec<String> = wrapped.split('\n').map(|l| l.to_string()).collect();
        self.replace_lines(first, last, lines)
    }

    /// Align delimiter-separated columns in the selected
    /// lines (or whole document). One undo step; false when
    /// nothing changes. See [`align_columns_text`].
    pub fn align_columns(&mut self, delimiter: char) -> bool {
        let (first, last) = self.analysis_line_span();
        let (s, _) = self.line_range(first);
        let (_, e) = self.line_range(last);
        let aligned = align_columns_text(&self.text[s..e], delimiter);
        let lines: Vec<String> = aligned.split('\n').map(|l| l.to_string()).collect();
        self.replace_lines(first, last, lines)
    }

    /// Align the first `ch` (e.g. `=`) on each selected line
    /// (or whole document). One undo step; false when
    /// nothing changes. See [`align_on_text`].
    pub fn align_on(&mut self, ch: char) -> bool {
        let (first, last) = self.analysis_line_span();
        let (s, _) = self.line_range(first);
        let (_, e) = self.line_range(last);
        let aligned = align_on_text(&self.text[s..e], ch);
        let lines: Vec<String> = aligned.split('\n').map(|l| l.to_string()).collect();
        self.replace_lines(first, last, lines)
    }

    /// Bracket report for the whole document under its
    /// language's string/comment masking.
    pub fn bracket_report(&self) -> BracketReport {
        bracket_report(&self.text, self.language())
    }

    /// Nesting depth at the caret.
    pub fn bracket_depth_at_cursor(&self) -> usize {
        bracket_depth_at(&self.text, self.cursor, self.language())
    }

    /// Select the inside of the innermost bracket pair
    /// enclosing the caret. Pressing again with the inside
    /// already selected selects the pair including the
    /// brackets; again, the next enclosing pair's inside —
    /// the usual expand-selection ladder for brackets.
    /// False (selection untouched) when no pair encloses
    /// the caret.
    pub fn select_inside_brackets(&mut self) -> bool {
        let (sel_a, sel_b) = self.selection();
        let probe = if self.has_selection() {
            sel_a
        } else {
            self.cursor
        };
        // Candidate pairs enclosing the probe, innermost
        // first.
        let report = bracket_report(&self.text, self.language());
        let mut pairs: Vec<(usize, usize)> = report
            .pairs
            .into_iter()
            .filter(|&(open, close)| open <= probe && probe <= close)
            .collect();
        pairs.sort_by_key(|&(open, close)| close - open);
        if pairs.is_empty() {
            return false;
        }
        for &(open, close) in &pairs {
            // Brackets are ASCII, so +1 is a char boundary.
            let inner = (open + 1, close);
            if (sel_a, sel_b) == inner {
                // Already inside: expand to include brackets.
                self.anchor = open;
                self.cursor = close + 1;
                self.break_coalesce();
                return true;
            }
            if (sel_a, sel_b) == (open, close + 1) {
                // Already including: try the next pair out.
                continue;
            }
            // Only accept a pair whose inner/outer range is
            // not already strictly inside the selection
            // (expanding must never shrink).
            if sel_a <= inner.0 && inner.1 <= sel_b && self.has_selection() {
                continue;
            }
            self.anchor = inner.0;
            self.cursor = inner.1;
            self.break_coalesce();
            return true;
        }
        false
    }

    /// Preview a plain replace-all without mutating.
    pub fn preview_replace_all(
        &self,
        query: &str,
        replacement: &str,
        case_sensitive: bool,
        whole_word: bool,
    ) -> ReplacePreview {
        // Stream matches: totals are arithmetic, and the
        // replacement is cloned only for stored entries.
        let mut total = 0usize;
        let mut changed = 0usize;
        let mut net: i64 = 0;
        let mut items: Vec<((usize, usize), String, bool, bool)> = Vec::new();
        // Truncate once, before storing per entry (proof25:
        // 500 stored entries cloned the full replacement).
        let (display_replacement, replacement_truncated) = truncate_preview(replacement);
        self.scan_matches(query, case_sensitive, whole_word, &mut |(s, e)| {
            total += 1;
            let entry_changed = &self.text[s..e] != replacement;
            if entry_changed {
                changed += 1;
            }
            net = net.saturating_add(replacement.len() as i64 - (e - s) as i64);
            if items.len() < MAX_PREVIEW_ENTRIES {
                items.push((
                    (s, e),
                    display_replacement.clone(),
                    replacement_truncated,
                    entry_changed,
                ));
            }
        });
        build_preview(&self.text, total, changed, net, items)
    }

    /// Preview a regex replace-all without mutating, with
    /// capture-group expansion shown per match. Errors
    /// exactly where `replace_all_regex` would (bad pattern,
    /// match/expansion caps), before changing anything —
    /// which is nothing, since this never mutates.
    pub fn preview_replace_all_regex(
        &self,
        pattern: &str,
        replacement: &str,
        case_sensitive: bool,
    ) -> Result<ReplacePreview, String> {
        let matches = self.regex_matches(pattern, case_sensitive)?;
        let re = Self::compile_find_regex(pattern, case_sensitive)?;
        let chars: Vec<char> = self.text.chars().collect();
        let mut items = Vec::new();
        let mut total = 0usize;
        let mut changed = 0usize;
        let mut net: i64 = 0;
        for (range, m) in &matches {
            let expanded = self.expand_replacement(replacement, *range, m, &re, &chars)?;
            total += expanded.len();
            if total > 16 * 1_048_576 {
                return Err("replacement expansion over 16 MiB in total".into());
            }
            let entry_changed = self.text[range.0..range.1] != expanded;
            if entry_changed {
                changed += 1;
            }
            net = net.saturating_add(expanded.len() as i64 - (range.1 - range.0) as i64);
            if items.len() < MAX_PREVIEW_ENTRIES {
                let (display, truncated) = truncate_preview(&expanded);
                items.push((*range, display, truncated, entry_changed));
            }
        }
        Ok(build_preview(
            &self.text,
            matches.len(),
            changed,
            net,
            items,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn doc(text: &str) -> Document {
        Document::from_path(PathBuf::from("notes.txt"), text.to_string())
    }

    // ---- syllables / sentences / stats ----

    #[test]
    fn syllable_heuristic_common_words() {
        assert_eq!(count_syllables("cat"), 1);
        assert_eq!(count_syllables("make"), 1);
        assert_eq!(count_syllables("table"), 2);
        assert_eq!(count_syllables("agree"), 2);
        assert_eq!(count_syllables("walked"), 1);
        assert_eq!(count_syllables("wanted"), 2);
        assert_eq!(count_syllables("horses"), 2);
        assert_eq!(count_syllables("makes"), 1);
        assert_eq!(count_syllables("beautiful"), 3);
        assert_eq!(count_syllables("editor"), 3);
        assert_eq!(count_syllables("42"), 1, "number token");
        assert_eq!(count_syllables(""), 1);
        assert_eq!(count_syllables("🦀🦀"), 1, "no letters, no panic");
        assert_eq!(count_syllables("queue"), 1);
    }

    #[test]
    fn sentence_splitting_abbreviations_and_decimals() {
        let counts = sentence_word_counts(
            "Dr. Smith paid 3.14 dollars. Was that fair? Yes! \
             J. R. R. Tolkien wrote books... Many books.",
        );
        assert_eq!(counts.len(), 5, "{counts:?}");
        assert_eq!(sentence_word_counts("no terminator here"), vec![3]);
        assert_eq!(sentence_word_counts(""), Vec::<usize>::new());
        assert_eq!(sentence_word_counts("...?!"), Vec::<usize>::new());
        // Filename dot is not a sentence break.
        assert_eq!(sentence_word_counts("open file.txt now please").len(), 1);
        // e.g. does not split.
        assert_eq!(
            sentence_word_counts("Use a tool, e.g. a hammer. Then rest.").len(),
            2
        );
    }

    #[test]
    fn stats_counts_and_scores() {
        let s = analyze_text("The cat sat. The dog ran fast!\n\nA new paragraph here.");
        assert_eq!(s.words, 11);
        assert_eq!(s.sentences, 3);
        assert_eq!(s.paragraphs, 2);
        assert_eq!(s.lines, 3);
        assert_eq!(s.blank_lines, 1);
        assert_eq!(s.longest_sentence_words, 4);
        assert!(s.flesch_reading_ease.unwrap() > 90.0, "easy text");
        assert!(s.flesch_kincaid_grade.unwrap() < 3.0);
        assert!(s.reading_time_secs > 0.0);
        assert!(s.lexical_diversity > 0.8 && s.lexical_diversity <= 1.0);
    }

    #[test]
    fn stats_empty_and_punctuation_only() {
        let s = analyze_text("");
        assert_eq!(s.words, 0);
        assert_eq!(s.lines, 0);
        assert_eq!(s.flesch_reading_ease, None);
        let s = analyze_text("-- * ...\n");
        assert_eq!(s.words, 0, "punctuation tokens are not words");
        assert_eq!(s.flesch_kincaid_grade, None);
        assert_eq!(s.lines, 1);
    }

    #[test]
    fn stats_harder_text_scores_lower() {
        let easy = analyze_text(
            "The cat sat on the mat. The dog ran in the sun. \
             We like to play all day. It is fun to run and jump.",
        );
        let hard = analyze_text(
            "The institutionalisation of interdisciplinary \
             methodological frameworks necessitates comprehensive \
             re-evaluation of epistemological assumptions. \
             Consequently, operationalisation becomes extraordinarily \
             complicated notwithstanding considerable documentation.",
        );
        assert!(hard.flesch_reading_ease.unwrap() < easy.flesch_reading_ease.unwrap());
        assert!(hard.complex_words > easy.complex_words);
        assert!(hard.gunning_fog.unwrap() > easy.gunning_fog.unwrap());
        assert!(hard.smog_grade.is_some());
        assert!(hard.coleman_liau.is_some());
        assert!(hard.automated_readability_index.is_some());
    }

    #[test]
    fn stats_multibyte_and_hostile() {
        let s = analyze_text("héllo wörld 🦀\u{202e}evil\u{0} text");
        assert_eq!(s.words, 4);
        assert!(s.chars > s.words);
        assert_eq!(s.longest_word.chars().count(), 5);
        // Huge single word: longest_word is capped.
        let s = analyze_text(&"a".repeat(10_000));
        assert_eq!(s.words, 1);
        assert_eq!(s.longest_word.chars().count(), 64);
    }

    #[test]
    fn document_statistics_selection_vs_whole() {
        let mut d = doc("one two three four");
        assert_eq!(d.statistics().words, 4);
        d.anchor = 0;
        d.cursor = 7; // "one two"
        assert_eq!(d.statistics().words, 2);
    }

    // ---- hygiene / line endings ----

    #[test]
    fn hygiene_report_mixed_endings() {
        let r = hygiene_report("a\r\nb\nc\rd\r\n");
        assert_eq!((r.crlf, r.lf, r.cr), (2, 1, 1));
        assert_eq!(r.dominant, LineEnding::Mixed);
        assert_eq!(r.majority, LineEnding::CrLf);
        assert!(r.final_newline);
        assert_eq!(r.lines, 4);
    }

    #[test]
    fn hygiene_report_whitespace_and_damage() {
        let r = hygiene_report("\tindented\n  spaced\n \tmixed\ntrailing  \n\nlast");
        assert_eq!(r.tab_indented_lines, 1);
        assert_eq!(r.space_indented_lines, 1);
        assert_eq!(r.mixed_indent_lines, 1);
        assert_eq!(r.trailing_whitespace_lines, 1);
        assert_eq!(r.blank_lines, 1);
        assert!(!r.final_newline);
        let r = hygiene_report("bad\u{fffd} \u{1} café");
        assert_eq!(r.replacement_chars, 1);
        assert_eq!(r.control_chars, 1);
        assert_eq!(r.non_ascii_chars, 2);
        let r = hygiene_report("");
        assert_eq!(r.lines, 0);
        assert_eq!(r.dominant, LineEnding::Lf);
    }

    #[test]
    fn hygiene_longest_line() {
        let r = hygiene_report("short\na much longer line\nmid");
        assert_eq!(r.longest_line_index, 1);
        assert_eq!(r.longest_line_chars, 18);
    }

    #[test]
    fn convert_line_endings_counts_changes() {
        let (out, changed) = convert_line_endings("a\r\nb\nc\rd", LineEnding::Lf);
        assert_eq!(out, "a\nb\nc\nd");
        assert_eq!(changed, 2);
        let (out, changed) = convert_line_endings("a\nb\n", LineEnding::CrLf);
        assert_eq!(out, "a\r\nb\r\n");
        assert_eq!(changed, 2);
        // Already correct: honest zero.
        let (out, changed) = convert_line_endings("a\r\nb\r\n", LineEnding::CrLf);
        assert_eq!(out, "a\r\nb\r\n");
        assert_eq!(changed, 0);
        // Multibyte chars survive untouched.
        let (out, _) = convert_line_endings("🦀\né", LineEnding::Cr);
        assert_eq!(out, "🦀\ré");
        let (out, changed) = convert_line_endings("", LineEnding::CrLf);
        assert_eq!(out, "");
        assert_eq!(changed, 0);
    }

    // ---- rewrap ----

    #[test]
    fn rewrap_joins_and_wraps_paragraph() {
        let out = rewrap_text(
            "the quick brown fox\njumps over the lazy\ndog near the river bank",
            20,
        );
        for line in out.lines() {
            assert!(line.chars().count() <= 20, "{line:?}");
        }
        assert_eq!(
            out.split_whitespace().collect::<Vec<_>>(),
            "the quick brown fox jumps over the lazy dog near the river bank"
                .split_whitespace()
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn rewrap_preserves_paragraphs_indent_and_final_newline() {
        let out = rewrap_text(
            "  first paragraph has quite a lot of words in it yes\n\nsecond one also has many many words to wrap around\n",
            24,
        );
        assert!(out.ends_with('\n'));
        assert!(out.contains("\n\n"), "blank line kept: {out:?}");
        assert!(out.starts_with("  first"), "indent kept: {out:?}");
        let out2 = rewrap_text("no final newline but plenty of words here ok", 16);
        assert!(!out2.ends_with('\n'));
    }

    #[test]
    fn rewrap_list_hanging_indent() {
        let out = rewrap_text(
            "- first item with enough words to wrap onto another line\n- second item also has plenty of words to wrap here",
            30,
        );
        let lines: Vec<&str> = out.lines().collect();
        assert!(lines[0].starts_with("- first"));
        assert!(
            lines.iter().filter(|l| l.starts_with("- ")).count() == 2,
            "{out:?}"
        );
        // Continuation lines hang under the item text.
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("  ") && !l.starts_with("- ")),
            "{out:?}"
        );
        let out = rewrap_text("1. numbered item with quite a few words in it", 24);
        assert!(out.starts_with("1. numbered"), "{out:?}");
        assert!(out.lines().nth(1).unwrap().starts_with("   "), "{out:?}");
        // "-5 degrees" is not a list item.
        let out = rewrap_text("-5 degrees and falling fast today now", 16);
        assert!(
            !out.lines().nth(1).unwrap_or("").starts_with("  "),
            "{out:?}"
        );
    }

    #[test]
    fn rewrap_quote_prefix_kept() {
        let out = rewrap_text(
            "> quoted text that is long enough to wrap over lines\n> more quote here",
            28,
        );
        assert!(out.lines().all(|l| l.starts_with("> ")), "{out:?}");
    }

    #[test]
    fn rewrap_skips_fences_and_tables() {
        let src = "before words words words words words\n```\ncode  with   spaces kept exactly as is here\n```\n| a | b |\n|---|---|\nafter words words words words words";
        let out = rewrap_text(src, 20);
        assert!(out.contains("code  with   spaces kept exactly as is here"));
        assert!(out.contains("| a | b |"));
        assert!(out.contains("|---|---|"));
    }

    #[test]
    fn rewrap_long_word_and_tiny_width() {
        let out = rewrap_text("a supercalifragilisticexpialidocious word", 10);
        assert!(out.contains("supercalifragilisticexpialidocious"));
        // Width clamps to 8, never panics or loops.
        let out = rewrap_text("one two three four five", 0);
        assert!(!out.is_empty());
        assert_eq!(rewrap_text("", 40), "");
        let out = rewrap_text("héllo wörld 🦀🦀🦀 more words here", 12);
        assert!(out.contains('🦀'));
    }

    #[test]
    fn document_rewrap_one_undo_and_noop() {
        let mut d = doc("the quick brown fox jumps over the lazy dog again");
        assert!(d.rewrap(20));
        assert!(d.dirty);
        assert!(d.undo());
        assert_eq!(d.text, "the quick brown fox jumps over the lazy dog again");
        // Already wrapped: no-op, no dirty.
        let mut d = doc("short line");
        assert!(!d.rewrap(80));
        assert!(!d.dirty);
    }

    // ---- alignment ----

    #[test]
    fn align_columns_pads_to_widest() {
        let out = align_columns_text("a,bb,ccc\nlonger,x,y", ',');
        assert_eq!(out, "a     , bb, ccc\nlonger, x , y");
    }

    #[test]
    fn align_columns_markdown_table() {
        let src = "| name | age |\n|:---|---:|\n| bo | 7 |\n| alexander | 42 |";
        let out = align_columns_text(src, '|');
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines[0], "| name      | age |");
        assert!(lines[1].starts_with("| :--"), "{}", lines[1]);
        assert!(lines[1].ends_with(": |"), "{}", lines[1]);
        assert_eq!(lines[2], "| bo        | 7   |");
        assert_eq!(lines[3], "| alexander | 42  |");
        // Idempotent.
        assert_eq!(align_columns_text(&out, '|'), out);
    }

    #[test]
    fn align_columns_prose_and_blank_lines_untouched() {
        let src = "intro line\n\na,1\nlongername,2\n\noutro";
        let out = align_columns_text(src, ',');
        assert!(out.starts_with("intro line\n\n"));
        assert!(out.ends_with("\n\noutro"));
        assert!(out.contains("a         , 1"));
        // Whitespace delimiter is a no-op.
        assert_eq!(align_columns_text("a b\ncc d", ' '), "a b\ncc d");
        assert_eq!(align_columns_text("", ','), "");
    }

    #[test]
    fn align_columns_ragged_rows_and_multibyte() {
        let out = align_columns_text("héllo,1,extra\nx,22", ',');
        assert!(out.lines().next().unwrap().starts_with("héllo, 1 , extra"));
        assert!(out.lines().nth(1).unwrap().starts_with("x    , 22"));
    }

    #[test]
    fn align_on_equals() {
        let out = align_on_text("x = 1\nlonger_name=2\nno equals here\n# comment", '=');
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines[0], "x           = 1");
        assert_eq!(lines[1], "longer_name = 2");
        assert_eq!(lines[2], "no equals here");
        assert_eq!(lines[3], "# comment");
        // Idempotent.
        assert_eq!(align_on_text(&out, '='), out);
    }

    #[test]
    fn align_on_edge_cases() {
        // Leading char is not aligned; whitespace char no-op.
        assert_eq!(align_on_text("= value\nx = 1", '='), "= value\nx = 1");
        assert_eq!(align_on_text("a b", ' '), "a b");
        assert_eq!(align_on_text("", '='), "");
        // Only first occurrence aligns.
        let out = align_on_text("a = b = c\nlonger = d", '=');
        assert!(out.contains("b = c"), "{out:?}");
    }

    #[test]
    fn document_align_selection_and_noop() {
        let mut d = doc("a,1\nlonger,2");
        assert!(d.align_columns(','));
        assert!(d.text.contains("a     , 1"));
        assert!(d.undo());
        assert_eq!(d.text, "a,1\nlonger,2");
        let mut d = doc("plain text only");
        assert!(!d.align_columns(','));
        assert!(!d.dirty);
        let mut d = doc("x = 1\nlonger = 2");
        assert!(d.align_on('='));
        assert!(d.text.starts_with("x      = 1"), "{}", d.text);
    }

    // ---- brackets ----

    #[test]
    fn bracket_report_balanced_and_depth() {
        let r = bracket_report("fn f() { let x = [1, (2)]; }", Language::Rust);
        assert!(r.is_balanced());
        assert_eq!(r.pairs.len(), 4);
        assert_eq!(r.max_depth, 3);
    }

    #[test]
    fn bracket_report_ignores_strings_and_comments() {
        let r = bracket_report("let s = \"}\"; // (((\nlet x = (1);", Language::Rust);
        assert!(r.is_balanced(), "{r:?}");
        assert_eq!(r.pairs.len(), 1);
    }

    #[test]
    fn bracket_report_unmatched_and_mismatch() {
        let r = bracket_report("a(b[c)d]e)", Language::Plain);
        assert!(!r.is_balanced());
        assert!(r.unmatched_close_count >= 1);
        assert!(r.first_mismatch.is_some());
        let r = bracket_report("(((", Language::Plain);
        assert_eq!(r.unmatched_open_count, 3);
        assert_eq!(r.max_depth, 3);
        let r = bracket_report("", Language::Plain);
        assert!(r.is_balanced());
        assert_eq!(r.max_depth, 0);
    }

    #[test]
    fn bracket_depth_and_enclosing() {
        let text = "a(b[c]d)e";
        assert_eq!(bracket_depth_at(text, 0, Language::Plain), 0);
        assert_eq!(bracket_depth_at(text, 2, Language::Plain), 1);
        assert_eq!(bracket_depth_at(text, 4, Language::Plain), 2);
        assert_eq!(bracket_depth_at(text, 9, Language::Plain), 0);
        // Non-boundary / out-of-range offsets clamp.
        assert_eq!(bracket_depth_at("🦀(x)", 1, Language::Plain), 0);
        assert_eq!(bracket_depth_at(text, usize::MAX, Language::Plain), 0);
        assert_eq!(
            enclosing_bracket_pair(text, 4, Language::Plain),
            Some((3, 5))
        );
        assert_eq!(
            enclosing_bracket_pair(text, 2, Language::Plain),
            Some((1, 7))
        );
        assert_eq!(enclosing_bracket_pair(text, 0, Language::Plain), None);
        assert_eq!(
            enclosing_bracket_pair("((x)", 2, Language::Plain),
            Some((1, 3))
        );
    }

    #[test]
    fn select_inside_brackets_ladder() {
        let mut d = doc("a(b[c]d)e");
        d.cursor = 4;
        d.anchor = 4;
        assert!(d.select_inside_brackets());
        assert_eq!(d.selected_text(), "c");
        assert!(d.select_inside_brackets());
        assert_eq!(d.selected_text(), "[c]");
        assert!(d.select_inside_brackets());
        assert_eq!(d.selected_text(), "b[c]d");
        assert!(d.select_inside_brackets());
        assert_eq!(d.selected_text(), "(b[c]d)");
        // Top level: false, selection untouched.
        let mut d = doc("plain");
        d.cursor = 2;
        d.anchor = 2;
        assert!(!d.select_inside_brackets());
        assert_eq!(d.cursor, 2);
    }

    // ---- replace preview ----

    #[test]
    fn preview_plain_replace_counts_and_lines() {
        let d = doc("cat dog cat\nbird cat");
        let p = d.preview_replace_all("cat", "fox", true, true);
        assert_eq!(p.total_matches, 3);
        assert_eq!(p.changed, 3);
        assert_eq!(p.unchanged, 0);
        assert_eq!(p.entries.len(), 3);
        assert_eq!(p.entries[2].line, 1);
        assert_eq!(p.entries[0].matched, "cat");
        assert_eq!(p.entries[0].replacement, "fox");
        assert_eq!(p.net_byte_delta, 0);
        // Non-mutating.
        assert_eq!(d.text, "cat dog cat\nbird cat");
        assert!(!d.dirty);
    }

    #[test]
    fn preview_identical_replacement_is_unchanged() {
        let d = doc("same same");
        let p = d.preview_replace_all("same", "same", true, false);
        assert_eq!(p.total_matches, 2);
        assert_eq!(p.changed, 0);
        assert_eq!(p.unchanged, 2);
        assert!(!p.entries[0].changed);
        let p = d.preview_replace_all("absent", "x", true, false);
        assert_eq!(p.total_matches, 0);
        assert!(p.entries.is_empty());
    }

    #[test]
    fn preview_regex_capture_expansion() {
        let d = doc("2026-12-18 and 2025-01-02");
        let p = d
            .preview_replace_all_regex(r"(\d{4})-(\d{2})-(\d{2})", "$3/$2/$1", true)
            .unwrap();
        assert_eq!(p.total_matches, 2);
        assert_eq!(p.entries[0].replacement, "18/12/2026");
        assert_eq!(p.entries[1].replacement, "02/01/2025");
        // Matches what replace_all_regex would actually do.
        let mut d2 = doc("2026-12-18 and 2025-01-02");
        assert_eq!(
            d2.replace_all_regex(r"(\d{4})-(\d{2})-(\d{2})", "$3/$2/$1", true)
                .unwrap(),
            2
        );
        assert_eq!(d2.text, "18/12/2026 and 02/01/2025");
        // Bad pattern errors, document untouched.
        assert!(d.preview_replace_all_regex("(", "x", true).is_err());
        assert!(!d.dirty);
    }

    #[test]
    fn preview_caps_entries_but_totals_exact() {
        let text = "x ".repeat(MAX_PREVIEW_ENTRIES + 50);
        let d = doc(&text);
        let p = d.preview_replace_all("x", "yy", true, false);
        assert_eq!(p.total_matches, MAX_PREVIEW_ENTRIES + 50);
        assert_eq!(p.entries.len(), MAX_PREVIEW_ENTRIES);
        assert!(p.entries_truncated);
        assert_eq!(p.net_byte_delta, (MAX_PREVIEW_ENTRIES + 50) as i64);
    }

    #[test]
    fn preview_truncates_long_text_on_boundary() {
        let long = "é".repeat(2_000);
        let d = doc(&long);
        let p = d.preview_replace_all(&long, "x", true, false);
        assert_eq!(p.total_matches, 1);
        assert!(p.entries[0].text_truncated);
        assert!(p.entries[0].matched.len() <= MAX_PREVIEW_TEXT_BYTES);
        assert!(p.entries[0]
            .matched
            .is_char_boundary(p.entries[0].matched.len()));
    }

    #[test]
    fn hostile_inputs_do_not_panic() {
        for text in [
            "\u{0}\u{1}(((\u{fffd}",
            "🦀🦀🦀 ((( ]]] {{{",
            "\r\n\r\n\ta,b\rx=y",
            &"(".repeat(5_000),
            &")".repeat(5_000),
            &"word ".repeat(5_000),
        ] {
            let _ = analyze_text(text);
            let _ = hygiene_report(text);
            let _ = rewrap_text(text, 20);
            let _ = align_columns_text(text, ',');
            let _ = align_on_text(text, '=');
            let r = bracket_report(text, Language::Rust);
            assert!(r.unmatched_open.len() <= MAX_UNMATCHED_OFFSETS);
            let _ = convert_line_endings(text, LineEnding::CrLf);
        }
    }

    #[test]
    fn proof6_align_preview_and_sentence_amplification_bounded() {
        // One wide cell padded every other row to its width.
        let text = format!("{},a\n{}", "x".repeat(100_000), "y,a\n".repeat(2_000));
        let out = align_columns_text(&text, ',');
        assert!(out.len() < 20 * 1024 * 1024, "aligned {} bytes", out.len());
        let text = format!("{} = 1\n{}", "x".repeat(100_000), "y = 2\n".repeat(2_000));
        let out = align_on_text(&text, '=');
        assert!(out.len() < 20 * 1024 * 1024, "aligned {} bytes", out.len());
        // Preview cloned the replacement per match before
        // the entry cap: 100k matches x 100 KB replacement.
        let d = doc(&"a".repeat(100_000));
        let preview = d.preview_replace_all("a", &"x".repeat(100_000), true, false);
        assert_eq!(preview.total_matches, 100_000);
        assert_eq!(preview.changed, 100_000);
        assert_eq!(preview.entries.len(), MAX_PREVIEW_ENTRIES);
        assert!(preview.entries_truncated);
        assert_eq!(preview.net_byte_delta, 100_000i64 * (100_000 - 1));
        // Abbreviation check rescanned to text start per dot.
        let stats = analyze_text(&"a.".repeat(200_000));
        assert_eq!(stats.sentences, 1);
    }
    #[test]
    fn proof8_rewrap_prefix_amplification_bounded() {
        // First-line indent copied onto every wrapped line:
        // ~120KB in, ~1GB out at width 8.
        let text = format!("{}a\n{}", " ".repeat(100_000), "a\n".repeat(10_000));
        let out = rewrap_text(&text, 8);
        assert!(
            out.len() < 4_000_000,
            "rewrap prefix amplification: {} bytes",
            out.len()
        );
        // Ordinary indented paragraphs still keep their indent.
        let out = rewrap_text("    hello brave new world of ours", 12);
        assert!(out.lines().all(|l| l.starts_with("    ")), "{out:?}");
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_longest_word_compares_true_length() {
        let stats = analyze_text(&format!("{} {}", "a".repeat(100), "b".repeat(65)));
        assert_eq!(stats.longest_word, "a".repeat(64));
    }
}
