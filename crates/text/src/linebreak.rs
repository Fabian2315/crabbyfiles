//! Line breaking: greedy word wrap with hyphenation fallback.
//!
//! Measurement is injected (`Fn(&str) -> f32`) so this works with any font
//! metrics. Explicit newlines are honored; runs of spaces collapse at line
//! starts. Words longer than a line are split at hyphenation points when
//! possible, else hard-split at grapheme boundaries.

use crate::segment::grapheme_boundaries;

fn is_vowel(c: char) -> bool {
    matches!(
        c.to_lowercase().next().unwrap_or(c),
        'a' | 'e'
            | 'i'
            | 'o'
            | 'u'
            | 'y'
            | 'à'
            | 'á'
            | 'â'
            | 'ä'
            | 'è'
            | 'é'
            | 'ê'
            | 'ë'
            | 'ì'
            | 'í'
            | 'î'
            | 'ï'
            | 'ò'
            | 'ó'
            | 'ô'
            | 'ö'
            | 'ù'
            | 'ú'
            | 'û'
            | 'ü'
    )
}

/// Candidate hyphenation points (byte indices) inside a word, using a
/// simple syllable heuristic: break before a consonant that follows a
/// vowel (V-CV), keeping at least 2 chars on each side, and never inside
/// common digraphs (ch, sh, th, ph, ck, ng, qu).
pub fn hyphenation_points(word: &str) -> Vec<usize> {
    let chars: Vec<(usize, char)> = word.char_indices().collect();
    let mut points = Vec::new();
    if chars.len() < 5 {
        return points;
    }
    let digraph = |a: char, b: char| {
        matches!(
            (
                a.to_lowercase().next().unwrap_or(a),
                b.to_lowercase().next().unwrap_or(b)
            ),
            ('c', 'h')
                | ('s', 'h')
                | ('t', 'h')
                | ('p', 'h')
                | ('c', 'k')
                | ('n', 'g')
                | ('q', 'u')
        )
    };
    for i in 2..chars.len() - 2 {
        let (byte, c) = chars[i];
        let prev = chars[i - 1].1;
        let next = chars[i + 1].1;
        // V-CV pattern: prev is vowel, c consonant, next vowel.
        if is_vowel(prev)
            && c.is_alphabetic()
            && !is_vowel(c)
            && is_vowel(next)
            && !digraph(c, next)
        {
            points.push(byte);
        }
    }
    points
}

/// Split `text` into lines fitting `max_width` under `measure`.
/// Returns lines without trailing spaces; empty input yields one empty line.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WrapOptions {
    /// Allow hyphenation splits of over-long words.
    pub hyphenate: bool,
    /// Break between CJK ideographs/kana/hangul (no spaces needed).
    pub break_cjk: bool,
}
impl Default for WrapOptions {
    fn default() -> Self {
        WrapOptions {
            hyphenate: true,
            break_cjk: true,
        }
    }
}

pub fn break_lines<F: Fn(&str) -> f32>(text: &str, max_width: f32, measure: F) -> Vec<String> {
    break_lines_with(text, max_width, WrapOptions::default(), measure)
}

pub fn break_lines_with<F: Fn(&str) -> f32>(
    text: &str,
    max_width: f32,
    options: WrapOptions,
    measure: F,
) -> Vec<String> {
    // Hostile widths/measures must terminate deterministically:
    // NaN or non-positive width puts each token on its own line
    // (hard-split by grapheme), NaN measure counts as infinite.
    let max_width = if max_width.is_finite() && max_width > 0.0 {
        max_width
    } else if max_width == f32::INFINITY {
        f32::INFINITY
    } else {
        0.0
    };
    let measure = |s: &str| {
        let w = measure(s);
        if w.is_nan() {
            f32::INFINITY
        } else {
            w.max(0.0)
        }
    };
    let mut lines = Vec::new();
    for paragraph in split_paragraphs(text) {
        break_paragraph(paragraph, max_width, options, &measure, &mut lines);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

/// Split on hard line/paragraph separators: LF, CR, CRLF (one
/// break), VT, FF, NEL, U+2028, U+2029.
fn split_paragraphs(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut chars = text.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if matches!(
            c,
            '\n' | '\r' | '\u{000B}' | '\u{000C}' | '\u{0085}' | '\u{2028}' | '\u{2029}'
        ) {
            out.push(&text[start..i]);
            let mut end = i + c.len_utf8();
            if c == '\r' {
                if let Some(&(j, '\n')) = chars.peek() {
                    chars.next();
                    end = j + 1;
                }
            }
            start = end;
        }
    }
    out.push(&text[start..]);
    out
}

/// Breakable tokens: split on ordinary whitespace (NOT no-break
/// space U+00A0 / narrow NBSP / word joiner contexts), at soft
/// hyphens and zero-width spaces, and between CJK characters.
/// Soft hyphens are kept in the token and rendered only when the
/// break is taken there (handled in push_oversized/split).
fn tokenize(paragraph: &str, break_cjk: bool) -> Vec<(String, bool)> {
    fn is_cjk(c: char) -> bool {
        matches!(c as u32, 0x2E80..=0x9FFF | 0xA960..=0xA97F | 0xAC00..=0xD7A3
            | 0xF900..=0xFAFF | 0xFE30..=0xFE6F | 0xFF00..=0xFF60 | 0x20000..=0x2FA1F)
    }
    // (token, space_before): whitespace-separated tokens rejoin
    // with a space; ZWSP/soft-hyphen/CJK breaks rejoin directly.
    let mut tokens: Vec<(String, bool)> = Vec::new();
    let mut cur = String::new();
    let mut space_before = false;
    let mut chars = paragraph.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{200B}' {
            if !cur.is_empty() {
                tokens.push((std::mem::take(&mut cur), space_before));
            }
            space_before = false;
            continue;
        }
        if c.is_whitespace() && c != '\u{00A0}' && c != '\u{202F}' && c != '\u{2007}' {
            if !cur.is_empty() {
                tokens.push((std::mem::take(&mut cur), space_before));
            }
            space_before = true;
            continue;
        }
        cur.push(c);
        if c == '\u{00AD}' {
            tokens.push((std::mem::take(&mut cur), space_before));
            space_before = false;
            continue;
        }
        if break_cjk && is_cjk(c) {
            if let Some(&next) = chars.peek() {
                // Kinsoku: never break before closing punctuation /
                // small kana / prolonged-sound mark, nor after an
                // opening bracket.
                let no_break_before = matches!(
                    next,
                    '\u{3001}'
                        | '\u{3002}'
                        | '\u{FF0C}'
                        | '\u{FF0E}'
                        | '\u{FF1A}'
                        | '\u{FF1B}'
                        | '\u{FF3D}'
                        | '\u{FF5D}'
                        | '\u{30FB}'
                        | '\u{FF65}'
                        | '\u{3005}'
                        | '\u{3031}'
                        | '\u{3032}'
                        | '\u{3033}'
                        | '\u{3034}'
                        | '\u{3035}'
                        | '\u{309D}'
                        | '\u{309E}'
                        | '\u{FF70}'
                        | '\u{3015}'
                        | '\u{3017}'
                        | '\u{3019}'
                        | '\u{301B}'
                        | '\u{3009}'
                        | '\u{300B}'
                        | '\u{FF01}'
                        | '\u{FF1F}'
                        | '\u{FF09}'
                        | '\u{3011}'
                        | '\u{300D}'
                        | '\u{300F}'
                        | '\u{30FC}'
                        | '\u{30A1}'
                        | '\u{30A3}'
                        | '\u{30A5}'
                        | '\u{30A7}'
                        | '\u{30A9}'
                        | '\u{30E3}'
                        | '\u{30E5}'
                        | '\u{30E7}'
                        | '\u{30C3}'
                        | '\u{3041}'
                        | '\u{3043}'
                        | '\u{3045}'
                        | '\u{3047}'
                        | '\u{3049}'
                        | '\u{3083}'
                        | '\u{3085}'
                        | '\u{3087}'
                        | '\u{3063}'
                );
                let no_break_after = matches!(
                    c,
                    '\u{FF08}'
                        | '\u{3010}'
                        | '\u{300C}'
                        | '\u{300E}'
                        | '\u{FF3B}'
                        | '\u{FF5B}'
                        | '\u{3014}'
                        | '\u{3016}'
                        | '\u{3018}'
                        | '\u{301A}'
                        | '\u{3008}'
                        | '\u{300A}'
                );
                if is_cjk(next) && !no_break_before && !no_break_after {
                    tokens.push((std::mem::take(&mut cur), space_before));
                    space_before = false;
                }
            }
        }
    }
    if !cur.is_empty() {
        tokens.push((cur, space_before));
    }
    tokens
}

fn break_paragraph<F: Fn(&str) -> f32>(
    paragraph: &str,
    max_width: f32,
    options: WrapOptions,
    measure: &F,
    lines: &mut Vec<String>,
) {
    let words = tokenize(paragraph, options.break_cjk);
    if words.is_empty() {
        lines.push(String::new());
        return;
    }
    let mut current = String::new();
    // The current line ends at a soft-hyphen break opportunity: if
    // the next token does not fit, the break is taken there and a
    // hyphen is rendered.
    let mut current_soft_hyphen = false;
    for (word, space_before) in &words {
        let word = word.as_str();
        let soft_hyphen = word.ends_with('\u{00AD}');
        let display_word = word.trim_end_matches('\u{00AD}');
        let separator = if current.is_empty() {
            ""
        } else if *space_before {
            " "
        } else {
            ""
        };
        let candidate = format!("{current}{separator}{display_word}");
        if measure(&candidate) <= max_width {
            current = candidate;
            current_soft_hyphen = soft_hyphen;
            continue;
        }
        // Word doesn't fit on the current line.
        if !current.is_empty() {
            if current_soft_hyphen && separator.is_empty() {
                // Take the soft-hyphen break.
                lines.push(format!("{current}-"));
                current =
                    push_oversized(display_word.to_string(), max_width, options, measure, lines);
                current_soft_hyphen = soft_hyphen;
                continue;
            }
            // Try hyphenating it into the remaining space first.
            if options.hyphenate {
                if let Some((head, tail)) =
                    split_word_to_fit(display_word, &current, separator, max_width, measure)
                {
                    lines.push(format!("{current}{separator}{head}-"));
                    current = push_oversized(tail, max_width, options, measure, lines);
                    current_soft_hyphen = soft_hyphen;
                    continue;
                }
            }
            lines.push(std::mem::take(&mut current));
        }
        // Fresh line: word alone may still overflow.
        current = push_oversized(display_word.to_string(), max_width, options, measure, lines);
        current_soft_hyphen = soft_hyphen;
    }
    if !current.is_empty() || lines.is_empty() {
        lines.push(current);
    }
}

/// While `word` alone exceeds the line width, emit hyphenated/hard-split
/// chunks; return the remainder that fits.
fn push_oversized<F: Fn(&str) -> f32>(
    mut word: String,
    max_width: f32,
    options: WrapOptions,
    measure: &F,
    lines: &mut Vec<String>,
) -> String {
    // Empty remainder always terminates, even when measure("") is
    // NaN-turned-infinite under a hostile measure function.
    while !word.is_empty() && measure(&word) > max_width {
        match if options.hyphenate {
            split_word_to_fit(&word, "", "", max_width, measure)
        } else {
            None
        } {
            Some((head, tail)) => {
                lines.push(format!("{head}-"));
                word = tail;
            }
            None => {
                // Hard split at the last grapheme boundary that
                // fits. Scan every boundary (a hostile measure need
                // not be monotonic), and never cut adjacent to a
                // no-break space / word joiner: that would isolate
                // it or start/end a line with it.
                let bounds = grapheme_boundaries(&word);
                let no_break_adjacent = |cut: usize| {
                    let before = word[..cut].chars().next_back();
                    let after = word[cut..].chars().next();
                    [before, after].iter().any(|c| {
                        matches!(
                            c,
                            Some('\u{00A0}' | '\u{202F}' | '\u{2007}' | '\u{2060}' | '\u{FEFF}')
                        )
                    })
                };
                let mut cut = 0;
                for &b in bounds.iter().skip(1) {
                    if b < word.len() && no_break_adjacent(b) {
                        continue;
                    }
                    if measure(&word[..b]) <= max_width {
                        cut = b;
                    }
                }
                if cut == 0 {
                    // Even the smallest allowed chunk overflows;
                    // emit it whole to make progress.
                    cut = bounds
                        .iter()
                        .skip(1)
                        .copied()
                        .find(|&b| b == word.len() || !no_break_adjacent(b))
                        .unwrap_or(word.len());
                }
                let tail = word.split_off(cut);
                lines.push(word);
                word = tail;
            }
        }
    }
    word
}

/// Find the longest hyphenation split of `word` such that
/// `prefix + " " + head + "-"` fits. Returns (head, tail).
fn split_word_to_fit<F: Fn(&str) -> f32>(
    word: &str,
    prefix: &str,
    separator: &str,
    max_width: f32,
    measure: &F,
) -> Option<(String, String)> {
    let mut best = None;
    for point in hyphenation_points(word) {
        let (head, tail) = word.split_at(point);
        let line = format!("{prefix}{separator}{head}-");
        if measure(&line) <= max_width {
            best = Some((head.to_string(), tail.to_string()));
        }
        // No early break: measure need not be monotonic.
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mono(s: &str) -> f32 {
        s.chars().count() as f32
    }

    #[test]
    fn greedy_wrap() {
        let lines = break_lines("the quick brown fox jumps over", 10.0, mono);
        assert_eq!(lines, vec!["the quick", "brown fox", "jumps over"]);
        for line in &lines {
            assert!(mono(line) <= 10.0);
        }
    }

    #[test]
    fn explicit_newlines_and_empty() {
        assert_eq!(break_lines("a b\nc", 10.0, mono), vec!["a b", "c"]);
        assert_eq!(break_lines("", 10.0, mono), vec![""]);
        assert_eq!(break_lines("one", 10.0, mono), vec!["one"]);
    }

    #[test]
    fn hyphenation_points_found() {
        let points = hyphenation_points("hyphenation");
        assert!(!points.is_empty(), "expected points in 'hyphenation'");
        for p in &points {
            assert!(*p >= 2 && *p <= "hyphenation".len() - 2);
        }
        assert!(hyphenation_points("cat").is_empty());
        // No break inside "th".
        let word = "other";
        for p in hyphenation_points(word) {
            assert_ne!(&word[p..p + 1], "h");
        }
    }

    #[test]
    fn long_word_hyphenates() {
        let lines = break_lines("a hyphenation example", 9.0, mono);
        assert!(lines.iter().any(|l| l.ends_with('-')), "lines: {lines:?}");
        for line in &lines {
            assert!(mono(line) <= 9.0, "line too wide: {line:?}");
        }
        // Reassembling (dropping hyphen+newline) recovers the words.
        let joined = lines.join(" ").replace("- ", "");
        assert_eq!(joined, "a hyphenation example");
    }

    #[test]
    fn oversized_word_hard_splits() {
        let lines = break_lines("abcdefghijklmnop", 5.0, mono);
        assert_eq!(lines.concat(), "abcdefghijklmnop");
        for line in &lines {
            assert!(mono(line) <= 5.0);
        }
    }
    #[test]
    fn nbsp_zwsp_soft_hyphen_cjk() {
        // NBSP must not break.
        let lines = break_lines("a\u{00A0}b c", 3.0, mono);
        assert!(lines.iter().any(|l| l.contains('\u{00A0}')), "{lines:?}");
        assert!(
            !lines.iter().any(|l| l == "a" || l.starts_with("b ")),
            "{lines:?}"
        );
        // ZWSP is a break opportunity and disappears.
        let lines = break_lines("aaaa\u{200B}bbbb", 4.0, mono);
        assert_eq!(lines, vec!["aaaa", "bbbb"]);
        // CJK breaks without spaces.
        let lines = break_lines("\u{4E2D}\u{6587}\u{5B57}\u{7B26}", 2.0, mono);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines.concat(), "\u{4E2D}\u{6587}\u{5B57}\u{7B26}");
        // CRLF.
        assert_eq!(break_lines("a b\r\nc", 10.0, mono), vec!["a b", "c"]);
        // Soft hyphen renders only when the break is taken there.
        assert_eq!(break_lines("hy\u{00AD}phenation", 3.0, mono)[0], "hy-");
        assert_eq!(break_lines("hy\u{00AD}phen", 10.0, mono), vec!["hyphen"]);
        // A typed space between CJK chars is preserved.
        assert_eq!(
            break_lines("\u{4E2D} \u{6587}", 10.0, mono),
            vec!["\u{4E2D} \u{6587}"]
        );
        // Kinsoku: closing punctuation never starts a line.
        let lines = break_lines("\u{4E2D}\u{6587}\u{3002}\u{5B57}", 2.0, mono);
        assert!(
            !lines.iter().any(|l| l.starts_with('\u{3002}')),
            "{lines:?}"
        );
    }

    #[test]
    fn hostile_widths_terminate() {
        for w in [f32::NAN, 0.0, -5.0, f32::NEG_INFINITY] {
            let lines = break_lines("hello world", w, mono);
            assert_eq!(lines.concat().replace(' ', ""), "helloworld", "w={w}");
        }
        assert_eq!(
            break_lines("hello world", f32::INFINITY, mono),
            vec!["hello world"]
        );
        // NaN measure: still terminates, content preserved.
        let lines = break_lines("hello world", 5.0, |_| f32::NAN);
        assert!(lines.concat().contains("hello"));
        let lines = break_lines_with(
            "hyphenation",
            5.0,
            WrapOptions {
                hyphenate: false,
                break_cjk: true,
            },
            mono,
        );
        assert!(!lines.iter().any(|l| l.ends_with('-')));
        assert_eq!(lines.concat(), "hyphenation");
    }
}

#[cfg(test)]
mod proof82_tests {
    use super::*;
    fn mono(s: &str) -> f32 {
        s.chars().count() as f32
    }
    #[test]
    fn proof82_paragraph_separators() {
        assert_eq!(
            break_lines("a\rb\u{2028}c\u{2029}d", 10.0, mono),
            vec!["a", "b", "c", "d"]
        );
        assert_eq!(break_lines("a\r\nb", 10.0, mono), vec!["a", "b"]);
    }
    #[test]
    fn proof82_kinsoku_and_nbsp() {
        let lines = break_lines("\u{4E2D}\u{6587}\u{FF0C}\u{5B57}", 2.0, mono);
        assert!(
            !lines.iter().any(|l| l.starts_with('\u{FF0C}')),
            "{lines:?}"
        );
        assert_eq!(break_lines("a\u{00A0}b", 1.0, mono), vec!["a\u{00A0}b"]);
        let lines = break_lines("aaaa\u{00A0}bbbb", 4.0, mono);
        assert!(
            !lines
                .iter()
                .any(|l| l.starts_with('\u{00A0}') || l.ends_with('\u{00A0}')),
            "{lines:?}"
        );
        assert_eq!(lines.concat(), "aaaa\u{00A0}bbbb");
    }
    #[test]
    fn proof82_nonmonotonic_measure() {
        let measure = |s: &str| {
            if s.chars().count() == 2 {
                100.0
            } else {
                s.chars().count() as f32
            }
        };
        let lines = break_lines("abcdef", 3.0, measure);
        assert_eq!(lines[0], "abc", "{lines:?}");
    }
}
