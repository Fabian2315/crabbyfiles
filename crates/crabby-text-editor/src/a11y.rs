//! Accessibility announcement planning (Leap-11): turn a
//! document into the sequence of utterances a screen reader
//! would speak, and audit the document for the things that
//! make that sequence useless — images without alt text,
//! "click here" links, empty headings, bare URLs as link
//! text, shouting paragraphs, tables with no header row.
//!
//! Three layers:
//! - [`verbalize`]: one string → spoken form, with verbosity
//!   levels, punctuation naming, capital indication and
//!   number spelling (integers to the millions; larger or
//!   decimal numbers are read digit/group-wise, honestly).
//! - [`reading_order`]: a Markdown-ish document → ordered
//!   [`ReadingBlock`]s (heading / paragraph / list item /
//!   quote / code / table / image), each with its spoken
//!   text. Code blocks announce their size and language
//!   instead of reading every brace, unless verbosity is
//!   high. This is the plan a speech or braille front end
//!   consumes; it renders nothing itself.
//! - [`audit_accessibility`]: positioned issues, reusing
//!   `links::audit_links` for link/image extraction so the
//!   two modules can never disagree about what a link is.
//!
//! Plus caret/selection announcements ("line 4, column 9,
//! capital A") and a diagnostic announcer that orders
//! findings severity-first for speech, which is the opposite
//! of the visual order and the point.
//!
//! Honesty notes: this is a planning model, not a screen
//! reader. Number spelling is English; punctuation names are
//! the common English ones; reading order is document order
//! (no float/absolute-position layout exists in a text
//! buffer to reorder). Emoji are announced by a small
//! built-in name table with a generic fallback, not a full
//! Unicode name database.
//!
//! Hostile-input rules: scanned bytes, blocks and issues are
//! capped, offsets are clamped to char boundaries, and no
//! input can panic the verbalizer.

use crate::links::{audit_links, LinkKind};

/// Most text one reading-order/audit pass scans.
pub const MAX_A11Y_SCAN_BYTES: usize = 1024 * 1024;
/// Most blocks in one reading order.
pub const MAX_BLOCKS: usize = 2_000;
/// Most issues stored in one audit.
pub const MAX_A11Y_ISSUES: usize = 500;
/// Longest spoken block text stored, in bytes.
pub const MAX_SPOKEN_BYTES: usize = 2_048;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verbosity {
    Low,
    Normal,
    High,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnnounceOptions {
    pub verbosity: Verbosity,
    /// Name punctuation marks ("comma", "open paren", …).
    /// Implied at High verbosity.
    pub verbalize_punctuation: bool,
    /// Prefix capital letters with "capital". Implied at
    /// High verbosity for isolated capitals.
    pub announce_capitals: bool,
}

impl Default for AnnounceOptions {
    fn default() -> Self {
        AnnounceOptions {
            verbosity: Verbosity::Normal,
            verbalize_punctuation: false,
            announce_capitals: false,
        }
    }
}

impl AnnounceOptions {
    pub fn high() -> AnnounceOptions {
        AnnounceOptions {
            verbosity: Verbosity::High,
            verbalize_punctuation: true,
            announce_capitals: true,
        }
    }
    fn punctuation(&self) -> bool {
        self.verbalize_punctuation || self.verbosity == Verbosity::High
    }
    fn capitals(&self) -> bool {
        self.announce_capitals || self.verbosity == Verbosity::High
    }
}

const ONES: &[&str] = &[
    "zero",
    "one",
    "two",
    "three",
    "four",
    "five",
    "six",
    "seven",
    "eight",
    "nine",
    "ten",
    "eleven",
    "twelve",
    "thirteen",
    "fourteen",
    "fifteen",
    "sixteen",
    "seventeen",
    "eighteen",
    "nineteen",
];
const TENS: &[&str] = &[
    "", "", "twenty", "thirty", "forty", "fifty", "sixty", "seventy", "eighty", "ninety",
];

/// Spell an integer in English. Exact to ±999,999,999;
/// beyond that, digits are read one by one (documented —
/// a wrong scale word is worse than slow digits).
pub fn spell_number(n: i64) -> String {
    if n < 0 {
        // unsigned_abs: saturating_neg turned i64::MIN into
        // i64::MAX and spelled the wrong final digit (proof13).
        let mag = n.unsigned_abs();
        if mag >= 1_000_000_000 {
            let digits = mag
                .to_string()
                .chars()
                .map(|c| ONES[(c as u8 - b'0') as usize])
                .collect::<Vec<_>>()
                .join(" ");
            return format!("minus {digits}");
        }
        return format!("minus {}", spell_number(mag as i64));
    }
    if n >= 1_000_000_000 {
        return n
            .to_string()
            .chars()
            .map(|c| ONES[(c as u8 - b'0') as usize])
            .collect::<Vec<_>>()
            .join(" ");
    }
    fn under_1000(n: i64) -> String {
        let mut parts = Vec::new();
        if n >= 100 {
            parts.push(format!("{} hundred", ONES[(n / 100) as usize]));
        }
        let rest = n % 100;
        if rest >= 20 {
            let mut word = TENS[(rest / 10) as usize].to_string();
            if rest % 10 > 0 {
                word.push('-');
                word.push_str(ONES[(rest % 10) as usize]);
            }
            parts.push(word);
        } else if rest > 0 || parts.is_empty() {
            parts.push(ONES[rest as usize].to_string());
        }
        parts.join(" ")
    }
    let mut parts = Vec::new();
    if n >= 1_000_000 {
        parts.push(format!("{} million", under_1000(n / 1_000_000)));
    }
    if n >= 1_000 && (n / 1_000) % 1_000 > 0 {
        parts.push(format!("{} thousand", under_1000((n / 1_000) % 1_000)));
    }
    if n % 1_000 > 0 || parts.is_empty() {
        parts.push(under_1000(n % 1_000));
    }
    parts.join(" ")
}

/// Spoken name of a punctuation/symbol character.
pub fn punctuation_name(ch: char) -> Option<&'static str> {
    Some(match ch {
        '.' => "period",
        ',' => "comma",
        ';' => "semicolon",
        ':' => "colon",
        '!' => "exclamation mark",
        '?' => "question mark",
        '(' => "open paren",
        ')' => "close paren",
        '[' => "open bracket",
        ']' => "close bracket",
        '{' => "open brace",
        '}' => "close brace",
        '<' => "less than",
        '>' => "greater than",
        '"' => "quote",
        '\'' => "apostrophe",
        '`' => "backtick",
        '/' => "slash",
        '\\' => "backslash",
        '|' => "vertical bar",
        '@' => "at sign",
        '#' => "hash",
        '$' => "dollar sign",
        '%' => "percent",
        '^' => "caret",
        '&' => "ampersand",
        '*' => "asterisk",
        '+' => "plus",
        '=' => "equals",
        '-' => "hyphen",
        '_' => "underscore",
        '~' => "tilde",
        '•' => "bullet",
        '—' => "em dash",
        '–' => "en dash",
        '…' => "ellipsis",
        _ => return None,
    })
}

/// Small emoji name table with generic fallback.
pub fn emoji_name(ch: char) -> Option<&'static str> {
    Some(match ch {
        '😀' | '😃' | '😄' => "grinning face",
        '😂' => "face with tears of joy",
        '❤' | '♥' => "heart",
        '👍' => "thumbs up",
        '👎' => "thumbs down",
        '🔥' => "fire",
        '⭐' | '★' => "star",
        '✓' | '✔' => "check mark",
        '✗' | '✘' => "cross mark",
        '⚠' => "warning sign",
        '🚀' => "rocket",
        '🎉' => "party popper",
        '👀' => "eyes",
        '💡' => "light bulb",
        '📌' => "pushpin",
        '🔒' => "locked",
        '🔓' => "unlocked",
        _ => return None,
    })
}

fn is_emoji_like(ch: char) -> bool {
    let c = ch as u32;
    (0x1F300..=0x1FAFF).contains(&c) || (0x2600..=0x27BF).contains(&c)
}

/// Turn text into its spoken form under `options`.
/// Whitespace runs collapse to single spaces; newlines become
/// sentence pauses (", ") at Normal and above.
pub fn verbalize(text: &str, options: &AnnounceOptions) -> String {
    let mut out = String::new();
    let mut chars = text.chars().peekable();
    let mut pending_space = false;
    let push_word = |out: &mut String, word: &str, pending: &mut bool| {
        if *pending && !out.is_empty() {
            out.push(' ');
        }
        *pending = false;
        out.push_str(word);
    };
    while let Some(ch) = chars.next() {
        if ch.is_whitespace() {
            if ch == '\n' && options.verbosity != Verbosity::Low {
                if !out.is_empty() && !out.ends_with(", ") {
                    out.push_str(", ");
                }
                pending_space = false;
            } else {
                pending_space = true;
            }
            continue;
        }
        if ch.is_ascii_digit() {
            // Read the whole number run (with . and , inside).
            let mut number = String::new();
            number.push(ch);
            while let Some(&next) = chars.peek() {
                if next.is_ascii_digit() {
                    number.push(next);
                    chars.next();
                } else if (next == '.' || next == ',')
                    && chars.clone().nth(1).is_some_and(|c| c.is_ascii_digit())
                {
                    number.push(next);
                    chars.next();
                } else {
                    break;
                }
            }
            let spoken = speak_number_token(&number);
            push_word(&mut out, &spoken, &mut pending_space);
            continue;
        }
        if ch.is_alphabetic() {
            let mut word = String::new();
            word.push(ch);
            while let Some(&next) = chars.peek() {
                if next.is_alphabetic() || next == '\'' {
                    word.push(next);
                    chars.next();
                } else {
                    break;
                }
            }
            let spoken = if options.capitals()
                && word.chars().count() == 1
                && word.chars().next().is_some_and(|c| c.is_uppercase())
            {
                format!("capital {}", word.to_lowercase())
            } else if options.capitals()
                && word.chars().count() > 1
                && word.chars().all(|c| c.is_uppercase())
            {
                // Acronym: spell the letters.
                word.chars()
                    .map(|c| c.to_lowercase().to_string())
                    .collect::<Vec<_>>()
                    .join(" ")
            } else {
                word
            };
            push_word(&mut out, &spoken, &mut pending_space);
            continue;
        }
        if let Some(name) = emoji_name(ch) {
            push_word(&mut out, name, &mut pending_space);
            continue;
        }
        if is_emoji_like(ch) {
            if options.verbosity == Verbosity::High {
                push_word(&mut out, "emoji", &mut pending_space);
            }
            continue;
        }
        if let Some(name) = punctuation_name(ch) {
            if options.punctuation() {
                // A spoken punctuation name is its own word
                // even when glued to neighbours in the source.
                if !out.is_empty() && !out.ends_with(' ') {
                    pending_space = true;
                }
                push_word(&mut out, name, &mut pending_space);
                pending_space = true;
            } else if matches!(ch, '.' | '!' | '?') {
                // Sentence ends are pauses, not words.
                if !out.is_empty() && !out.ends_with(". ") {
                    out.push_str(". ");
                }
                pending_space = false;
            } else {
                pending_space = true;
            }
            continue;
        }
        // Unknown symbol: name it by code point at High,
        // skip silently otherwise.
        if options.verbosity == Verbosity::High {
            push_word(
                &mut out,
                &format!("symbol U+{:04X}", ch as u32),
                &mut pending_space,
            );
        }
    }
    out.trim().trim_end_matches(", ").trim().to_string()
}

fn speak_number_token(token: &str) -> String {
    let cleaned: String = token.chars().filter(|c| *c != ',').collect();
    if let Some((whole, frac)) = cleaned.split_once('.') {
        let whole_spoken = whole
            .parse::<i64>()
            .map(spell_number)
            .unwrap_or_else(|_| whole.to_string());
        let frac_spoken = frac
            .chars()
            .filter(|c| c.is_ascii_digit())
            .map(|c| ONES[(c as u8 - b'0') as usize])
            .collect::<Vec<_>>()
            .join(" ");
        format!("{whole_spoken} point {frac_spoken}")
    } else if cleaned.len() > 1 && cleaned.starts_with('0') {
        // Leading zero: an identifier, read digit by digit.
        cleaned
            .chars()
            .map(|c| ONES[(c as u8 - b'0') as usize])
            .collect::<Vec<_>>()
            .join(" ")
    } else {
        cleaned.parse::<i64>().map(spell_number).unwrap_or(cleaned)
    }
}

/// What a reading block is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockKind {
    Heading(u8),
    Paragraph,
    ListItem,
    Quote,
    CodeBlock,
    TableRow,
    Image,
}

impl BlockKind {
    pub fn label(self) -> String {
        match self {
            BlockKind::Heading(level) => format!("heading level {level}"),
            BlockKind::Paragraph => "paragraph".into(),
            BlockKind::ListItem => "list item".into(),
            BlockKind::Quote => "quote".into(),
            BlockKind::CodeBlock => "code block".into(),
            BlockKind::TableRow => "table row".into(),
            BlockKind::Image => "image".into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadingBlock {
    pub kind: BlockKind,
    pub line_start: usize,
    pub line_end: usize,
    /// The spoken text for this block (kind prefix included
    /// where a screen reader would announce it).
    pub spoken: String,
}

fn truncate_bytes(s: &str, cap: usize) -> String {
    if s.len() <= cap {
        return s.to_string();
    }
    let mut end = cap;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// Strip inline Markdown decoration for speech: links become
/// "link, text", images "image, alt", emphasis/code markers
/// drop. Deliberately shallow — full parsing is `links`'
/// job; this only needs the words.
fn speak_inline(line: &str) -> String {
    let mut out = String::new();
    let bytes = line.as_bytes();
    let mut i = 0usize;
    // Once a '[' finds no ']' (or a tail finds no closer),
    // no later '[' can form a link either; retrying the
    // search per bracket was quadratic on a bracket flood
    // inside the scan cap.
    let mut links_possible = true;
    let mut paren_tail_possible = true;
    while i < bytes.len() {
        let rest = &line[i..];
        if links_possible && (rest.starts_with("![") || rest.starts_with('[')) {
            let image = rest.starts_with("![");
            let open = if image { 2 } else { 1 };
            match rest[open..].find(']') {
                Some(close) => {
                    let text = &rest[open..open + close];
                    let after = open + close + 1;
                    // Skip (target) or [label] tail.
                    let mut end = after;
                    if rest[after..].starts_with('(') && paren_tail_possible {
                        match rest[after..].find(')') {
                            Some(paren) => end = after + paren + 1,
                            None => paren_tail_possible = false,
                        }
                    } else if rest[after..].starts_with('[') {
                        match rest[after..].find(']') {
                            Some(bracket) => end = after + bracket + 1,
                            None => links_possible = false,
                        }
                    }
                    // Cap the spoken segment before copying:
                    // blocks truncate to MAX_SPOKEN_BYTES, but
                    // a megabyte of link text was formatted
                    // whole first.
                    let spoken = truncate_bytes(text.trim(), MAX_SPOKEN_BYTES);
                    if image {
                        if spoken.is_empty() {
                            out.push_str("image, no alt text");
                        } else {
                            out.push_str(&format!("image, {spoken}"));
                        }
                    } else if spoken.is_empty() {
                        out.push_str("link, no text");
                    } else {
                        out.push_str(&format!("link, {spoken}"));
                    }
                    i += end;
                    continue;
                }
                None => links_possible = false,
            }
        }
        let ch = rest.chars().next().unwrap();
        if !matches!(ch, '*' | '_' | '`' | '~') {
            out.push(ch);
        }
        i += ch.len_utf8();
    }
    out
}

/// Build the reading order for a Markdown-ish document.
pub fn reading_order(text: &str, options: &AnnounceOptions) -> Vec<ReadingBlock> {
    reading_order_flagged(text, options).0
}

/// Reading order plus whether the block cap dropped blocks:
/// the audit claimed a capped count as exact (proof13).
fn reading_order_flagged(text: &str, options: &AnnounceOptions) -> (Vec<ReadingBlock>, bool) {
    let scan_len = text.len().min(MAX_A11Y_SCAN_BYTES);
    let mut scan_end = scan_len;
    while scan_end > 0 && !text.is_char_boundary(scan_end) {
        scan_end -= 1;
    }
    let scanned = &text[..scan_end];
    let lines: Vec<&str> = scanned
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();

    let mut blocks: Vec<ReadingBlock> = Vec::new();
    let dropped = std::cell::Cell::new(false);
    let push = |blocks: &mut Vec<ReadingBlock>, kind, start, end, spoken: String| {
        if blocks.len() < MAX_BLOCKS {
            blocks.push(ReadingBlock {
                kind,
                line_start: start,
                line_end: end,
                spoken: truncate_bytes(&spoken, MAX_SPOKEN_BYTES),
            });
        } else {
            dropped.set(true);
        }
    };

    let mut i = 0usize;
    let mut paragraph: Vec<(usize, String)> = Vec::new();
    macro_rules! flush_paragraph {
        () => {
            if !paragraph.is_empty() {
                let start = paragraph.first().unwrap().0;
                let end = paragraph.last().unwrap().0;
                let joined = paragraph
                    .iter()
                    .map(|(_, t)| t.as_str())
                    .collect::<Vec<_>>()
                    .join(" ");
                let spoken = verbalize(&speak_inline(&joined), options);
                push(&mut blocks, BlockKind::Paragraph, start, end, spoken);
                paragraph.clear();
            }
        };
    }

    while i < lines.len() {
        let line = lines[i];
        let line_no = i + 1;
        let trimmed = line.trim();

        // Fenced code.
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            flush_paragraph!();
            let fence = &trimmed[..3];
            let lang = trimmed[3..].trim();
            let start = line_no;
            let mut body: Vec<&str> = Vec::new();
            i += 1;
            while i < lines.len() && !lines[i].trim().starts_with(fence) {
                body.push(lines[i]);
                i += 1;
            }
            let end = (i + 1).min(lines.len().max(1));
            let noun = if body.len() == 1 { "line" } else { "lines" };
            let spoken = if options.verbosity == Verbosity::High {
                format!(
                    "code block, {} {noun}. {}",
                    body.len(),
                    verbalize(&body.join("\n"), options)
                )
            } else if lang.is_empty() {
                format!("code block, {} {noun}", body.len())
            } else {
                format!("code block, {lang}, {} {noun}", body.len())
            };
            push(&mut blocks, BlockKind::CodeBlock, start, end, spoken);
            i += 1;
            continue;
        }

        if trimmed.is_empty() {
            flush_paragraph!();
            i += 1;
            continue;
        }

        // ATX heading.
        let hashes = trimmed.chars().take_while(|c| *c == '#').count();
        if (1..=6).contains(&hashes) && trimmed[hashes..].starts_with(|c: char| c.is_whitespace()) {
            flush_paragraph!();
            let title = trimmed[hashes..].trim().trim_end_matches('#').trim();
            let spoken = if title.is_empty() {
                format!("heading level {hashes}, empty")
            } else {
                format!(
                    "heading level {hashes}: {}",
                    verbalize(&speak_inline(title), options)
                )
            };
            push(
                &mut blocks,
                BlockKind::Heading(hashes as u8),
                line_no,
                line_no,
                spoken,
            );
            i += 1;
            continue;
        }

        // List item (-, *, +, or 1. / 1)).
        let list_body = list_item_body(trimmed);
        if let Some(body) = list_body {
            flush_paragraph!();
            let spoken = format!("list item: {}", verbalize(&speak_inline(body), options));
            push(&mut blocks, BlockKind::ListItem, line_no, line_no, spoken);
            i += 1;
            continue;
        }

        // Block quote.
        if let Some(body) = trimmed.strip_prefix('>') {
            flush_paragraph!();
            let spoken = format!("quote: {}", verbalize(&speak_inline(body.trim()), options));
            push(&mut blocks, BlockKind::Quote, line_no, line_no, spoken);
            i += 1;
            continue;
        }

        // Table row (separator rows are structure, not speech).
        if trimmed.starts_with('|') && trimmed.ends_with('|') && trimmed.len() > 1 {
            flush_paragraph!();
            if !is_table_separator(trimmed) {
                let cells: Vec<String> = trimmed
                    .trim_matches('|')
                    .split('|')
                    .map(|c| verbalize(&speak_inline(c.trim()), options))
                    .collect();
                let spoken = format!("table row: {}", cells.join(", "));
                push(&mut blocks, BlockKind::TableRow, line_no, line_no, spoken);
            }
            i += 1;
            continue;
        }

        // Standalone image line.
        if trimmed.starts_with("![") && trimmed.ends_with(')') {
            flush_paragraph!();
            let spoken = verbalize(&speak_inline(trimmed), options);
            push(&mut blocks, BlockKind::Image, line_no, line_no, spoken);
            i += 1;
            continue;
        }

        paragraph.push((line_no, trimmed.to_string()));
        i += 1;
    }
    flush_paragraph!();
    (blocks, dropped.get())
}

fn list_item_body(trimmed: &str) -> Option<&str> {
    for marker in ["- ", "* ", "+ "] {
        if let Some(body) = trimmed.strip_prefix(marker) {
            // Task-list checkbox is state worth announcing.
            if let Some(rest) = body.strip_prefix("[ ] ") {
                return Some(rest);
            }
            if let Some(rest) = body
                .strip_prefix("[x] ")
                .or_else(|| body.strip_prefix("[X] "))
            {
                return Some(rest);
            }
            return Some(body);
        }
    }
    // Ordered: digits then '.' or ')' then space.
    let digits = trimmed.chars().take_while(|c| c.is_ascii_digit()).count();
    if digits > 0 && digits <= 9 {
        let rest = &trimmed[digits..];
        if let Some(body) = rest.strip_prefix(". ").or_else(|| rest.strip_prefix(") ")) {
            return Some(body);
        }
    }
    None
}

fn is_table_separator(trimmed: &str) -> bool {
    trimmed.trim_matches('|').split('|').all(|cell| {
        let c = cell.trim();
        !c.is_empty() && c.chars().all(|ch| matches!(ch, '-' | ':'))
    })
}

/// One accessibility issue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum A11yIssueKind {
    MissingAltText,
    VagueLinkText,
    EmptyLinkText,
    BareUrlLinkText,
    EmptyHeading,
    ShoutingParagraph,
    TableWithoutHeader,
    CodeBlockWithoutLanguage,
    EmojiOnlyLine,
}

impl A11yIssueKind {
    pub fn label(self) -> &'static str {
        match self {
            A11yIssueKind::MissingAltText => "missing-alt-text",
            A11yIssueKind::VagueLinkText => "vague-link-text",
            A11yIssueKind::EmptyLinkText => "empty-link-text",
            A11yIssueKind::BareUrlLinkText => "bare-url-link-text",
            A11yIssueKind::EmptyHeading => "empty-heading",
            A11yIssueKind::ShoutingParagraph => "shouting-paragraph",
            A11yIssueKind::TableWithoutHeader => "table-without-header",
            A11yIssueKind::CodeBlockWithoutLanguage => "code-block-without-language",
            A11yIssueKind::EmojiOnlyLine => "emoji-only-line",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct A11yIssue {
    pub kind: A11yIssueKind,
    pub line: usize,
    pub message: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct A11yReport {
    pub issues: Vec<A11yIssue>,
    pub total_issues: usize,
    pub blocks: usize,
    pub headings: usize,
    pub links: usize,
    pub images: usize,
    pub truncated: bool,
}

impl A11yReport {
    pub fn issues_of(&self, kind: A11yIssueKind) -> usize {
        self.issues.iter().filter(|i| i.kind == kind).count()
    }
    pub fn is_clean(&self) -> bool {
        // A truncated audit never examined the tail, so it
        // cannot claim the document is clean (proof14).
        !self.truncated && self.total_issues == 0
    }
}

const VAGUE_LINK_TEXT: &[&str] = &[
    "click here",
    "here",
    "link",
    "this",
    "this link",
    "more",
    "read more",
    "info",
    "details",
    "go",
    "page",
];

/// Audit a document for screen-reader-hostile constructs.
pub fn audit_accessibility(text: &str) -> A11yReport {
    let mut report = A11yReport::default();
    let add = |report: &mut A11yReport, kind, line, message: String| {
        report.total_issues += 1;
        if report.issues.len() < MAX_A11Y_ISSUES {
            report.issues.push(A11yIssue {
                kind,
                line,
                message,
            });
        } else {
            report.truncated = true;
        }
    };

    // Link/image issues via the shared extractor.
    let links = audit_links(text);
    report.links = links.stats.links;
    report.images = links.stats.images;
    for link in &links.links {
        match link.kind {
            LinkKind::Image => {
                if link.text.trim().is_empty() {
                    add(
                        &mut report,
                        A11yIssueKind::MissingAltText,
                        link.line,
                        "image has no alt text".into(),
                    );
                }
            }
            LinkKind::Inline | LinkKind::Reference => {
                let text_lower = link.text.trim().to_ascii_lowercase();
                if text_lower.is_empty() {
                    add(
                        &mut report,
                        A11yIssueKind::EmptyLinkText,
                        link.line,
                        "link has no text".into(),
                    );
                } else if VAGUE_LINK_TEXT.contains(&text_lower.as_str()) {
                    add(
                        &mut report,
                        A11yIssueKind::VagueLinkText,
                        link.line,
                        format!(
                            "link text \"{}\" does not describe its destination",
                            link.text.trim()
                        ),
                    );
                } else if text_lower.starts_with("http://")
                    || text_lower.starts_with("https://")
                    || text_lower.starts_with("www.")
                {
                    add(
                        &mut report,
                        A11yIssueKind::BareUrlLinkText,
                        link.line,
                        "link text is a bare URL, read aloud character by character".into(),
                    );
                }
            }
            _ => {}
        }
    }

    // Structural scan.
    let scan_len = text.len().min(MAX_A11Y_SCAN_BYTES);
    let mut scan_end = scan_len;
    while scan_end > 0 && !text.is_char_boundary(scan_end) {
        scan_end -= 1;
    }
    if scan_end < text.len() {
        report.truncated = true;
    }
    let lines: Vec<&str> = text[..scan_end].split('\n').collect();
    let mut in_fence = false;
    let mut table_run_start: Option<usize> = None;
    let mut table_has_separator = false;
    for (idx, raw) in lines.iter().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw.trim();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            if !in_fence && trimmed[3..].trim().is_empty() {
                add(
                    &mut report,
                    A11yIssueKind::CodeBlockWithoutLanguage,
                    line_no,
                    "code block does not declare a language".into(),
                );
            }
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        // Table run tracking.
        let is_table = trimmed.starts_with('|') && trimmed.ends_with('|') && trimmed.len() > 1;
        if is_table {
            if table_run_start.is_none() {
                table_run_start = Some(line_no);
                table_has_separator = false;
            }
            if is_table_separator(trimmed) {
                table_has_separator = true;
            }
        } else if let Some(start) = table_run_start.take() {
            if !table_has_separator {
                add(
                    &mut report,
                    A11yIssueKind::TableWithoutHeader,
                    start,
                    "table has no header separator row".into(),
                );
            }
        }

        let hashes = trimmed.chars().take_while(|c| *c == '#').count();
        if (1..=6).contains(&hashes)
            && (trimmed.len() == hashes
                || trimmed[hashes..].starts_with(|c: char| c.is_whitespace()))
        {
            report.headings += 1;
            if trimmed[hashes..]
                .trim()
                .trim_end_matches('#')
                .trim()
                .is_empty()
            {
                add(
                    &mut report,
                    A11yIssueKind::EmptyHeading,
                    line_no,
                    "heading has no text".into(),
                );
            }
            continue;
        }

        if trimmed.is_empty() {
            continue;
        }
        // Shouting: a long line that is almost all capitals.
        let letters: Vec<char> = trimmed.chars().filter(|c| c.is_alphabetic()).collect();
        if letters.len() >= 20 {
            let upper = letters.iter().filter(|c| c.is_uppercase()).count();
            if upper * 10 >= letters.len() * 9 {
                add(
                    &mut report,
                    A11yIssueKind::ShoutingParagraph,
                    line_no,
                    "paragraph is almost entirely capital letters".into(),
                );
            }
        }
        // Emoji-only content line.
        let meaningful: Vec<char> = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
        if !meaningful.is_empty()
            && meaningful
                .iter()
                .all(|c| is_emoji_like(*c) || emoji_name(*c).is_some())
        {
            add(
                &mut report,
                A11yIssueKind::EmojiOnlyLine,
                line_no,
                "line contains only emoji, with no text alternative".into(),
            );
        }
    }
    if let Some(start) = table_run_start.take() {
        if !table_has_separator {
            add(
                &mut report,
                A11yIssueKind::TableWithoutHeader,
                start,
                "table has no header separator row".into(),
            );
        }
    }

    let (blocks, blocks_dropped) = reading_order_flagged(text, &AnnounceOptions::default());
    report.blocks = blocks.len();
    if blocks_dropped {
        report.truncated = true;
    }
    report
        .issues
        .sort_by(|a, b| (a.line, a.kind.label()).cmp(&(b.line, b.kind.label())));
    report
}

/// Announce the caret position and the character/word there.
pub fn announce_caret(text: &str, offset: usize, options: &AnnounceOptions) -> String {
    let offset = offset.min(text.len());
    let mut offset = offset;
    while offset > 0 && !text.is_char_boundary(offset) {
        offset -= 1;
    }
    let before = &text[..offset];
    let line = before.matches('\n').count() + 1;
    let line_start = before.rfind('\n').map(|i| i + 1).unwrap_or(0);
    let col = text[line_start..offset].chars().count() + 1;
    let mut out = format!("line {line}, column {col}");
    match text[offset..].chars().next() {
        None => out.push_str(", end of document"),
        Some('\n') => out.push_str(", end of line"),
        Some(ch) => {
            let spoken = verbalize(&ch.to_string(), &AnnounceOptions::high());
            out.push_str(&format!(", {spoken}"));
            if options.verbosity != Verbosity::Low {
                if let Some(word) = word_at(text, offset) {
                    out.push_str(&format!(", word {word}"));
                }
            }
        }
    }
    out
}

fn word_at(text: &str, offset: usize) -> Option<String> {
    let bytes = text.as_bytes();
    let mut start = offset.min(bytes.len());
    while start > 0 {
        let prev = text[..start].chars().next_back()?;
        if prev.is_alphanumeric() || prev == '_' {
            start -= prev.len_utf8();
        } else {
            break;
        }
    }
    let mut end = offset.min(bytes.len());
    while end < bytes.len() {
        let next = text[end..].chars().next()?;
        if next.is_alphanumeric() || next == '_' {
            end += next.len_utf8();
        } else {
            break;
        }
    }
    if end > start {
        Some(text[start..end].to_string())
    } else {
        None
    }
}

/// Announce a selection: size, then content (truncated for
/// speech at a documented cap).
pub fn announce_selection(
    text: &str,
    start: usize,
    end: usize,
    options: &AnnounceOptions,
) -> String {
    let (mut start, mut end) = if start <= end {
        (start, end)
    } else {
        (end, start)
    };
    start = start.min(text.len());
    end = end.min(text.len());
    while start > 0 && !text.is_char_boundary(start) {
        start -= 1;
    }
    while end > start && !text.is_char_boundary(end) {
        end -= 1;
    }
    if start == end {
        return "no selection".into();
    }
    let selected = &text[start..end];
    let chars = selected.chars().count();
    let lines = selected.matches('\n').count() + 1;
    let spoken = verbalize(&truncate_bytes(selected, MAX_SPOKEN_BYTES), options);
    if lines > 1 {
        format!("selected {chars} characters over {lines} lines: {spoken}")
    } else {
        format!("selected {chars} characters: {spoken}")
    }
}

/// Severity for diagnostic announcements.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AnnounceSeverity {
    Hint,
    Info,
    Warning,
    Error,
}

impl AnnounceSeverity {
    pub fn label(self) -> &'static str {
        match self {
            AnnounceSeverity::Hint => "hint",
            AnnounceSeverity::Info => "info",
            AnnounceSeverity::Warning => "warning",
            AnnounceSeverity::Error => "error",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiagnosticToAnnounce {
    pub line: usize,
    pub severity: AnnounceSeverity,
    pub message: String,
}

/// Order diagnostics for speech: summary counts first, then
/// errors before warnings before info, line order within a
/// severity. Capped at `limit` spoken items with the
/// remainder counted, never silently dropped.
pub fn announce_diagnostics(items: &[DiagnosticToAnnounce], limit: usize) -> Vec<String> {
    if items.is_empty() {
        return vec!["no problems".into()];
    }
    let count = |sev: AnnounceSeverity| items.iter().filter(|i| i.severity == sev).count();
    let mut summary_parts = Vec::new();
    for sev in [
        AnnounceSeverity::Error,
        AnnounceSeverity::Warning,
        AnnounceSeverity::Info,
        AnnounceSeverity::Hint,
    ] {
        let n = count(sev);
        if n > 0 {
            summary_parts.push(format!("{n} {}s", sev.label()));
        }
    }
    let mut out = vec![format!(
        "{} problems: {}",
        items.len(),
        summary_parts.join(", ")
    )];
    let mut sorted: Vec<&DiagnosticToAnnounce> = items.iter().collect();
    sorted.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.line.cmp(&b.line))
    });
    for item in sorted.iter().take(limit) {
        out.push(format!(
            "{} on line {}: {}",
            item.severity.label(),
            item.line,
            item.message
        ));
    }
    if sorted.len() > limit {
        out.push(format!("and {} more", sorted.len() - limit));
    }
    out
}

/// Estimated speaking time in seconds at `words_per_minute`
/// (clamped to a sane speech range).
pub fn speaking_seconds(text: &str, words_per_minute: u32) -> f64 {
    let wpm = words_per_minute.clamp(60, 400) as f64;
    let words = text.split_whitespace().take(1_000_000).count() as f64;
    words / wpm * 60.0
}

/// Counts-only summary (safe for audit logs).
pub fn a11y_summary(report: &A11yReport) -> String {
    format!(
        "{} blocks, {} headings, {} links, {} images, {} accessibility issues",
        report.blocks, report.headings, report.links, report.images, report.total_issues
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spell_numbers() {
        assert_eq!(spell_number(0), "zero");
        assert_eq!(spell_number(7), "seven");
        assert_eq!(spell_number(42), "forty-two");
        assert_eq!(spell_number(115), "one hundred fifteen");
        assert_eq!(spell_number(1_000), "one thousand");
        assert_eq!(
            spell_number(1_234_567),
            "one million two hundred thirty-four thousand five hundred sixty-seven"
        );
        assert_eq!(spell_number(-5), "minus five");
        assert_eq!(
            spell_number(1_000_000_000),
            "one zero zero zero zero zero zero zero zero zero"
        );
    }

    #[test]
    fn verbalize_levels() {
        let normal = AnnounceOptions::default();
        assert_eq!(verbalize("Hello, world!", &normal), "Hello world.");
        assert_eq!(
            verbalize("costs 3.50 today", &normal),
            "costs three point five zero today"
        );
        assert_eq!(verbalize("room 007", &normal), "room zero zero seven");
        assert_eq!(verbalize("in 2026", &normal), "in two thousand twenty-six");
        let high = AnnounceOptions::high();
        assert_eq!(
            verbalize("A (b)", &high),
            "capital a open paren b close paren"
        );
        assert_eq!(verbalize("NASA", &high), "n a s a");
        assert_eq!(verbalize("ship it 🚀", &normal), "ship it rocket");
        assert_eq!(verbalize("a\nb", &normal), "a, b");
    }

    #[test]
    fn reading_order_blocks() {
        let text = "# Title\n\nIntro [docs](/d) here.\ncontinued.\n\n- one\n- two\n\n> quoted\n\n```rust\nfn main() {}\n```\n\n| a | b |\n|---|---|\n| 1 | 2 |\n\n![logo](x.png)\n";
        let blocks = reading_order(text, &AnnounceOptions::default());
        let kinds: Vec<BlockKind> = blocks.iter().map(|b| b.kind).collect();
        assert_eq!(
            kinds,
            vec![
                BlockKind::Heading(1),
                BlockKind::Paragraph,
                BlockKind::ListItem,
                BlockKind::ListItem,
                BlockKind::Quote,
                BlockKind::CodeBlock,
                BlockKind::TableRow,
                BlockKind::TableRow,
                BlockKind::Image,
            ]
        );
        assert_eq!(blocks[0].spoken, "heading level 1: Title");
        assert!(
            blocks[1].spoken.contains("link docs"),
            "{}",
            blocks[1].spoken
        );
        assert_eq!(blocks[5].spoken, "code block, rust, 1 line");
        assert_eq!(blocks[7].spoken, "table row: one, two");
        assert_eq!(blocks[8].spoken, "image logo");
        let high = reading_order(text, &AnnounceOptions::high());
        assert!(high[5].spoken.contains("fn main"), "{}", high[5].spoken);
    }

    #[test]
    fn audit_finds_issues() {
        let text = "# \n\n[click here](/x) [](y) [https://example.com](https://example.com)\n\n![](img.png)\n\nTHIS IS A VERY LONG SHOUTING PARAGRAPH INDEED\n\n| a |\n| 1 |\n\n```\ncode\n```\n\n🚀🎉\n";
        let r = audit_accessibility(text);
        assert_eq!(r.issues_of(A11yIssueKind::EmptyHeading), 1);
        assert_eq!(r.issues_of(A11yIssueKind::VagueLinkText), 1);
        assert_eq!(r.issues_of(A11yIssueKind::EmptyLinkText), 1);
        assert_eq!(r.issues_of(A11yIssueKind::BareUrlLinkText), 1);
        assert_eq!(r.issues_of(A11yIssueKind::MissingAltText), 1);
        assert_eq!(r.issues_of(A11yIssueKind::ShoutingParagraph), 1);
        assert_eq!(r.issues_of(A11yIssueKind::TableWithoutHeader), 1);
        assert_eq!(r.issues_of(A11yIssueKind::CodeBlockWithoutLanguage), 1);
        assert_eq!(r.issues_of(A11yIssueKind::EmojiOnlyLine), 1);
        assert!(!r.is_clean());
        let clean = audit_accessibility("# Title\n\n[the guide](/g) and ![logo](x.png)\n");
        assert!(clean.is_clean(), "{:?}", clean.issues);
        assert!(a11y_summary(&clean).contains("0 accessibility issues"));
    }

    #[test]
    fn caret_and_selection() {
        let text = "hello\nWorld peace\n";
        let normal = AnnounceOptions::default();
        assert_eq!(
            announce_caret(text, 6, &normal),
            "line 2, column 1, capital w, word World"
        );
        assert_eq!(
            announce_caret(text, 5, &normal),
            "line 1, column 6, end of line"
        );
        assert_eq!(
            announce_caret(text, 999, &normal),
            "line 3, column 1, end of document"
        );
        assert_eq!(
            announce_selection(text, 0, 5, &normal),
            "selected 5 characters: hello"
        );
        assert_eq!(announce_selection(text, 3, 3, &normal), "no selection");
        // Reversed and mid-char offsets clamp safely.
        assert!(announce_selection("héllo", 5, 1, &normal).starts_with("selected"));
    }

    #[test]
    fn diagnostics_severity_first() {
        let items = vec![
            DiagnosticToAnnounce {
                line: 1,
                severity: AnnounceSeverity::Info,
                message: "fyi".into(),
            },
            DiagnosticToAnnounce {
                line: 9,
                severity: AnnounceSeverity::Error,
                message: "boom".into(),
            },
            DiagnosticToAnnounce {
                line: 3,
                severity: AnnounceSeverity::Error,
                message: "bang".into(),
            },
            DiagnosticToAnnounce {
                line: 2,
                severity: AnnounceSeverity::Warning,
                message: "careful".into(),
            },
        ];
        let spoken = announce_diagnostics(&items, 2);
        assert_eq!(spoken[0], "4 problems: 2 errors, 1 warnings, 1 infos");
        assert_eq!(spoken[1], "error on line 3: bang");
        assert_eq!(spoken[2], "error on line 9: boom");
        assert_eq!(spoken[3], "and 2 more");
        assert_eq!(
            announce_diagnostics(&[], 5),
            vec!["no problems".to_string()]
        );
    }

    #[test]
    fn speaking_time_and_hostile() {
        assert!((speaking_seconds(&"word ".repeat(150), 150) - 60.0).abs() < 0.01);
        assert!(speaking_seconds("x", 10_000) > 0.0, "wpm clamped");
        let _ = verbalize(
            &"\u{1f600}\u{0}((((".repeat(10_000),
            &AnnounceOptions::high(),
        );
        let _ = reading_order(&"# x\n".repeat(10_000), &AnnounceOptions::default());
        let _ = audit_accessibility(&"![](x) ".repeat(10_000));
        assert_eq!(reading_order("", &AnnounceOptions::default()).len(), 0);
    }

    #[test]
    fn proof6_speak_inline_bracket_flood_linear() {
        let text = "[".repeat(200_000);
        let blocks = reading_order(&text, &AnnounceOptions::default());
        assert_eq!(blocks.len(), 1);
        let blocks = reading_order(
            "see [the docs](https://example.invalid) and ![a crab](crab.png)",
            &AnnounceOptions::default(),
        );
        assert!(
            blocks[0].spoken.contains("link the docs"),
            "{}",
            blocks[0].spoken
        );
        assert!(
            blocks[0].spoken.contains("image a crab"),
            "{}",
            blocks[0].spoken
        );
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    #[test]
    fn proof13_spell_number_i64_min_exact() {
        // saturating_neg turned MIN into MAX: "...eight zero seven".
        let s = spell_number(i64::MIN);
        assert!(s.ends_with("eight"), "{s}");
        assert!(!s.ends_with("seven"), "{s}");
    }
    #[test]
    fn proof13_audit_block_cap_sets_truncated() {
        let report = audit_accessibility(&"# x\n".repeat(3_000));
        assert_eq!(report.headings, 3_000);
        assert!(report.truncated, "blocks={} capped silently", report.blocks);
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_a11y_is_clean_respects_truncation() {
        let report = A11yReport {
            truncated: true,
            ..Default::default()
        };
        assert!(!report.is_clean());
    }
}
