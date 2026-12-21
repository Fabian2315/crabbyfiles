//! Lexical find-references + rename preview (Leap-7).
//!
//! Multi-cursor occurrence selection (`multicursor.rs`)
//! selects every copy of the selected text, strings and
//! comments included — right for Ctrl+D, wrong for rename.
//! Renaming `count` must not rewrite `"count"` in a log
//! message or `// count the things` in a comment, must refuse
//! keywords and invalid identifiers, and should show its
//! work before applying. That is this module: a lexical
//! (honestly not semantic — no scope resolution, the LSP
//! client in `lsp.rs` is the semantic path) reference finder
//! with a string/comment classifier per language family, a
//! definition-site guess, and a rename preview that only
//! touches code occurrences.
//!
//! Classification rules by language:
//! - `//` line and `/* */` block comments for the C family
//!   (Rust, JS/TS, C/C++, Go, CSS); `#` for Python/Shell/
//!   TOML/YAML; `<!-- -->` for HTML; Markdown and Plain have
//!   no comments (everything is prose/code).
//! - `'…'`, `"…"`, `` `…` `` strings with backslash escapes
//!   (not in Shell single quotes, where backslash is literal);
//!   Python triple-quoted strings; Rust raw strings
//!   (`r#"…"#`) and char literals are handled so a `'"'` does
//!   not open a phantom string.
//! - An occurrence is a whole identifier: bounded by
//!   non-identifier characters, so `counter` never matches
//!   `count` and `my_count` does not either (`_` is an
//!   identifier character).
//!
//! Bounds: identifier length, reference count (with a
//! truncated flag), and rename output size are capped;
//! scanning is one linear pass.

use crate::Language;

/// Cap on identifier length in chars.
pub const MAX_IDENTIFIER_CHARS: usize = 256;
/// Cap on references returned by one scan.
pub const MAX_REFERENCES: usize = 10_000;
/// Cap on bytes one reference scan examines; beyond it the
/// report is truncated (and rename refuses) instead of
/// classifying an unbounded document per byte.
pub const MAX_REFERENCE_SCAN_BYTES: usize = 4 * 1024 * 1024;

/// Where an occurrence sits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReferenceKind {
    Code,
    InString,
    InComment,
}

/// One occurrence of an identifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reference {
    /// Byte range of the occurrence.
    pub range: (usize, usize),
    /// 0-based line / char column of the start.
    pub line: usize,
    pub col: usize,
    pub kind: ReferenceKind,
    /// Heuristic: the occurrence looks like a declaration
    /// site (`fn name`, `let name`, `class name`, …). A
    /// guess, labelled as one — lexical analysis cannot
    /// know.
    pub is_definition_guess: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReferenceReport {
    pub references: Vec<Reference>,
    pub truncated: bool,
}

impl ReferenceReport {
    pub fn code_count(&self) -> usize {
        self.references
            .iter()
            .filter(|r| r.kind == ReferenceKind::Code)
            .count()
    }
    pub fn string_count(&self) -> usize {
        self.references
            .iter()
            .filter(|r| r.kind == ReferenceKind::InString)
            .count()
    }
    pub fn comment_count(&self) -> usize {
        self.references
            .iter()
            .filter(|r| r.kind == ReferenceKind::InComment)
            .count()
    }
}

pub fn is_identifier_start(ch: char) -> bool {
    ch.is_alphabetic() || ch == '_'
}

pub fn is_identifier_char(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

/// A syntactically valid identifier for `lang` that is not a
/// keyword. (Keywords come from the highlighter's tables —
/// the same list the editor already treats as reserved.)
pub fn is_valid_identifier(name: &str, lang: Language) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if is_identifier_start(c) => {}
        _ => return false,
    }
    if name.chars().count() > MAX_IDENTIFIER_CHARS {
        return false;
    }
    if !chars.all(is_identifier_char) {
        return false;
    }
    !lang.keywords().contains(&name)
}

/// The identifier at byte `offset` (caret on or directly
/// after it), as `(range, name)`.
pub fn identifier_at(text: &str, offset: usize) -> Option<((usize, usize), String)> {
    let mut at = offset.min(text.len());
    while at > 0 && !text.is_char_boundary(at) {
        at -= 1;
    }
    // If the caret is just past an identifier, use that one.
    let probe = if at < text.len() && text[at..].chars().next().is_some_and(is_identifier_char) {
        at
    } else if at > 0 {
        let prev = text[..at].char_indices().next_back().map(|(i, _)| i)?;
        if text[prev..].chars().next().is_some_and(is_identifier_char) {
            prev
        } else {
            return None;
        }
    } else {
        return None;
    };
    let mut start = probe;
    for (i, c) in text[..probe].char_indices().rev() {
        if is_identifier_char(c) {
            start = i;
        } else {
            break;
        }
    }
    let mut end = probe;
    for (i, c) in text[probe..].char_indices() {
        if is_identifier_char(c) {
            end = probe + i + c.len_utf8();
        } else {
            break;
        }
    }
    if start == end {
        return None;
    }
    let name = &text[start..end];
    if name.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        return None; // a number, not an identifier
    }
    Some(((start, end), name.to_string()))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Region {
    Code,
    Str,
    Comment,
}

/// Classify every byte of `text` as code/string/comment.
/// One linear pass; multi-byte chars get one region per byte
/// (callers only index at char boundaries).
fn classify(text: &str, lang: Language) -> Vec<Region> {
    let bytes = text.as_bytes();
    let mut regions = vec![Region::Code; text.len()];
    let hash_comments = matches!(
        lang,
        Language::Python | Language::Shell | Language::Toml | Language::Yaml
    );
    let slash_comments = matches!(
        lang,
        Language::Rust
            | Language::JavaScript
            | Language::TypeScript
            | Language::C
            | Language::Cpp
            | Language::Go
            | Language::Css
    );
    let mut i = 0usize;
    let mark = |regions: &mut Vec<Region>, from: usize, to: usize, region: Region| {
        // Slice fill, not take/skip from the start: the old
        // form rescanned the prefix for every string/comment
        // span, quadratic on span-dense text.
        let to = to.min(text.len());
        if from < to {
            regions[from..to].fill(region);
        }
    };
    while i < text.len() {
        let rest = &text[i..];
        let ch = rest.chars().next().unwrap();
        // Comments.
        if slash_comments && rest.starts_with("//") {
            let end = rest.find('\n').map_or(text.len(), |j| i + j);
            mark(&mut regions, i, end, Region::Comment);
            i = end;
            continue;
        }
        if slash_comments && rest.starts_with("/*") {
            // Rust block comments nest; others do not.
            let end = if lang == Language::Rust {
                let mut depth = 0usize;
                let mut j = i;
                // Compare bytes, never text[j..]: j advances
                // bytewise through multibyte chars inside the
                // comment, where slicing panics mid-char.
                while j < text.len() {
                    if bytes[j] == b'/' && bytes.get(j + 1) == Some(&b'*') {
                        depth += 1;
                        j += 2;
                    } else if bytes[j] == b'*' && bytes.get(j + 1) == Some(&b'/') {
                        depth -= 1;
                        j += 2;
                        if depth == 0 {
                            break;
                        }
                    } else {
                        j += 1;
                    }
                }
                j
            } else {
                rest[2..].find("*/").map_or(text.len(), |j| i + 2 + j + 2)
            };
            mark(&mut regions, i, end, Region::Comment);
            i = end;
            continue;
        }
        if hash_comments && ch == '#' {
            // A `#` inside a word (URL fragment in TOML value
            // is still a comment in TOML; in shell `a#b` is a
            // word). Shell only comments at a word boundary.
            let boundary = i == 0
                || bytes[i - 1].is_ascii_whitespace()
                || matches!(bytes[i - 1], b';' | b'|' | b'&' | b'(');
            if lang != Language::Shell || boundary {
                let end = rest.find('\n').map_or(text.len(), |j| i + j);
                mark(&mut regions, i, end, Region::Comment);
                i = end;
                continue;
            }
        }
        if lang == Language::Html && rest.starts_with("<!--") {
            let end = rest[4..].find("-->").map_or(text.len(), |j| i + 4 + j + 3);
            mark(&mut regions, i, end, Region::Comment);
            i = end;
            continue;
        }
        // Rust raw strings: r"…" r#"…"# r##"…"##
        if lang == Language::Rust && ch == 'r' {
            let after = &rest[1..];
            let hashes = after.bytes().take_while(|b| *b == b'#').count();
            if after[hashes..].starts_with('"') {
                let body_start = i + 1 + hashes + 1;
                // Find quote + `hashes` '#' by byte scan:
                // building/searching a closer string of hostile
                // length (r####...#) was unbounded allocation.
                let bytes = text.as_bytes();
                let mut end = text.len();
                let mut j = body_start;
                while j < text.len() {
                    if bytes[j] == b'"'
                        && bytes[j + 1..].iter().take_while(|b| **b == b'#').count() >= hashes
                    {
                        end = j + 1 + hashes;
                        break;
                    }
                    j += 1;
                }
                mark(&mut regions, i, end, Region::Str);
                i = end;
                continue;
            }
        }
        // Python triple-quoted strings.
        if lang == Language::Python && (rest.starts_with("\"\"\"") || rest.starts_with("'''")) {
            let quote = &rest[..3];
            let end = rest[3..].find(quote).map_or(text.len(), |j| i + 3 + j + 3);
            mark(&mut regions, i, end, Region::Str);
            i = end;
            continue;
        }
        // Rust char literal: 'x', '\n', '\'' — but not a
        // lifetime ('a, 'static). A char literal closes
        // within a few chars; a lifetime does not.
        if lang == Language::Rust && ch == '\'' {
            if let Some(end) = rust_char_literal_end(text, i) {
                mark(&mut regions, i, end, Region::Str);
                i = end;
                continue;
            }
            i += 1;
            continue;
        }
        // JS/TS regex literals: classified as code, rename
        // rewrote /count/ and a quote inside a regex opened a
        // phantom string (proof13). A `/` starts a regex
        // only in expression position: after an operator,
        // opener, comma/semicolon, or a keyword like return;
        // after an identifier/number/closer it is division.
        if matches!(lang, Language::JavaScript | Language::TypeScript) && ch == '/' {
            let before = text[..i].trim_end();
            let prev_word: String = before
                .chars()
                .rev()
                .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '$')
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            let expression_position = before.is_empty()
                || matches!(
                    prev_word.as_str(),
                    "return"
                        | "typeof"
                        | "case"
                        | "in"
                        | "of"
                        | "new"
                        | "delete"
                        | "void"
                        | "instanceof"
                        | "yield"
                        | "await"
                        | "else"
                        | "do"
                )
                || (prev_word.is_empty()
                    && !before.ends_with("++")
                    && !before.ends_with("--")
                    && before
                        .chars()
                        .last()
                        .is_some_and(|c| !matches!(c, ')' | ']' | '}')));
            if expression_position {
                // Scan to the closing unescaped `/` outside a
                // character class; a newline ends it
                // (unterminated regex is not a literal).
                let mut j = i + 1;
                let mut in_class = false;
                let mut closed = false;
                while j < text.len() {
                    let c = text[j..].chars().next().unwrap();
                    match c {
                        '\\' => {
                            j += 1 + text[j + 1..].chars().next().map_or(0, |c| c.len_utf8());
                            continue;
                        }
                        '[' => in_class = true,
                        ']' => in_class = false,
                        '/' if !in_class => {
                            j += 1;
                            closed = true;
                            break;
                        }
                        '\n' => break,
                        _ => {}
                    }
                    j += c.len_utf8();
                }
                if closed {
                    // Flags.
                    while j < text.len()
                        && text[j..]
                            .chars()
                            .next()
                            .is_some_and(|c| c.is_ascii_alphabetic())
                    {
                        j += 1;
                    }
                    mark(&mut regions, i, j.min(text.len()), Region::Str);
                    i = j.min(text.len());
                    continue;
                }
            }
            i += 1;
            continue;
        }
        // Ordinary strings.
        let quote = match ch {
            '"' => Some('"'),
            '\'' if lang != Language::Rust => Some('\''),
            '`' if matches!(
                lang,
                Language::JavaScript | Language::TypeScript | Language::Shell
            ) =>
            {
                Some('`')
            }
            _ => None,
        };
        if let Some(q) = quote {
            // In prose languages quotes are punctuation, not
            // string delimiters.
            if matches!(lang, Language::Plain | Language::Markdown) {
                i += ch.len_utf8();
                continue;
            }
            let escapes = !(lang == Language::Shell && q == '\'');
            let mut j = i + 1;
            while j < text.len() {
                let c = text[j..].chars().next().unwrap();
                if escapes && c == '\\' {
                    j += 1 + text[j + 1..].chars().next().map_or(0, |c| c.len_utf8());
                    continue;
                }
                if c == q {
                    j += 1;
                    break;
                }
                if c == '\n' && q != '`' {
                    break; // unterminated: string ends at EOL
                }
                j += c.len_utf8();
            }
            mark(&mut regions, i, j.min(text.len()), Region::Str);
            i = j.min(text.len());
            continue;
        }
        i += ch.len_utf8();
    }
    regions
}

/// End (past the closing quote) of a Rust char literal at
/// `i`, or `None` when it is a lifetime.
fn rust_char_literal_end(text: &str, i: usize) -> Option<usize> {
    let rest = &text[i + 1..];
    let mut chars = rest.char_indices();
    let (_, first) = chars.next()?;
    if first == '\\' {
        // Escape: \n, \', \u{1F980}, …
        let (_, second) = chars.next()?;
        let mut end = i + 1 + 1 + second.len_utf8();
        if second == 'u' && text[end..].starts_with('{') {
            // Bounded: a real \u{…} escape is at most 8 bytes;
            // searching to EOF per '\u{' was quadratic, and
            // slicing past EOF panicked on truncated input.
            let window = &text[end..(end + 10).min(text.len())];
            end += window.find('}').map(|j| j + 1)?;
        } else if second == 'x' {
            end += 2;
        }
        if end <= text.len() && text[end..].starts_with('\'') {
            Some(end + 1)
        } else {
            None
        }
    } else if first == '\'' {
        None // '' is not a char literal
    } else {
        let end = i + 1 + first.len_utf8();
        if text[end..].starts_with('\'') {
            Some(end + 1)
        } else {
            None
        }
    }
}

const DEFINITION_KEYWORDS: &[&str] = &[
    "fn",
    "def",
    "class",
    "struct",
    "enum",
    "trait",
    "interface",
    "type",
    "let",
    "const",
    "var",
    "function",
    "func",
    "impl",
    "mod",
    "namespace",
    "record",
    "object",
    "val",
    "mut",
];

fn is_definition_guess(text: &str, start: usize, prev_word: &str, line_has_non_ws: bool) -> bool {
    // The identifier-ish word immediately before, plus
    // `name =` at line start for Python/YAML-ish assignment
    // definitions. Both facts come from the caller's
    // incremental cursor: rescanning the whitespace run
    // before each reference (trim_end + line-prefix trim)
    // was quadratic on a space flood with many references.
    if DEFINITION_KEYWORDS.contains(&prev_word) {
        return true;
    }
    // `pub fn name` — prev word is fn, covered. `let mut name`
    // — prev is mut, covered.
    if !line_has_non_ws {
        let after = text[start..]
            .trim_start_matches(is_identifier_char)
            .trim_start();
        if after.starts_with('=') && !after.starts_with("==") {
            return true;
        }
    }
    false
}

/// Every whole-identifier occurrence of `name` in `text`,
/// classified code/string/comment. `name` need not be a
/// valid identifier for searching (a keyword can be
/// searched), but empty/oversized names return no results.
pub fn find_references(text: &str, name: &str, lang: Language) -> ReferenceReport {
    let mut report = ReferenceReport::default();
    if name.is_empty() || name.chars().count() > MAX_IDENTIFIER_CHARS {
        return report;
    }
    let scan_end = {
        let mut end = text.len().min(MAX_REFERENCE_SCAN_BYTES);
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        end
    };
    if scan_end < text.len() {
        report.truncated = true;
    }
    let text = &text[..scan_end];
    let regions = classify(text, lang);
    let mut search_from = 0usize;
    // Incremental (byte pos, line, col, line_start) cursor:
    // recounting newlines/columns over the whole prefix per
    // reference was quadratic.
    let mut cursor = (0usize, 0usize, 0usize, 0usize);
    // Definition-guess facts maintained by the same cursor:
    // whether the current line has non-whitespace before the
    // cursor, and the last completed identifier word.
    let mut line_has_non_ws = false;
    let mut last_word = String::new();
    let mut current_word = String::new();
    while let Some(found) = text[search_from..].find(name) {
        let start = search_from + found;
        let end = start + name.len();
        search_from = end;
        let before_ok = text[..start]
            .chars()
            .next_back()
            .is_none_or(|c| !is_identifier_char(c));
        let after_ok = text[end..]
            .chars()
            .next()
            .is_none_or(|c| !is_identifier_char(c));
        if !before_ok || !after_ok {
            continue;
        }
        if report.references.len() >= MAX_REFERENCES {
            report.truncated = true;
            break;
        }
        let kind = match regions.get(start) {
            Some(Region::Str) => ReferenceKind::InString,
            Some(Region::Comment) => ReferenceKind::InComment,
            _ => ReferenceKind::Code,
        };
        while cursor.0 < start {
            let ch = text[cursor.0..].chars().next().unwrap_or('\0');
            cursor.0 += ch.len_utf8();
            if is_identifier_char(ch) {
                if current_word.len() < 64 {
                    current_word.push(ch);
                }
            } else if !current_word.is_empty() {
                last_word = std::mem::take(&mut current_word);
            }
            if ch == '\n' {
                cursor.1 += 1;
                cursor.2 = 0;
                cursor.3 = cursor.0;
                line_has_non_ws = false;
            } else {
                cursor.2 += 1;
                if !ch.is_whitespace() {
                    line_has_non_ws = true;
                }
            }
        }
        let (line, col, _line_start) = (cursor.1, cursor.2, cursor.3);
        report.references.push(Reference {
            range: (start, end),
            line,
            col,
            kind,
            is_definition_guess: kind == ReferenceKind::Code
                && is_definition_guess(text, start, &last_word, line_has_non_ws),
        });
    }
    report
}

/// Next code reference after byte `offset`, wrapping.
pub fn next_reference<'a>(report: &'a ReferenceReport, offset: usize) -> Option<&'a Reference> {
    report
        .references
        .iter()
        .find(|r| r.kind == ReferenceKind::Code && r.range.0 > offset)
        .or_else(|| {
            report
                .references
                .iter()
                .find(|r| r.kind == ReferenceKind::Code)
        })
}

/// Previous code reference before byte `offset`, wrapping.
pub fn prev_reference<'a>(report: &'a ReferenceReport, offset: usize) -> Option<&'a Reference> {
    report
        .references
        .iter()
        .rev()
        .find(|r| r.kind == ReferenceKind::Code && r.range.0 < offset)
        .or_else(|| {
            report
                .references
                .iter()
                .rev()
                .find(|r| r.kind == ReferenceKind::Code)
        })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RenameError {
    InvalidOldName,
    KeywordOldName,
    NameCollision,
    InvalidNewName,
    KeywordNewName,
    SameName,
    NoCodeReferences,
    TooManyReferences,
}

impl std::fmt::Display for RenameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let msg = match self {
            RenameError::InvalidOldName => "old name is not a valid identifier",
            RenameError::KeywordOldName => "old name is a keyword in this language",
            RenameError::NameCollision => "new name already exists as an identifier in the text",
            RenameError::InvalidNewName => "new name is not a valid identifier",
            RenameError::KeywordNewName => "new name is a keyword in this language",
            RenameError::SameName => "new name is the same as the old name",
            RenameError::NoCodeReferences => "no code occurrences to rename",
            RenameError::TooManyReferences => "too many occurrences to rename safely",
        };
        write!(f, "{msg}")
    }
}
impl std::error::Error for RenameError {}

/// A rename that has not been applied: the edits, the
/// resulting text, and what was deliberately skipped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenamePreview {
    /// `(range, replacement)` edits in document order.
    pub edits: Vec<((usize, usize), String)>,
    pub new_text: String,
    pub skipped_in_strings: usize,
    pub skipped_in_comments: usize,
}

/// Preview renaming `old` to `new` in `text`: code
/// occurrences only; string/comment occurrences are counted
/// as skipped, never rewritten. Refuses invalid/keyword new
/// names and truncated reference scans.
pub fn rename_preview(
    text: &str,
    old: &str,
    new: &str,
    lang: Language,
) -> Result<RenamePreview, RenameError> {
    if old == new {
        return Err(RenameError::SameName);
    }
    // The old name needs the same validation as the new:
    // renaming a keyword or a phrase rewrote syntax, not a
    // symbol. (Searching for a keyword stays legal in
    // find_references; only rename refuses it.)
    if lang.keywords().contains(&old) {
        return Err(RenameError::KeywordOldName);
    }
    if !is_valid_identifier(old, lang) {
        return Err(RenameError::InvalidOldName);
    }
    if lang.keywords().contains(&new) {
        return Err(RenameError::KeywordNewName);
    }
    if !is_valid_identifier(new, lang) {
        return Err(RenameError::InvalidNewName);
    }
    let report = find_references(text, old, lang);
    if report.truncated {
        return Err(RenameError::TooManyReferences);
    }
    let code: Vec<&Reference> = report
        .references
        .iter()
        .filter(|r| r.kind == ReferenceKind::Code)
        .collect();
    if code.is_empty() {
        return Err(RenameError::NoCodeReferences);
    }
    // Renaming onto an existing code identifier would create
    // duplicate/captured bindings; this lexical preview
    // cannot prove the scopes are disjoint, so refuse.
    let collision = find_references(text, new, lang);
    if collision
        .references
        .iter()
        .any(|r| r.kind == ReferenceKind::Code)
    {
        return Err(RenameError::NameCollision);
    }
    if collision.truncated {
        return Err(RenameError::TooManyReferences);
    }
    let mut new_text = String::with_capacity(text.len() + code.len() * new.len());
    let mut cursor = 0usize;
    let mut edits = Vec::with_capacity(code.len());
    for reference in &code {
        new_text.push_str(&text[cursor..reference.range.0]);
        new_text.push_str(new);
        cursor = reference.range.1;
        edits.push((reference.range, new.to_string()));
    }
    new_text.push_str(&text[cursor..]);
    Ok(RenamePreview {
        edits,
        new_text,
        skipped_in_strings: report.string_count(),
        skipped_in_comments: report.comment_count(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifier_at_caret() {
        let text = "let count = counter + 1;";
        assert_eq!(identifier_at(text, 5).unwrap().1, "count");
        assert_eq!(identifier_at(text, 9).unwrap().1, "count"); // just past
        assert_eq!(identifier_at(text, 13).unwrap().1, "counter");
        assert!(identifier_at(text, 10).is_none()); // space/= area
        assert!(identifier_at("x = 42;", 5).is_none()); // number
        assert!(identifier_at("", 0).is_none());
        assert_eq!(identifier_at("🦀 crab", 6).unwrap().1, "crab");
    }

    #[test]
    fn valid_identifier_rules() {
        assert!(is_valid_identifier("count", Language::Rust));
        assert!(is_valid_identifier("_count2", Language::Rust));
        assert!(!is_valid_identifier("2count", Language::Rust));
        assert!(!is_valid_identifier("my-count", Language::Rust));
        assert!(!is_valid_identifier("", Language::Rust));
        assert!(!is_valid_identifier("fn", Language::Rust));
        assert!(is_valid_identifier("fn", Language::Python));
        assert!(!is_valid_identifier("def", Language::Python));
    }

    #[test]
    fn references_classify_strings_and_comments() {
        let text =
            "let count = 0; // count here\nprintln!(\"count = {}\", count);\ncounter += count;\n";
        let report = find_references(text, "count", Language::Rust);
        assert_eq!(report.code_count(), 3);
        assert_eq!(report.comment_count(), 1);
        assert_eq!(report.string_count(), 1);
        // `counter` is not an occurrence.
        assert!(report
            .references
            .iter()
            .all(|r| &text[r.range.0..r.range.1] == "count"));
        // Definition guess on the let binding only.
        let defs: Vec<_> = report
            .references
            .iter()
            .filter(|r| r.is_definition_guess)
            .collect();
        assert_eq!(defs.len(), 1);
        assert_eq!(defs[0].line, 0);
    }

    #[test]
    fn python_comments_and_triple_strings() {
        let text = "count = 1  # count\ns = '''count\ncount'''\nprint(count)\n";
        let report = find_references(text, "count", Language::Python);
        assert_eq!(report.code_count(), 2);
        assert_eq!(report.comment_count(), 1);
        assert_eq!(report.string_count(), 2);
    }

    #[test]
    fn rust_raw_strings_chars_and_lifetimes() {
        let text =
            "let s = r#\"count\"#; let c = '\"'; let count = 1; fn f<'a>(x: &'a str) { count; }\n";
        let report = find_references(text, "count", Language::Rust);
        assert_eq!(report.string_count(), 1);
        assert_eq!(report.code_count(), 2);
        // The '"' char literal must not open a string that
        // swallows the rest of the line.
        let text = "let c = '\"'; count();\n";
        assert_eq!(
            find_references(text, "count", Language::Rust).code_count(),
            1
        );
        // Nested block comments.
        let text = "/* outer /* count */ still comment */ count();\n";
        let report = find_references(text, "count", Language::Rust);
        assert_eq!(report.comment_count(), 1);
        assert_eq!(report.code_count(), 1);
    }

    #[test]
    fn shell_hash_rules() {
        let text = "echo a#b # count\ncount=1; echo $count\n";
        let report = find_references(text, "count", Language::Shell);
        assert_eq!(report.comment_count(), 1);
        assert_eq!(report.code_count(), 2);
    }

    #[test]
    fn html_comments() {
        let text = "<!-- count --><p>count</p>\n";
        let report = find_references(text, "count", Language::Html);
        assert_eq!(report.comment_count(), 1);
        assert_eq!(report.code_count(), 1);
    }

    #[test]
    fn rename_preview_skips_strings_and_comments() {
        let text = "let count = 0; // count\nlog(\"count\"); count += 1;\n";
        let preview = rename_preview(text, "count", "total", Language::Rust).unwrap();
        assert_eq!(
            preview.new_text,
            "let total = 0; // count\nlog(\"count\"); total += 1;\n"
        );
        assert_eq!(preview.edits.len(), 2);
        assert_eq!(preview.skipped_in_strings, 1);
        assert_eq!(preview.skipped_in_comments, 1);
    }

    #[test]
    fn rename_refusals() {
        assert_eq!(
            rename_preview("let a = 1;", "a", "a", Language::Rust),
            Err(RenameError::SameName)
        );
        assert_eq!(
            rename_preview("let a = 1;", "a", "fn", Language::Rust),
            Err(RenameError::KeywordNewName)
        );
        assert_eq!(
            rename_preview("let a = 1;", "a", "2b", Language::Rust),
            Err(RenameError::InvalidNewName)
        );
        assert_eq!(
            rename_preview("let a = 1;", "missing", "b", Language::Rust),
            Err(RenameError::NoCodeReferences)
        );
        // Only in a string: nothing to rename.
        assert_eq!(
            rename_preview("log(\"count\");", "count", "total", Language::Rust),
            Err(RenameError::NoCodeReferences)
        );
    }

    #[test]
    fn navigation_wraps_over_code_only() {
        let text = "count(); // count\ncount();\n";
        let report = find_references(text, "count", Language::Rust);
        assert_eq!(next_reference(&report, 0).unwrap().line, 1);
        assert_eq!(next_reference(&report, 100).unwrap().line, 0);
        assert_eq!(prev_reference(&report, 100).unwrap().line, 1);
        assert_eq!(prev_reference(&report, 0).unwrap().line, 1);
    }

    #[test]
    fn definition_guesses() {
        let text = "fn compute() {}\nlet value = compute();\nclass Widget {}\n";
        assert!(find_references(text, "compute", Language::Rust).references[0].is_definition_guess);
        assert!(
            !find_references(text, "compute", Language::Rust).references[1].is_definition_guess
        );
        let text = "total = 0\nprint(total)\n";
        let report = find_references(text, "total", Language::Python);
        assert!(report.references[0].is_definition_guess);
        assert!(!report.references[1].is_definition_guess);
    }

    #[test]
    fn bounds() {
        assert!(find_references("count count", "", Language::Rust)
            .references
            .is_empty());
        let text = "x ".repeat(MAX_REFERENCES + 10);
        let report = find_references(&text, "x", Language::Plain);
        assert_eq!(report.references.len(), MAX_REFERENCES);
        assert!(report.truncated);
        assert_eq!(
            rename_preview(&text, "x", "y", Language::Plain),
            Err(RenameError::TooManyReferences)
        );
    }
    #[test]
    fn proof4_truncated_char_literal_and_scan_cap() {
        // '\x at EOF used to slice past the end.
        let r = find_references("let c = '\\x", "c", Language::Rust);
        assert_eq!(r.code_count(), 1);
        let r = find_references("let c = '\\u{", "c", Language::Rust);
        assert_eq!(r.code_count(), 1);
        // Scan is capped and truncation is explicit, so rename refuses.
        let mut text = "count ".to_string();
        text.push_str(&"x ".repeat(3_000_000));
        text.push_str("count");
        let r = find_references(&text, "count", Language::Rust);
        assert!(r.truncated);
        assert_eq!(
            rename_preview(&text, "count", "total", Language::Rust),
            Err(RenameError::TooManyReferences)
        );
    }
    #[test]
    fn proof7_block_comment_multibyte_does_not_panic() {
        // The nested-block-comment scan advanced byte-by-byte and
        // sliced text[j..], panicking mid-char on any multibyte
        // char inside a Rust block comment.
        let r = find_references(
            "/* café 🦀 /* nested é */ still */ count",
            "count",
            Language::Rust,
        );
        assert_eq!(r.code_count(), 1);
        let r = find_references("/* ééé count */ count", "count", Language::Rust);
        assert_eq!((r.code_count(), r.comment_count()), (1, 1));
    }
    #[test]
    fn proof8_references_space_flood_and_rename_old_validation() {
        // Definition guess rescanned the leading-whitespace
        // run (and trim_end over it) per reference.
        let text = " ".repeat(2_000_000) + &"count ".repeat(10_000);
        let report = find_references(&text, "count", Language::Rust);
        assert_eq!(report.references.len(), 10_000);
        // Rename validated only the new name: keywords and
        // phrases as `old` were rewritten, and renaming onto
        // an existing identifier succeeded.
        assert!(rename_preview("fn main() {}", "fn", "go", Language::Rust).is_err());
        assert!(rename_preview("let count = 1;", "let count", "var", Language::Rust).is_err());
        assert!(rename_preview(
            "let count = 1; let total = 2; count;",
            "count",
            "total",
            Language::Rust
        )
        .is_err());
        assert!(rename_preview("let count = 1; count;", "count", "total", Language::Rust).is_ok());
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    #[test]
    fn proof13_js_regex_literal_not_renamed() {
        let preview = rename_preview(
            "let r = /count/; count;",
            "count",
            "total",
            Language::JavaScript,
        )
        .unwrap();
        assert_eq!(preview.edits.len(), 1, "{preview:?}");
        assert_eq!(preview.new_text, "let r = /count/; total;");
        // Division is still code.
        let preview = rename_preview(
            "let q = total / count; count;",
            "count",
            "n",
            Language::JavaScript,
        )
        .unwrap();
        assert_eq!(preview.new_text, "let q = total / n; n;");
    }
}
