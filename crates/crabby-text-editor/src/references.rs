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
//!   not open a phantom string; Go backtick raw strings are
//!   strings. Interpolation expressions inside strings are
//!   code, not string content: Rust format captures
//!   (`println!("{count}")`), Python f-string braces, JS
//!   template `${…}`, and Shell `$name`/`${…}`/`$(…)` in
//!   double quotes (proof24).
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

// ---- interpolation carving (proof24) ----
//
// A string span is marked Str whole, then interpolation
// expressions inside it are carved back to Code so rename
// binds them: Rust format captures, Python f-string
// braces, JS template `${…}`, Shell `$name`/`${…}`/`$(…)`
// in double quotes. Literal parts stay Str.

fn fill_region(regions: &mut [Region], from: usize, to: usize, region: Region) {
    let to = to.min(regions.len());
    if from < to {
        regions[from..to].fill(region);
    }
}

/// End past the closing quote of the quoted span at `i`
/// (or at the newline/EOF when unterminated).
fn skip_quoted(text: &str, i: usize, quote: char) -> usize {
    let mut j = i + quote.len_utf8();
    while j < text.len() {
        let c = text[j..].chars().next().unwrap();
        if c == '\\' {
            j += 1 + text[j + 1..].chars().next().map_or(0, |c| c.len_utf8());
            continue;
        }
        if c == quote {
            return j + c.len_utf8();
        }
        if c == '\n' {
            return j;
        }
        j += c.len_utf8();
    }
    text.len()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BraceFlavor {
    JavaScript,
    Python,
    Shell,
}

/// End past the `}` matching the `{` at `open`, skipping
/// quoted spans (and JS templates/comments). Depth-capped
/// recursion for hostile nesting.
fn brace_span_end(text: &str, open: usize, flavor: BraceFlavor, depth: usize) -> Option<usize> {
    let mut braces = 0usize;
    let mut j = open;
    while j < text.len() {
        let c = text[j..].chars().next().unwrap();
        match c {
            '"' | '\'' => {
                j = if flavor == BraceFlavor::Shell && c == '\'' {
                    // Shell single quotes: no escapes.
                    text[j + 1..]
                        .find('\'')
                        .map_or(text.len(), |e| j + 1 + e + 1)
                } else {
                    skip_quoted(text, j, c)
                };
                continue;
            }
            '`' if flavor == BraceFlavor::JavaScript => {
                j = template_end(text, j, depth + 1);
                continue;
            }
            '/' if flavor == BraceFlavor::JavaScript && text[j..].starts_with("//") => {
                j = text[j..].find('\n').map_or(text.len(), |e| j + e);
                continue;
            }
            '/' if flavor == BraceFlavor::JavaScript && text[j..].starts_with("/*") => {
                j = text[j + 2..]
                    .find("*/")
                    .map_or(text.len(), |e| j + 2 + e + 2);
                continue;
            }
            '\\' if flavor != BraceFlavor::Shell => {
                j += 1 + text[j + 1..].chars().next().map_or(0, |c| c.len_utf8());
                continue;
            }
            '{' => braces += 1,
            '}' => {
                braces -= 1;
                if braces == 0 {
                    return Some(j + 1);
                }
            }
            _ => {}
        }
        j += c.len_utf8();
    }
    None
}

/// End past the closing backtick of the JS template at
/// `start`, honouring `${…}` nesting.
fn template_end(text: &str, start: usize, depth: usize) -> usize {
    if depth > 32 {
        // Hostile nesting: resync at the next backtick.
        return text[start + 1..]
            .find('`')
            .map_or(text.len(), |e| start + 1 + e + 1);
    }
    let mut j = start + 1;
    while j < text.len() {
        let c = text[j..].chars().next().unwrap();
        match c {
            '\\' => {
                j += 1 + text[j + 1..].chars().next().map_or(0, |c| c.len_utf8());
                continue;
            }
            '`' => return j + 1,
            '$' if text[j..].starts_with("${") => {
                match brace_span_end(text, j + 1, BraceFlavor::JavaScript, depth) {
                    Some(end) => {
                        j = end;
                        continue;
                    }
                    None => return text.len(),
                }
            }
            _ => {}
        }
        j += c.len_utf8();
    }
    text.len()
}

/// Re-mark string/comment spans inside an interpolation
/// expression (already carved Code) back to Str/Comment,
/// recursing into nested templates/f-strings.
fn mark_expr_literals(
    regions: &mut [Region],
    text: &str,
    from: usize,
    to: usize,
    flavor: BraceFlavor,
    depth: usize,
) {
    if depth > 32 {
        return;
    }
    let mut j = from;
    while j < to {
        let c = text[j..].chars().next().unwrap();
        match c {
            '"' | '\'' => {
                let end = skip_quoted(text, j, c).min(to);
                fill_region(regions, j, end, Region::Str);
                if flavor == BraceFlavor::Python {
                    if let Some(prefix) = python_prefix(text, j) {
                        if prefix.contains('f') && end > j + 1 {
                            let closed = text[..end].ends_with(c);
                            let body_end = if closed { end - 1 } else { end };
                            carve_python_fstring(regions, text, j + 1, body_end, depth + 1);
                        }
                    }
                }
                j = end.max(j + 1);
                continue;
            }
            '`' if flavor == BraceFlavor::JavaScript => {
                let end = template_end(text, j, depth).min(to);
                fill_region(regions, j, end, Region::Str);
                carve_js_template(regions, text, j, end, depth + 1);
                j = end.max(j + 1);
                continue;
            }
            '/' if flavor == BraceFlavor::JavaScript && text[j..].starts_with("//") => {
                let end = text[j..to].find('\n').map_or(to, |e| j + e);
                fill_region(regions, j, end, Region::Comment);
                j = end.max(j + 1);
                continue;
            }
            '/' if flavor == BraceFlavor::JavaScript && text[j..].starts_with("/*") => {
                let end = text[j + 2..to].find("*/").map_or(to, |e| j + 2 + e + 2);
                fill_region(regions, j, end, Region::Comment);
                j = end.max(j + 1);
                continue;
            }
            _ => {}
        }
        j += c.len_utf8();
    }
}

/// Python string prefix immediately before the quote at
/// `quote_idx` (`f`, `rb`, …), lowercased, when it is a
/// valid prefix standing alone.
fn python_prefix(text: &str, quote_idx: usize) -> Option<String> {
    let before = &text[..quote_idx];
    let run_len = before
        .bytes()
        .rev()
        .take_while(|b| b.is_ascii_alphabetic())
        .count();
    if run_len == 0 || run_len > 3 {
        return None;
    }
    let run = &before[before.len() - run_len..];
    if !run
        .bytes()
        .all(|b| matches!(b.to_ascii_lowercase(), b'r' | b'b' | b'f' | b'u'))
    {
        return None;
    }
    if before[..before.len() - run_len]
        .chars()
        .next_back()
        .is_some_and(|c| is_identifier_char(c) || c == '.')
    {
        return None;
    }
    Some(run.to_ascii_lowercase())
}

/// Is the Rust string at `start` a format string (first
/// argument of a macro invocation, or the argument after
/// the first comma for `write!`/`assert!`-shaped macros)?
/// A plain `let s = "{count}";` is not interpolation.
fn rust_format_context(text: &str, start: usize) -> bool {
    // Allowlist (proof25): any macro's first string argument
    // used to count as a format string, so
    // `assert_eq!("{count}", other)` had its literal
    // rewritten. Only known format macros interpolate;
    // unknown macros are treated as plain literals, which
    // is the safe direction for rename.
    const FORMAT_FIRST: &[&str] = &[
        "println",
        "print",
        "eprintln",
        "eprint",
        "format",
        "format_args",
        "panic",
        "todo",
        "unimplemented",
        "unreachable",
        "info",
        "warn",
        "error",
        "debug",
        "trace",
        "bail",
        "anyhow",
    ];
    const FORMAT_AFTER_COMMA: &[&str] = &[
        "write",
        "writeln",
        "assert",
        "debug_assert",
        "assert_eq",
        "assert_ne",
        "debug_assert_eq",
        "debug_assert_ne",
    ];
    // Main's denylist, kept as a guard on the allowlist
    // above (union): these never interpolate.
    const NON_FORMAT: &[&str] = &[
    const NON_FORMAT: &[&str] = &[
        "concat",
        "include_str",
        "include_bytes",
        "env",
        "option_env",
        "cfg",
        "matches",
        "vec",
        "macro_rules",
        "thread_local",
        "lazy_static",
    ];
    let before = &text[..start];
    let seg_start = before.rfind(';').map_or(0, |p| p + 1);
    let seg = &before[seg_start..];
    let bytes = seg.as_bytes();
    // Every `name!(` / `name![` / `name!{` in the segment:
    // the string is a format string when it directly
    // follows the opener, or follows a top-level comma
    // inside it (write!/assert! shape).
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'!' {
            let mut k = i + 1;
            while k < bytes.len() && (bytes[k] == b' ' || bytes[k] == b'\t') {
                k += 1;
            }
            if k < bytes.len() && matches!(bytes[k], b'(' | b'[' | b'{') {
                // Macro name before the bang.
                let mut name_start = i;
                while name_start > 0
                    && (bytes[name_start - 1].is_ascii_alphanumeric()
                        || bytes[name_start - 1] == b'_')
                {
                    name_start -= 1;
                }
                let name = &seg[name_start..i];
                let inner = &seg[k + 1..];
                let trimmed = inner.trim();
                if !NON_FORMAT.contains(&name)
                    && FORMAT_FIRST.contains(&name)
                    && trimmed.is_empty()
                {
                    return true;
                }
                if !NON_FORMAT.contains(&name)
                    && (FORMAT_FIRST.contains(&name) || FORMAT_AFTER_COMMA.contains(&name))
                    && trimmed.ends_with(',')
                    && bracket_depth(inner) == 0
                {
                    // write!/assert! shape: format string
                    // after a top-level comma. (For
                    // FORMAT_FIRST macros a string after a
                    // comma is an argument, not the format
                    // string — but then it is not directly
                    // after the comma in a way this segment
                    // scan can prove; the previous behaviour
                    // is kept only for the after-comma list.)
                    return FORMAT_AFTER_COMMA.contains(&name);
                }
            }
        }
        i += 1;
    }
    false
}

/// Net bracket depth of `s`, skipping double-quoted
/// strings and line comments.
fn bracket_depth(s: &str) -> i64 {
    let mut depth = 0i64;
    let mut j = 0usize;
    while j < s.len() {
        let c = s[j..].chars().next().unwrap();
        match c {
            '"' => {
                j = skip_quoted(s, j, '"');
                continue;
            }
            '/' if s[j..].starts_with("//") => {
                j = s[j..].find('\n').map_or(s.len(), |e| j + e);
                continue;
            }
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            _ => {}
        }
        j += c.len_utf8();
    }
    depth
}

/// Carve Rust format captures in body `from..to`:
/// `{ident}`, `{ident:spec}`, and named width/precision
/// arguments (`{x:>width$}`). `{{`/`}}` are literal.
fn carve_rust_format(regions: &mut [Region], text: &str, from: usize, to: usize) {
    let bytes = text.as_bytes();
    let mut j = from;
    while j < to {
        if text[j..to].starts_with("{{") || text[j..to].starts_with("}}") {
            j += 2;
            continue;
        }
        if bytes[j] == b'\\' {
            j = (j + 2).min(to);
            continue;
        }
        if bytes[j] == b'{' {
            let Some(close) = text[j..to].find('}').map(|e| j + e) else {
                break;
            };
            let inner = &text[j + 1..close];
            // Leading captured identifier.
            let ident_len = inner
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                .count();
            if ident_len > 0
                && !inner.as_bytes()[0].is_ascii_digit()
                && (ident_len == inner.len() || inner[ident_len..].starts_with(':'))
            {
                fill_region(regions, j + 1, j + 1 + ident_len, Region::Code);
            }
            // Named width/precision: `ident$` in the spec.
            let inner_bytes = inner.as_bytes();
            let mut k = 0usize;
            while k < inner_bytes.len() {
                if inner_bytes[k].is_ascii_alphabetic() || inner_bytes[k] == b'_' {
                    let start = k;
                    while k < inner_bytes.len()
                        && (inner_bytes[k].is_ascii_alphanumeric() || inner_bytes[k] == b'_')
                    {
                        k += 1;
                    }
                    if k < inner_bytes.len() && inner_bytes[k] == b'$' {
                        fill_region(regions, j + 1 + start, j + 1 + k, Region::Code);
                    }
                } else {
                    k += 1;
                }
            }
            j = close + 1;
            continue;
        }
        j += text[j..].chars().next().unwrap().len_utf8();
    }
}

/// Does `spec` (a Python format spec, nested braces
/// already placeholdered) match the format-spec grammar?
fn python_spec_valid(spec: &str) -> bool {
    let chars: Vec<char> = spec.chars().collect();
    let mut i = 0usize;
    // [[fill]align]
    if chars.len() >= 2 && matches!(chars[1], '<' | '>' | '=' | '^') {
        i = 2;
    } else if chars
        .first()
        .is_some_and(|c| matches!(c, '<' | '>' | '=' | '^'))
    {
        i = 1;
    }
    if chars.get(i).is_some_and(|c| matches!(c, '+' | '-' | ' ')) {
        i += 1;
    }
    if chars.get(i) == Some(&'#') {
        i += 1;
    }
    if chars.get(i) == Some(&'0') {
        i += 1;
    }
    while chars.get(i).is_some_and(|c| c.is_ascii_digit()) {
        i += 1;
    }
    if chars.get(i).is_some_and(|c| matches!(c, ',' | '_')) {
        i += 1;
    }
    if chars.get(i) == Some(&'.') {
        i += 1;
        while chars.get(i).is_some_and(|c| c.is_ascii_digit()) {
            i += 1;
        }
    }
    if chars.get(i).is_some_and(|c| "bcdeEfFgGnosxX%".contains(*c)) {
        i += 1;
    }
    i == chars.len()
}

/// Carve Python f-string interpolation in body `from..to`.
fn carve_python_fstring(regions: &mut [Region], text: &str, from: usize, to: usize, depth: usize) {
    if depth > 32 {
        return;
    }
    let mut j = from;
    while j < to {
        if text[j..to].starts_with("{{") || text[j..to].starts_with("}}") {
            j += 2;
            continue;
        }
        if text.as_bytes()[j] == b'{' {
            let Some(end) =
                brace_span_end(text, j, BraceFlavor::Python, depth).filter(|e| *e <= to)
            else {
                break;
            };
            fill_region(regions, j, end, Region::Code);
            // Find a top-level conversion/debug/format-spec
            // delimiter: the spec part is literal except for
            // nested replacement fields.
            let inner_from = j + 1;
            let inner_to = end - 1;
            if let Some(delim) = python_spec_delimiter(text, inner_from, inner_to) {
                fill_region(regions, delim, inner_to, Region::Str);
                carve_python_fstring(regions, text, delim, inner_to, depth + 1);
                mark_expr_literals(
                    regions,
                    text,
                    inner_from,
                    delim,
                    BraceFlavor::Python,
                    depth + 1,
                );
            } else {
                mark_expr_literals(
                    regions,
                    text,
                    inner_from,
                    inner_to,
                    BraceFlavor::Python,
                    depth + 1,
                );
            }
            j = end;
            continue;
        }
        j += text[j..].chars().next().unwrap().len_utf8();
    }
}

/// Byte index of the `!conversion`, debug `=`, or
/// `:format-spec` delimiter at the top level of an
/// f-string replacement field, when one is present.
fn python_spec_delimiter(text: &str, from: usize, to: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut depth = 0i64;
    let mut j = from;
    while j < to {
        let c = text[j..].chars().next().unwrap();
        match c {
            '"' | '\'' => {
                j = skip_quoted(text, j, c).min(to);
                continue;
            }
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            '!' if depth == 0
                && bytes
                    .get(j + 1)
                    .is_some_and(|b| matches!(b, b'r' | b's' | b'a'))
                && bytes.get(j + 2).is_none_or(|b| matches!(b, b':' | b'}')) =>
            {
                return Some(j);
            }
            '=' if depth == 0
                && bytes.get(j + 1).is_none_or(|b| *b != b'=')
                && (j == from || !matches!(bytes[j - 1], b'=' | b'!' | b'<' | b'>'))
                && text[j + 1..to].trim_start().starts_with([':', '!', '}'])
                || (depth == 0
                    && bytes.get(j + 1).is_none_or(|b| *b != b'=')
                    && (j == from || !matches!(bytes[j - 1], b'=' | b'!' | b'<' | b'>'))
                    && text[j + 1..to].trim().is_empty()) =>
            {
                return Some(j);
            }
            ':' if depth == 0 => {
                // Spec only when the suffix matches the
                // format-spec grammar (nested fields
                // placeholdered as a width digit); otherwise
                // it is a slice/dict/lambda colon.
                let suffix = &text[j + 1..to];
                let mut placeholder = String::new();
                let mut k = 0usize;
                let suffix_bytes = suffix.as_bytes();
                let mut ok = true;
                while k < suffix_bytes.len() {
                    if suffix_bytes[k] == b'{' {
                        match brace_span_end(suffix, k, BraceFlavor::Python, 0) {
                            Some(end) => {
                                placeholder.push('0');
                                k = end;
                            }
                            None => {
                                ok = false;
                                break;
                            }
                        }
                    } else {
                        let ch = suffix[k..].chars().next().unwrap();
                        placeholder.push(ch);
                        k += ch.len_utf8();
                    }
                }
                if ok && python_spec_valid(&placeholder) {
                    return Some(j);
                }
            }
            _ => {}
        }
        j += c.len_utf8();
    }
    None
}

/// End of the Python f-string whose quote is at `start`
/// (same-line form): braces nest, and quotes inside a
/// replacement field do not close the string.
fn python_fstring_end(text: &str, start: usize, quote: char) -> usize {
    let mut j = start + 1;
    while j < text.len() {
        let c = text[j..].chars().next().unwrap();
        match c {
            '\\' => {
                j += 1 + text[j + 1..].chars().next().map_or(0, |c| c.len_utf8());
                continue;
            }
            '\n' => return j,
            '{' if text[j..].starts_with("{{") => {
                j += 2;
                continue;
            }
            '{' => match brace_span_end(text, j, BraceFlavor::Python, 0) {
                Some(end) => {
                    j = end;
                    continue;
                }
                None => return text.len(),
            },
            c if c == quote => return j + 1,
            _ => {}
        }
        j += c.len_utf8();
    }
    text.len()
}

/// Carve JS template `${…}` interpolation in the template
/// span `start..end` (already marked Str).
fn carve_js_template(regions: &mut [Region], text: &str, start: usize, end: usize, depth: usize) {
    if depth > 32 {
        return;
    }
    let closed = end > start + 1 && text[..end].ends_with('`');
    let body_to = if closed { end - 1 } else { end };
    let mut j = start + 1;
    while j < body_to {
        let c = text[j..].chars().next().unwrap();
        match c {
            '\\' => {
                j += 1 + text[j + 1..].chars().next().map_or(0, |c| c.len_utf8());
                continue;
            }
            '$' if text[j..].starts_with("${") => {
                let Some(span_end) = brace_span_end(text, j + 1, BraceFlavor::JavaScript, depth)
                    .filter(|e| *e <= end)
                else {
                    break;
                };
                fill_region(regions, j, span_end, Region::Code);
                mark_expr_literals(
                    regions,
                    text,
                    j + 2,
                    span_end - 1,
                    BraceFlavor::JavaScript,
                    depth + 1,
                );
                j = span_end;
                continue;
            }
            _ => {}
        }
        j += c.len_utf8();
    }
}

/// End past the `)` matching the `(` at `open` in shell
/// command substitution, skipping quoted spans.
fn shell_paren_end(text: &str, open: usize) -> usize {
    let mut depth = 0usize;
    let mut j = open;
    while j < text.len() {
        let c = text[j..].chars().next().unwrap();
        match c {
            '\'' => {
                j = text[j + 1..]
                    .find('\'')
                    .map_or(text.len(), |e| j + 1 + e + 1);
                continue;
            }
            '"' => {
                j = shell_double_end(text, j);
                continue;
            }
            '`' => {
                j = shell_backtick_end(text, j);
                continue;
            }
            '\\' => {
                j += 1 + text[j + 1..].chars().next().map_or(0, |c| c.len_utf8());
                continue;
            }
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return j + 1;
                }
            }
            _ => {}
        }
        j += c.len_utf8();
    }
    text.len()
}

/// End past the closing backtick of shell command
/// substitution at `start`.
fn shell_backtick_end(text: &str, start: usize) -> usize {
    let mut j = start + 1;
    while j < text.len() {
        match text.as_bytes()[j] {
            b'\\' => j = (j + 2).min(text.len()),
            b'`' => return j + 1,
            b'\n' => return j,
            _ => j += text[j..].chars().next().unwrap().len_utf8(),
        }
    }
    text.len()
}

/// End past the closing quote of the shell double-quoted
/// span at `start` (same-line form), honouring `$(…)`
/// and backtick substitution nesting.
fn shell_double_end(text: &str, start: usize) -> usize {
    let mut j = start + 1;
    while j < text.len() {
        let c = text[j..].chars().next().unwrap();
        match c {
            '\\' => {
                j += 1 + text[j + 1..].chars().next().map_or(0, |c| c.len_utf8());
                continue;
            }
            '\n' => return j,
            '"' => return j + 1,
            '`' => {
                j = shell_backtick_end(text, j);
                continue;
            }
            '$' if text[j..].starts_with("$(") => {
                j = shell_paren_end(text, j + 1);
                continue;
            }
            _ => {}
        }
        j += c.len_utf8();
    }
    text.len()
}

/// Carve shell expansions in double-quote body `from..to`:
/// `$name`, `${…}`, `$(…)`, `` `…` ``.
fn carve_shell_double(regions: &mut [Region], text: &str, from: usize, to: usize) {
    let bytes = text.as_bytes();
    let mut j = from;
    while j < to {
        let c = text[j..].chars().next().unwrap();
        match c {
            '\\' if bytes
                .get(j + 1)
                .is_some_and(|b| matches!(b, b'$' | b'`' | b'"' | b'\\' | b'\n')) =>
            {
                j += 2;
                continue;
            }
            '`' => {
                let end = shell_backtick_end(text, j).min(to);
                fill_region(regions, j, end, Region::Code);
                j = end.max(j + 1);
                continue;
            }
            '$' if text[j..].starts_with("${") => {
                let end = brace_span_end(text, j + 1, BraceFlavor::Shell, 0)
                    .filter(|e| *e <= to)
                    .unwrap_or(to);
                fill_region(regions, j, end, Region::Code);
                j = end.max(j + 1);
                continue;
            }
            '$' if text[j..].starts_with("$(") => {
                let end = shell_paren_end(text, j + 1).min(to);
                fill_region(regions, j, end, Region::Code);
                j = end.max(j + 1);
                continue;
            }
            '$' => {
                // $name (special parameters $@/$#/$?/… carry
                // no identifier to rename).
                let rest = &text[j + 1..to];
                let mut chars = rest.char_indices();
                if let Some((_, first)) = chars.next() {
                    if is_identifier_start(first) {
                        let mut end = j + 1 + first.len_utf8();
                        for (off, ch) in chars {
                            if is_identifier_char(ch) {
                                end = j + 1 + off + ch.len_utf8();
                            } else {
                                break;
                            }
                        }
                        fill_region(regions, j, end, Region::Code);
                        j = end;
                        continue;
                    }
                }
            }
            _ => {}
        }
        j += c.len_utf8();
    }
}

/// Parse a shell heredoc opener at `rest` (`<<EOF`,
/// `<<-'EOF'`, `<< "EOF"`): delimiter, quoted (no
/// expansion in body), strip-tabs, bytes consumed.
/// `None` for shifts and other non-heredoc `<<`.
fn parse_heredoc_start(rest: &str) -> Option<(String, bool, bool, usize)> {
    let mut s = rest.strip_prefix("<<")?;
    let mut consumed = 2usize;
    let strip_tabs = s.starts_with('-');
    if strip_tabs {
        s = &s[1..];
        consumed += 1;
    }
    let ws = s.len() - s.trim_start_matches([' ', '\t']).len();
    s = &s[ws..];
    consumed += ws;
    let (delim, quoted, used) =
        if let Some(q) = s.chars().next().filter(|c| matches!(c, '\'' | '"')) {
            let close = s[1..].find(q)? + 1;
            (s[1..close].to_string(), true, close + 1)
        } else if let Some(stripped) = s.strip_prefix('\\') {
            let word_len = stripped
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                .count();
            if word_len == 0 {
                return None;
            }
            (stripped[..word_len].to_string(), true, word_len + 1)
        } else {
            let word_len = s
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                .count();
            if word_len == 0 || s.as_bytes()[0].is_ascii_digit() {
                return None;
            }
            (s[..word_len].to_string(), false, word_len)
        };
    if delim.is_empty() {
        return None;
    }
    // After the delimiter must come a separator, not an
    // arithmetic continuation (`((a<<b))`).
    match s[used..].chars().next() {
        None => {}
        Some(c) if c.is_whitespace() || matches!(c, ';' | '|' | '&' | '>' | '<') => {}
        _ => return None,
    }
    Some((delim, quoted, strip_tabs, consumed + used))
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
    // Pending shell heredocs: (delimiter, quoted, strip
    // leading tabs). Bodies start after the newline and
    // are string text (proof25: quoted heredoc bodies
    // classified as code and rename rewrote them).
    let mut heredocs: Vec<(String, bool, bool)> = Vec::new();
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
        if lang == Language::Shell && ch == '\n' && !heredocs.is_empty() {
            let mut pos = i + 1;
            for (delim, quoted, strip_tabs) in std::mem::take(&mut heredocs) {
                let body_start = pos;
                let mut body_end = text.len();
                let mut after = text.len();
                let mut line_start = pos;
                while line_start <= text.len() {
                    let line_end = text[line_start..]
                        .find('\n')
                        .map_or(text.len(), |e| line_start + e);
                    let line = &text[line_start..line_end];
                    let candidate = if strip_tabs {
                        line.trim_start_matches('\t')
                    } else {
                        line
                    };
                    if candidate == delim {
                        body_end = line_start;
                        after = (line_end + 1).min(text.len());
                        break;
                    }
                    if line_end >= text.len() {
                        break;
                    }
                    line_start = line_end + 1;
                }
                mark(&mut regions, body_start, after, Region::Str);
                if !quoted {
                    carve_shell_double(&mut regions, text, body_start, body_end);
                }
                pos = after;
            }
            i = pos;
            continue;
        }
        if lang == Language::Shell && rest.starts_with("<<") && !rest.starts_with("<<<") {
            if let Some((delim, quoted, strip_tabs, consumed)) = parse_heredoc_start(rest) {
                // The delimiter word itself is not a reference.
                mark(&mut regions, i, i + consumed, Region::Str);
                heredocs.push((delim, quoted, strip_tabs));
                i += consumed;
                continue;
            }
        }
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
                let mut body_end = text.len();
                let mut j = body_start;
                while j < text.len() {
                    if bytes[j] == b'"'
                        && bytes[j + 1..].iter().take_while(|b| **b == b'#').count() >= hashes
                    {
                        end = j + 1 + hashes;
                        body_end = j;
                        break;
                    }
                    j += 1;
                }
                mark(&mut regions, i, end, Region::Str);
                if rust_format_context(text, i) {
                    carve_rust_format(&mut regions, text, body_start, body_end);
                }
                i = end;
                continue;
            }
        }
        // Python triple-quoted strings.
        if lang == Language::Python && (rest.starts_with("\"\"\"") || rest.starts_with("'''")) {
            let quote = &rest[..3];
            let (end, closed) = match rest[3..].find(quote) {
                Some(j) => (i + 3 + j + 3, true),
                None => (text.len(), false),
            };
            mark(&mut regions, i, end, Region::Str);
            if python_prefix(text, i).is_some_and(|p| p.contains('f')) {
                let body_end = if closed { end - 3 } else { end };
                carve_python_fstring(&mut regions, text, i + 3, body_end, 0);
            }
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
            // Go backtick raw strings are strings too
            // (proof24: they classified as code and rename
            // rewrote their contents).
            '`' if matches!(
                lang,
                Language::JavaScript | Language::TypeScript | Language::Shell | Language::Go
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
            let py_prefix = if lang == Language::Python {
                python_prefix(text, i)
            } else {
                None
            };
            let j = if matches!(lang, Language::JavaScript | Language::TypeScript) && q == '`' {
                template_end(text, i, 0)
            } else if lang == Language::Go && q == '`' {
                // Raw: no escapes, may span lines.
                text[i + 1..]
                    .find('`')
                    .map_or(text.len(), |e| i + 1 + e + 1)
            } else if lang == Language::Shell && q == '"' {
                shell_double_end(text, i)
            } else if lang == Language::Shell && q == '`' {
                shell_backtick_end(text, i)
            } else if py_prefix.as_deref().is_some_and(|p| p.contains('f')) {
                python_fstring_end(text, i, q)
            } else {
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
                j.min(text.len())
            };
            mark(&mut regions, i, j, Region::Str);
            // Carve interpolation expressions back to Code.
            let closed = j > i + 1 && text[..j].ends_with(q);
            let body_from = i + 1;
            let body_to = if closed { j - 1 } else { j };
            match lang {
                Language::Rust if q == '"' && rust_format_context(text, i) => {
                    carve_rust_format(&mut regions, text, body_from, body_to);
                }
                Language::Python if py_prefix.as_deref().is_some_and(|p| p.contains('f')) => {
                    carve_python_fstring(&mut regions, text, body_from, body_to, 0);
                }
                Language::JavaScript | Language::TypeScript if q == '`' => {
                    carve_js_template(&mut regions, text, i, j, 0);
                }
                Language::Shell if q == '"' => {
                    carve_shell_double(&mut regions, text, body_from, body_to);
                }
                Language::Shell if q == '`' => {
                    // Command substitution: the body is code.
                    mark(&mut regions, body_from, body_to, Region::Code);
                }
                _ => {}
            }
            i = j;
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
