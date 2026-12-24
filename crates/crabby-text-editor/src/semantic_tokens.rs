//! LSP semantic tokens: classification, legend and delta codec.
//!
//! Language servers ship highlighting as a flat array of 5-tuples
//! `(deltaLine, deltaStartChar, length, tokenType, tokenModifiers)`
//! where positions are relative to the previous token and columns /
//! lengths are counted in UTF-16 code units. This module implements
//! that wire format faithfully — encode, decode with validation,
//! range queries — plus a lexical classifier that produces tokens
//! for generic code (keywords, types, functions, variables,
//! properties, parameters-by-convention, macros, strings, comments,
//! numbers, operators) so the editor can render semantic colour
//! without a server, and can diff its own tokens against a server's.
//!
//! Hostile-input caps bound text size, token count and legend size;
//! delta arithmetic is checked; malformed wire data is an error,
//! never a panic or a silently-wrong position.

pub const MAX_TEXT_BYTES: usize = 2_000_000;
pub const MAX_TOKENS: usize = 200_000;
pub const MAX_LEGEND: usize = 64;

/// Standard LSP token types (subset, in legend order).
pub const TOKEN_TYPES: &[&str] = &[
    "namespace",
    "type",
    "class",
    "enum",
    "interface",
    "struct",
    "typeParameter",
    "parameter",
    "variable",
    "property",
    "enumMember",
    "event",
    "function",
    "method",
    "macro",
    "keyword",
    "modifier",
    "comment",
    "string",
    "number",
    "regexp",
    "operator",
    "decorator",
];

/// Standard LSP token modifiers (bit positions in legend order).
pub const TOKEN_MODIFIERS: &[&str] = &[
    "declaration",
    "definition",
    "readonly",
    "static",
    "deprecated",
    "abstract",
    "async",
    "modification",
    "documentation",
    "defaultLibrary",
];

pub mod modifier {
    pub const DECLARATION: u32 = 1 << 0;
    pub const DEFINITION: u32 = 1 << 1;
    pub const READONLY: u32 = 1 << 2;
    pub const STATIC: u32 = 1 << 3;
    pub const DEPRECATED: u32 = 1 << 4;
    pub const ABSTRACT: u32 = 1 << 5;
    pub const ASYNC: u32 = 1 << 6;
    pub const MODIFICATION: u32 = 1 << 7;
    pub const DOCUMENTATION: u32 = 1 << 8;
    pub const DEFAULT_LIBRARY: u32 = 1 << 9;
}

pub fn type_index(name: &str) -> Option<u32> {
    TOKEN_TYPES
        .iter()
        .position(|t| *t == name)
        .map(|i| i as u32)
}
pub fn modifier_bit(name: &str) -> Option<u32> {
    TOKEN_MODIFIERS
        .iter()
        .position(|m| *m == name)
        .map(|i| 1u32 << i)
}

/// One absolute token. `col` and `len` are UTF-16 code units, as on
/// the wire; `byte_start` is kept for editor-side slicing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SemanticToken {
    pub line: u32,
    pub col: u32,
    pub len: u32,
    pub token_type: u32,
    pub modifiers: u32,
    pub byte_start: usize,
}

impl SemanticToken {
    pub fn type_name(&self) -> &'static str {
        TOKEN_TYPES
            .get(self.token_type as usize)
            .copied()
            .unwrap_or("unknown")
    }
    pub fn modifier_names(&self) -> Vec<&'static str> {
        TOKEN_MODIFIERS
            .iter()
            .enumerate()
            .filter(|(i, _)| self.modifiers & (1u32 << i) != 0)
            .map(|(_, n)| *n)
            .collect()
    }
    pub fn end_col(&self) -> u32 {
        self.col.saturating_add(self.len)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TokenReport {
    pub tokens: usize,
    pub lines: usize,
    pub by_type: Vec<(&'static str, usize)>,
    pub declarations: usize,
    pub truncated: bool,
}

impl TokenReport {
    pub fn summary(&self) -> String {
        format!(
            "{} semantic token(s) over {} line(s), {} declaration(s){}",
            self.tokens,
            self.lines,
            self.declarations,
            if self.truncated { " (truncated)" } else { "" }
        )
    }
    pub fn count_of(&self, type_name: &str) -> usize {
        self.by_type
            .iter()
            .find(|(n, _)| *n == type_name)
            .map(|(_, c)| *c)
            .unwrap_or(0)
    }
}

fn utf16_len(s: &str) -> u32 {
    s.chars().map(|c| c.len_utf16() as u32).sum()
}

const KEYWORDS: &[&str] = &[
    "fn",
    "let",
    "mut",
    "if",
    "else",
    "for",
    "while",
    "loop",
    "return",
    "break",
    "continue",
    "struct",
    "enum",
    "impl",
    "trait",
    "match",
    "in",
    "class",
    "def",
    "import",
    "from",
    "try",
    "catch",
    "throw",
    "new",
    "var",
    "function",
    "async",
    "await",
    "switch",
    "case",
    "default",
    "where",
    "do",
    "then",
    "end",
    "module",
    "type",
    "interface",
    "extends",
    "yield",
    "of",
];
const MODIFIER_WORDS: &[&str] = &[
    "pub",
    "const",
    "static",
    "public",
    "private",
    "protected",
    "final",
    "abstract",
    "virtual",
    "override",
    "extern",
    "unsafe",
    "inline",
    "readonly",
    "sealed",
];
const TYPE_WORDS: &[&str] = &[
    "int", "bool", "void", "char", "float", "double", "str", "string", "number", "boolean", "u8",
    "u16", "u32", "u64", "i8", "i16", "i32", "i64", "usize", "isize", "f32", "f64", "self", "Self",
    "this", "true", "false", "null", "nil", "None",
];

/// End (past the name) of a Rust lifetime/label at `i`
/// (`'a`, `'static`, `'outer:`), or `None` when the quote
/// opens a char/string literal. The classifier is generic,
/// so this is a heuristic (proof24: `'a` used to open a
/// "string" swallowing the rest of the line): a name with
/// no closing quote, in a lifetime-shaped position
/// (`&'a`, `<'a, 'b>`, `+ 'a`, `where 'a:`, a loop label).
fn lifetime_end(text: &str, i: usize, prev_non_ws: u8, prev_word: &str) -> Option<usize> {
    let rest = &text[i + 1..];
    let mut chars = rest.char_indices();
    let (_, first) = chars.next()?;
    if !(first.is_alphabetic() || first == '_') {
        return None;
    }
    let mut end = i + 1 + first.len_utf8();
    for (off, c) in chars {
        if c.is_alphanumeric() || c == '_' {
            end = i + 1 + off + c.len_utf8();
        } else {
            break;
        }
    }
    let name = &text[i + 1..end];
    if text[end..].starts_with('\'') {
        return None; // 'a' char literal / 'word' string
    }
    // Loop label: `'outer: loop/while/for`.
    if text[end..].starts_with(':')
        && matches!(prev_non_ws, 0 | b';' | b'{' | b'}')
        && matches!(
            text[end + 1..].trim_start().split_whitespace().next(),
            Some("loop" | "while" | "for")
        )
    {
        return Some(end);
    }
    if name == "static" || name == "_" {
        return Some(end);
    }
    if matches!(prev_non_ws, b'&' | b'<' | b',' | b'+') {
        return Some(end);
    }
    // Weaker positions (`: 'a`, `( 'a`, `where 'a`) only
    // when no closing quote exists on the line — otherwise
    // it is an ordinary single-quoted string. Exception
    // (proof25): a bound position `T: 'a>` / `T: 'a + 'b`
    // is a lifetime even when a later quote exists on the
    // line; the name is immediately followed by `>`/`+`
    // and what follows is not a closing quote.
    let weak = matches!(prev_non_ws, b':' | b'(' | b'[' | b'=' | b'>')
        || matches!(prev_word, "where" | "impl" | "for");
    if weak {
        let after = &text[end..];
        if let Some(stripped) = after.strip_prefix(['>', '+']) {
            if !stripped.trim_start().starts_with('\'') {
                return Some(end);
            }
        }
    }
    let line_rest = rest.split('\n').next().unwrap_or("");
    let has_closing = line_rest[name.len()..].contains('\'');
    if !has_closing && weak {
        return Some(end);
    }
    None
}

/// End (exclusive) of a prefixed string at `i`: Rust raw
/// (`r"…"`, `r#"…"#`, `br#"…"#`, `cr#"…"#`), Rust/Python
/// byte/format/raw prefixes (`b"…"`, `f'…'`, `rb"…"`,
/// `f"""…"""`), C wide/UTF prefixes (`L"…"`, `u8"…"`).
/// `None` when no such string starts there. Caller context:
/// the previous char must not be an identifier char or `.`
/// (a variable named `r` is not a string opener).
fn prefixed_string_end(text: &str, i: usize) -> Option<usize> {
    if text[..i]
        .chars()
        .next_back()
        .is_some_and(|c| c.is_alphanumeric() || matches!(c, '_' | '$' | '.'))
    {
        return None;
    }
    let rest = &text[i..];
    // Longest prefix first so `br#"` is not read as `b`.
    const PREFIXES: &[&str] = &[
        "u8", "br", "cr", "rb", "rf", "fr", "bf", "fb", "r", "b", "f", "u", "c", "L", "U", "R",
        "B", "F",
    ];
    for prefix in PREFIXES {
        let Some(after) = rest.strip_prefix(prefix) else {
            continue;
        };
        // Rust raw strings: hashes then a quote; the closer
        // is the quote plus the same number of hashes.
        if matches!(*prefix, "r" | "br" | "cr") {
            let hashes = after.bytes().take_while(|&b| b == b'#').count();
            if let Some(body) = after[hashes..].strip_prefix('"') {
                let body_start = text.len() - body.len();
                let mut j = body_start;
                let bytes = text.as_bytes();
                while j < bytes.len() {
                    if bytes[j] == b'"'
                        && bytes[j + 1..].iter().take_while(|&&b| b == b'#').count() >= hashes
                    {
                        return Some(j + 1 + hashes);
                    }
                    j += 1;
                }
                return Some(text.len());
            }
            if hashes > 0 {
                continue; // r#ident is a raw identifier
            }
        }
        let Some(quote) = after.chars().next().filter(|c| matches!(c, '"' | '\'')) else {
            continue;
        };
        let body_start = i + prefix.len() + 1;
        // Triple-quoted (Python): runs to the closing triple.
        let triple = format!("{quote}{quote}{quote}");
        if after.starts_with(&triple) {
            let body = &text[body_start + 2..];
            return Some(match body.find(&triple) {
                Some(end) => body_start + 2 + end + 3,
                None => text.len(),
            });
        }
        // Raw prefixes take no escapes (Rust r"…"); others do.
        let raw = prefix.contains(['r', 'R']);
        let bytes = text.as_bytes();
        let mut j = body_start;
        while j < bytes.len() {
            match bytes[j] {
                b'\\' if !raw => j = (j + 2).min(bytes.len()),
                b'\n' => break,
                c if c == quote as u8 => return Some(j + 1),
                _ => j += 1,
            }
        }
        return Some(j.min(bytes.len()));
    }
    None
}

/// Classify generic code text into semantic tokens, in document
/// order, non-overlapping. Heuristics (documented, deterministic):
/// Capitalized identifiers are types, `name(` is a function (method
/// after `.`), `.name` is a property, `name!` is a macro, ALL_CAPS is
/// a readonly variable, an identifier right after `fn`/`def`/`class`/
/// `struct`/`enum`/`let`/`var`/`const` is a declaration, `///` and
/// `/**` comments carry the documentation modifier.
pub fn classify(text: &str) -> Vec<SemanticToken> {
    classify_capped(text, MAX_TOKENS).0
}

pub fn classify_capped(text: &str, cap: usize) -> (Vec<SemanticToken>, bool) {
    let cap = cap.min(MAX_TOKENS);
    if text.len() > MAX_TEXT_BYTES {
        return (Vec::new(), true);
    }
    let mut tokens: Vec<SemanticToken> = Vec::new();
    // Cell so the push closure and the cap checks can both set it.
    let truncated = std::cell::Cell::new(false);
    let push = |tokens: &mut Vec<SemanticToken>, t: SemanticToken| {
        if tokens.len() < cap {
            tokens.push(t);
        } else {
            truncated.set(true);
        }
    };

    let bytes = text.as_bytes();
    let mut line: u32 = 0;
    let mut line_start = 0usize; // byte offset
                                 // UTF-16 column of byte `i`, tracked incrementally: rescanning
                                 // from `line_start` per token is quadratic on long lines.
    let mut col: u32 = 0;
    let mut i = 0usize;
    // Previous identifier as a byte range into `text`:
    // cloning every word allocated per identifier.
    let mut prev_word: (usize, usize) = (0, 0);
    let mut prev_non_ws: u8 = 0;

    while i < bytes.len() {
        if tokens.len() >= cap {
            // Stop scanning at the cap; only determine whether any
            // further token exists (for the truncated flag).
            truncated.set(
                truncated.get()
                    || text[i..].chars().any(|c| {
                        c.is_alphanumeric()
                            || matches!(c, '_' | '$' | '"' | '\'' | '`' | '#')
                            || "+-*/%=<>!&|^~?:".contains(c)
                    }),
            );
            break;
        }
        let b = bytes[i];
        let start = i;
        let start_col = col;
        if b == b'\n' {
            line = line.saturating_add(1);
            i += 1;
            line_start = i;
            col = 0;
            prev_word = (0, 0);
            prev_non_ws = 0;
            continue;
        }
        if b.is_ascii_whitespace() {
            i += 1;
            col = col.saturating_add(1);
            continue;
        }
        // Comments. A Rust attribute (`#[…]`, `#![…]`) is
        // not a `#` comment (proof24); its contents tokenize
        // as ordinary code. A shebang (`#!/…`) still is one.
        if text[i..].starts_with("//")
            || (b == b'#' && !text[i..].starts_with("#[") && !text[i..].starts_with("#!["))
        {
            let end = text[i..].find('\n').map(|o| i + o).unwrap_or(bytes.len());
            let doc = text[i..end].starts_with("///") || text[i..end].starts_with("#!");
            let len = utf16_len(&text[start..end]);
            push(
                &mut tokens,
                SemanticToken {
                    line,
                    col: start_col,
                    len,
                    token_type: type_index("comment").unwrap_or(0),
                    modifiers: if doc { modifier::DOCUMENTATION } else { 0 },
                    byte_start: start,
                },
            );
            col = col.saturating_add(len);
            i = end;
            prev_word = (0, 0);
            continue;
        }
        if text[i..].starts_with("/*") {
            let doc = text[i..].starts_with("/**");
            let mut nest = 1usize;
            let mut j = i + 2;
            let (mut l, mut ls) = (line, line_start);
            // Compare bytes, never `&text[j..j + 2]`: `j` advances
            // bytewise through multi-byte chars, where slicing
            // panics on a non-char-boundary. `/*`/`*/` bytes cannot
            // occur inside a multi-byte UTF-8 sequence.
            while j + 1 < bytes.len() && nest > 0 {
                if bytes[j] == b'/' && bytes[j + 1] == b'*' {
                    nest += 1;
                    j += 2;
                } else if bytes[j] == b'*' && bytes[j + 1] == b'/' {
                    nest -= 1;
                    j += 2;
                } else {
                    if bytes[j] == b'\n' {
                        l = l.saturating_add(1);
                        ls = j + 1;
                    }
                    j += 1;
                }
            }
            if nest > 0 {
                j = bytes.len();
            }
            // LSP tokens cannot span lines: emit one per line segment.
            // First segment starts at `start_col`; later segments
            // start at their line start, so column 0.
            let mut seg_start = start;
            let mut seg_line = line;
            let mut seg_col = start_col;
            for (off, ch) in text[start..j].char_indices() {
                if tokens.len() >= cap {
                    if text[seg_start..j].chars().any(|c| c != '\n') {
                        truncated.set(true);
                    }
                    break;
                }
                if ch == '\n' {
                    let seg_end = start + off;
                    if seg_end > seg_start {
                        push(
                            &mut tokens,
                            SemanticToken {
                                line: seg_line,
                                col: seg_col,
                                len: utf16_len(&text[seg_start..seg_end]),
                                token_type: type_index("comment").unwrap_or(0),
                                modifiers: if doc { modifier::DOCUMENTATION } else { 0 },
                                byte_start: seg_start,
                            },
                        );
                    }
                    seg_line = seg_line.saturating_add(1);
                    seg_start = start + off + 1;
                    seg_col = 0;
                }
            }
            if j > seg_start {
                if tokens.len() >= cap {
                    if text[seg_start..j].chars().any(|c| c != '\n') {
                        truncated.set(true);
                    }
                } else {
                    push(
                        &mut tokens,
                        SemanticToken {
                            line: seg_line,
                            col: seg_col,
                            len: utf16_len(&text[seg_start..j]),
                            token_type: type_index("comment").unwrap_or(0),
                            modifiers: if doc { modifier::DOCUMENTATION } else { 0 },
                            byte_start: seg_start,
                        },
                    );
                }
            }
            line = l;
            line_start = ls;
            col = utf16_len(&text[ls..j]);
            i = j;
            prev_word = (0, 0);
            continue;
        }
        // Rust lifetimes/labels are not string openers.
        if b == b'\'' {
            if let Some(end) = lifetime_end(text, i, prev_non_ws, &text[prev_word.0..prev_word.1]) {
                let len = utf16_len(&text[start..end]);
                push(
                    &mut tokens,
                    SemanticToken {
                        line,
                        col: start_col,
                        len,
                        token_type: type_index("typeParameter").unwrap_or(0),
                        modifiers: 0,
                        byte_start: start,
                    },
                );
                col = col.saturating_add(len);
                i = end;
                prev_word = (0, 0);
                prev_non_ws = bytes[end - 1];
                continue;
            }
        }
        // Strings, including prefixed/raw forms (`r#"…"#`
        // used to tokenize as a variable plus a `#` comment).
        let prefixed_end = if b.is_ascii_alphabetic() {
            prefixed_string_end(text, i)
        } else {
            None
        };
        if b == b'"' || b == b'\'' || b == b'`' || prefixed_end.is_some() {
            let quote = if prefixed_end.is_some() { b'"' } else { b };
            let mut j = i + 1;
            if let Some(end) = prefixed_end {
                j = end;
            } else if (b == b'"' || b == b'\'')
                && bytes.get(i + 1) == Some(&b)
                && bytes.get(i + 2) == Some(&b)
            {
                // Triple-quoted string.
                let triple = &text[i..i + 3];
                j = match text[i + 3..].find(triple) {
                    Some(end) => i + 3 + end + 3,
                    None => bytes.len(),
                };
            } else {
                while j < bytes.len() {
                    match bytes[j] {
                        b'\\' => j = (j + 2).min(bytes.len()),
                        b'\n' if quote != b'`' => break,
                        c if c == quote => {
                            j += 1;
                            break;
                        }
                        _ => j += 1,
                    }
                }
            }
            let len = utf16_len(&text[start..j]);
            // LSP tokens cannot span lines: a backtick or
            // escaped-newline string emits one token per line
            // segment, like block comments already did. (A
            // single spanning token painted past its line and
            // overlapped the next line's tokens.)
            {
                let mut seg_start = start;
                let mut seg_line = line;
                let mut seg_col = start_col;
                for (off, ch) in text[start..j].char_indices() {
                    if ch == '\n' {
                        let seg_end = start + off;
                        if seg_end > seg_start {
                            push(
                                &mut tokens,
                                SemanticToken {
                                    line: seg_line,
                                    col: seg_col,
                                    len: utf16_len(&text[seg_start..seg_end]),
                                    token_type: type_index("string").unwrap_or(0),
                                    modifiers: 0,
                                    byte_start: seg_start,
                                },
                            );
                        }
                        seg_line = seg_line.saturating_add(1);
                        seg_start = start + off + 1;
                        seg_col = 0;
                    }
                }
                if j > seg_start {
                    push(
                        &mut tokens,
                        SemanticToken {
                            line: seg_line,
                            col: seg_col,
                            len: utf16_len(&text[seg_start..j]),
                            token_type: type_index("string").unwrap_or(0),
                            modifiers: 0,
                            byte_start: seg_start,
                        },
                    );
                }
            }
            // A backtick (or escaped-newline) string may span lines:
            // resync line/column from the segment just consumed.
            if let Some(nl) = text[start..j].rfind('\n') {
                line = line
                    .saturating_add(text[start..j].bytes().filter(|&c| c == b'\n').count() as u32);
                line_start = start + nl + 1;
                col = utf16_len(&text[line_start..j]);
            } else {
                col = col.saturating_add(len);
            }
            i = j;
            prev_word = (0, 0);
            prev_non_ws = quote;
            continue;
        }
        // Numbers.
        if b.is_ascii_digit() {
            let mut j = i;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'.' | b'_'))
            {
                if bytes[j] == b'.'
                    && bytes
                        .get(j + 1)
                        .map(|c| c.is_ascii_alphabetic() || *c == b'_')
                        .unwrap_or(false)
                {
                    break;
                }
                j += 1;
            }
            push(
                &mut tokens,
                SemanticToken {
                    line,
                    col: start_col,
                    len: (j - start) as u32,
                    token_type: type_index("number").unwrap_or(0),
                    modifiers: 0,
                    byte_start: start,
                },
            );
            col = col.saturating_add((j - start) as u32);
            i = j;
            prev_word = (0, 0);
            prev_non_ws = b'0';
            continue;
        }
        // Identifiers / keywords.
        let ch = text[i..].chars().next().unwrap_or('\0');
        if ch.is_alphabetic() || ch == '_' || ch == '$' {
            // Rust raw identifier `r#type` is one token
            // (proof25: the `#` started a comment swallowing
            // the line). Raw strings were handled above.
            let raw_ident = text[i..].starts_with("r#")
                && text[i + 2..]
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_alphabetic() || c == '_');
            let mut j = if raw_ident { i + 2 } else { i };
            while j < bytes.len() {
                match text[j..].chars().next() {
                    Some(c)
                        if c.is_alphanumeric()
                            || c == '_'
                            || c == '$'
                            || ('\u{300}'..='\u{36f}').contains(&c)
                            || ('\u{20d0}'..='\u{20f0}').contains(&c)
                            || ('\u{fe00}'..='\u{fe0f}').contains(&c) =>
                    {
                        j += c.len_utf8();
                    }
                    _ => break,
                }
            }
            let word = &text[start..j];
            // Classification uses the bare name; a raw
            // identifier is never a keyword.
            let word = word.strip_prefix("r#").unwrap_or(word);
            // Lookahead past spaces for '(' or '!'.
            let mut k = j;
            while k < bytes.len() && (bytes[k] == b' ' || bytes[k] == b'\t') {
                k += 1;
            }
            let next = bytes.get(k).copied().unwrap_or(0);
            let after_dot = prev_non_ws == b'.';
            let is_decl = matches!(
                &text[prev_word.0..prev_word.1],
                "fn" | "def"
                    | "function"
                    | "class"
                    | "struct"
                    | "enum"
                    | "trait"
                    | "interface"
                    | "let"
                    | "var"
                    | "const"
                    | "type"
                    | "module"
            );
            let (type_name, mut mods): (&str, u32) = if !raw_ident && KEYWORDS.contains(&word) {
                ("keyword", 0)
            } else if !raw_ident && MODIFIER_WORDS.contains(&word) {
                ("modifier", 0)
            } else if !raw_ident && TYPE_WORDS.contains(&word) {
                ("type", modifier::DEFAULT_LIBRARY)
            } else if next == b'!' && bytes.get(k + 1).copied() != Some(b'=') {
                ("macro", 0)
            } else if next == b'(' {
                if after_dot {
                    ("method", 0)
                } else {
                    ("function", 0)
                }
            } else if after_dot {
                ("property", 0)
            } else if word.len() > 1
                && word
                    .chars()
                    .all(|c| c.is_uppercase() || c.is_ascii_digit() || c == '_')
            {
                ("variable", modifier::READONLY | modifier::STATIC)
            } else if word
                .chars()
                .next()
                .map(|c| c.is_uppercase())
                .unwrap_or(false)
            {
                ("type", 0)
            } else {
                ("variable", 0)
            };
            if is_decl && !KEYWORDS.contains(&word) && !MODIFIER_WORDS.contains(&word) {
                mods |= modifier::DECLARATION | modifier::DEFINITION;
            }
            if &text[prev_word.0..prev_word.1] == "async" {
                mods |= modifier::ASYNC;
            }
            let len = utf16_len(&text[start..j]);
            push(
                &mut tokens,
                SemanticToken {
                    line,
                    col: start_col,
                    len,
                    token_type: type_index(type_name).unwrap_or(0),
                    modifiers: mods,
                    byte_start: start,
                },
            );
            col = col.saturating_add(len);
            prev_word = (start, j);
            prev_non_ws = bytes[j - 1];
            i = j;
            continue;
        }
        // Operators (multi-char runs), other punctuation untokenized.
        if "+-*/%=<>!&|^~?:".contains(ch) {
            let mut j = i;
            while j < bytes.len() && "+-*/%=<>!&|^~?:".contains(bytes[j] as char) {
                j += 1;
            }
            push(
                &mut tokens,
                SemanticToken {
                    line,
                    col: start_col,
                    len: (j - start) as u32,
                    token_type: type_index("operator").unwrap_or(0),
                    modifiers: 0,
                    byte_start: start,
                },
            );
            col = col.saturating_add((j - start) as u32);
            prev_non_ws = bytes[j - 1];
            prev_word = (0, 0);
            i = j;
            continue;
        }
        prev_non_ws = b;
        if !matches!(
            b,
            b'.' | b'(' | b')' | b'{' | b'}' | b'[' | b']' | b';' | b','
        ) {
            prev_word = (0, 0);
        }
        col = col.saturating_add(ch.len_utf16() as u32);
        i += ch.len_utf8().max(1);
    }
    (tokens, truncated.get())
}

pub fn report(text: &str) -> TokenReport {
    let (tokens, truncated) = classify_capped(text, MAX_TOKENS);
    let mut by_type: Vec<(&'static str, usize)> = Vec::new();
    let mut declarations = 0;
    for t in &tokens {
        if t.modifiers & modifier::DECLARATION != 0 {
            declarations += 1;
        }
        match by_type.iter_mut().find(|(n, _)| *n == t.type_name()) {
            Some(entry) => entry.1 += 1,
            None => by_type.push((t.type_name(), 1)),
        }
    }
    by_type.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    TokenReport {
        tokens: tokens.len(),
        // Over-cap text was not classified at all; do not
        // rescan it whole just to count lines.
        lines: if text.len() > MAX_TEXT_BYTES {
            0
        } else {
            text.lines().count().max(usize::from(!text.is_empty()))
        },
        by_type,
        declarations,
        truncated,
    }
}

/// Encode absolute tokens as LSP delta 5-tuples. Input must be
/// sorted by (line, col) and non-overlapping; violations are errors
/// rather than silently producing corrupt wire data.
pub fn encode(tokens: &[SemanticToken]) -> Result<Vec<u32>, String> {
    if tokens.len() > MAX_TOKENS {
        return Err("too many tokens".to_string());
    }
    let mut out = Vec::with_capacity(tokens.len() * 5);
    let (mut prev_line, mut prev_col) = (0u32, 0u32);
    let mut prev_end: Option<(u32, u32)> = None;
    for (idx, t) in tokens.iter().enumerate() {
        if t.token_type as usize >= TOKEN_TYPES.len() {
            return Err(format!("token {idx}: type index out of legend"));
        }
        if t.modifiers >> TOKEN_MODIFIERS.len() != 0 {
            return Err(format!("token {idx}: modifier bits outside legend"));
        }
        if t.len == 0 {
            return Err(format!("token {idx}: zero length"));
        }
        // Checked end: a saturating end column masked tokens
        // whose col+len overflowed u32 (and any overlap).
        let end_col = t
            .col
            .checked_add(t.len)
            .ok_or_else(|| format!("token {idx}: end column overflow"))?;
        if let Some((pl, pc)) = prev_end {
            if t.line < pl || (t.line == pl && t.col < pc) {
                return Err(format!("token {idx}: overlaps or out of order"));
            }
        }
        let _ = end_col;
        let delta_line = t
            .line
            .checked_sub(prev_line)
            .ok_or("token lines decrease")?;
        let delta_col = if delta_line == 0 {
            t.col
                .checked_sub(prev_col)
                .ok_or("token columns decrease")?
        } else {
            t.col
        };
        out.extend_from_slice(&[delta_line, delta_col, t.len, t.token_type, t.modifiers]);
        prev_line = t.line;
        prev_col = t.col;
        prev_end = Some((t.line, end_col));
    }
    Ok(out)
}

/// Decode LSP delta data back to absolute tokens (`byte_start` is
/// unknown from the wire and set to 0). Validates shape, legend
/// indices and monotonic positions.
pub fn decode(data: &[u32]) -> Result<Vec<SemanticToken>, String> {
    if data.len() % 5 != 0 {
        return Err(format!(
            "semantic token data length {} is not a multiple of 5",
            data.len()
        ));
    }
    if data.len() / 5 > MAX_TOKENS {
        return Err("too many tokens".to_string());
    }
    let mut out = Vec::with_capacity(data.len() / 5);
    let (mut line, mut col) = (0u32, 0u32);
    let mut prev_end: Option<(u32, u32)> = None;
    for (idx, chunk) in data.chunks_exact(5).enumerate() {
        let (dl, dc, len, ty, mods) = (chunk[0], chunk[1], chunk[2], chunk[3], chunk[4]);
        if ty as usize >= TOKEN_TYPES.len() {
            return Err(format!("token {idx}: type index out of legend"));
        }
        if mods >> TOKEN_MODIFIERS.len() != 0 {
            return Err(format!("token {idx}: modifier bits outside legend"));
        }
        if len == 0 {
            return Err(format!("token {idx}: zero length"));
        }
        line = line.checked_add(dl).ok_or("line overflow")?;
        col = if dl == 0 {
            col.checked_add(dc).ok_or("column overflow")?
        } else {
            dc
        };
        let end_col = col.checked_add(len).ok_or("end column overflow")?;
        if let Some((pl, pc)) = prev_end {
            if line == pl && col < pc {
                return Err(format!("token {idx}: overlaps previous token"));
            }
        }
        prev_end = Some((line, end_col));
        out.push(SemanticToken {
            line,
            col,
            len,
            token_type: ty,
            modifiers: mods,
            byte_start: 0,
        });
    }
    Ok(out)
}

/// Tokens intersecting a line range `[start_line, end_line]`.
pub fn tokens_in_range(
    tokens: &[SemanticToken],
    start_line: u32,
    end_line: u32,
) -> Vec<SemanticToken> {
    tokens
        .iter()
        .copied()
        .filter(|t| t.line >= start_line && t.line <= end_line)
        .collect()
}

/// Token at a (line, utf16-col) position, if one covers it.
pub fn token_at(tokens: &[SemanticToken], line: u32, col: u32) -> Option<SemanticToken> {
    tokens
        .iter()
        .copied()
        .find(|t| t.line == line && col >= t.col && col < t.end_col())
}

/// Structural diff between two token streams (e.g. ours vs a
/// server's): counts of positions only in A, only in B, and present
/// in both but with different type/modifiers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TokenDiff {
    pub only_a: usize,
    pub only_b: usize,
    pub changed: usize,
    pub identical: usize,
    /// Either input exceeded MAX_TOKENS and only its first
    /// MAX_TOKENS tokens were compared.
    pub truncated: bool,
}

impl TokenDiff {
    pub fn summary(&self) -> String {
        format!(
            "{} identical, {} changed, {} only in A, {} only in B",
            self.identical, self.changed, self.only_a, self.only_b
        )
    }
}

pub fn diff_tokens(a: &[SemanticToken], b: &[SemanticToken]) -> TokenDiff {
    use std::collections::BTreeMap;
    // Cap forged inputs: uncapped slices built four maps
    // over millions of tokens.
    let truncated = a.len() > MAX_TOKENS || b.len() > MAX_TOKENS;
    let a = &a[..a.len().min(MAX_TOKENS)];
    let b = &b[..b.len().min(MAX_TOKENS)];
    // Multiset diff: duplicate tokens (same position/type)
    // count individually. Keying a map by position alone
    // collapsed duplicates and undercounted every bucket.
    let key = |t: &SemanticToken| (t.line, t.col, t.len, t.token_type, t.modifiers);
    let pos = |t: &SemanticToken| (t.line, t.col, t.len);
    let mut counts_a: BTreeMap<_, usize> = BTreeMap::new();
    let mut counts_b: BTreeMap<_, usize> = BTreeMap::new();
    let mut positions_a: BTreeMap<_, usize> = BTreeMap::new();
    let mut positions_b: BTreeMap<_, usize> = BTreeMap::new();
    for t in a {
        *counts_a.entry(key(t)).or_default() += 1;
        *positions_a.entry(pos(t)).or_default() += 1;
    }
    for t in b {
        *counts_b.entry(key(t)).or_default() += 1;
        *positions_b.entry(pos(t)).or_default() += 1;
    }
    let mut d = TokenDiff {
        truncated,
        ..TokenDiff::default()
    };
    let mut identical_at: BTreeMap<_, usize> = BTreeMap::new();
    for (k, na) in &counts_a {
        let nb = counts_b.get(k).copied().unwrap_or(0);
        let matched = (*na).min(nb);
        d.identical += matched;
        *identical_at.entry((k.0, k.1, k.2)).or_default() += matched;
    }
    // At each position, matched pairs beyond the identical
    // ones are "changed"; the rest are only in A / only in B.
    let mut positions: Vec<_> = positions_a.keys().chain(positions_b.keys()).collect();
    positions.sort();
    positions.dedup();
    for p in positions {
        let na = positions_a.get(p).copied().unwrap_or(0);
        let nb = positions_b.get(p).copied().unwrap_or(0);
        let identical_here = identical_at.get(p).copied().unwrap_or(0);
        let changed_here = na.min(nb) - identical_here;
        d.changed += changed_here;
        d.only_a += na - identical_here - changed_here;
        d.only_b += nb - identical_here - changed_here;
    }
    d
}

/// Legend as an LSP `SemanticTokensLegend` JSON-ish rendering
/// (hand-rolled; this crate has no serde dependency).
pub fn legend_json() -> String {
    let types: Vec<String> = TOKEN_TYPES.iter().map(|t| format!("\"{t}\"")).collect();
    let mods: Vec<String> = TOKEN_MODIFIERS.iter().map(|m| format!("\"{m}\"")).collect();
    format!(
        "{{\"tokenTypes\":[{}],\"tokenModifiers\":[{}]}}",
        types.join(","),
        mods.join(",")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const CODE: &str = "/// Greets.\npub fn greet(name: String) -> String {\n    let msg = format!(\"hi {}\", name);\n    return msg.to_uppercase();\n}\n";

    #[test]
    fn classify_basic_kinds() {
        let toks = classify(CODE);
        let r = report(CODE);
        assert!(r.count_of("keyword") >= 2, "{:?}", r.by_type);
        assert_eq!(r.count_of("comment"), 1);
        assert_eq!(r.count_of("string"), 1);
        assert!(r.count_of("function") >= 1);
        assert!(r.count_of("macro") >= 1);
        assert!(r.count_of("method") >= 1);
        assert!(r.count_of("type") >= 1);
        assert!(!toks.is_empty());
    }

    #[test]
    fn declaration_and_doc_modifiers() {
        let toks = classify(CODE);
        let greet = toks
            .iter()
            .find(|t| &CODE[t.byte_start..t.byte_start + t.len as usize] == "greet")
            .unwrap();
        assert!(greet.modifiers & modifier::DECLARATION != 0);
        let comment = toks.iter().find(|t| t.type_name() == "comment").unwrap();
        assert!(comment.modifiers & modifier::DOCUMENTATION != 0);
    }

    #[test]
    fn tokens_sorted_non_overlapping() {
        let toks = classify(CODE);
        for w in toks.windows(2) {
            assert!(
                (w[1].line, w[1].col) >= (w[0].line, w[0].end_col()),
                "{:?} vs {:?}",
                w[0],
                w[1]
            );
        }
    }

    #[test]
    fn encode_decode_roundtrip() {
        let toks = classify(CODE);
        let data = encode(&toks).unwrap();
        assert_eq!(data.len(), toks.len() * 5);
        let back = decode(&data).unwrap();
        assert_eq!(back.len(), toks.len());
        for (a, b) in toks.iter().zip(back.iter()) {
            assert_eq!(
                (a.line, a.col, a.len, a.token_type, a.modifiers),
                (b.line, b.col, b.len, b.token_type, b.modifiers)
            );
        }
    }

    #[test]
    fn delta_encoding_known_values() {
        // Two tokens: line0 col0 len3 type15; line2 col4 len2 type8.
        let toks = vec![
            SemanticToken {
                line: 0,
                col: 0,
                len: 3,
                token_type: 15,
                modifiers: 0,
                byte_start: 0,
            },
            SemanticToken {
                line: 2,
                col: 4,
                len: 2,
                token_type: 8,
                modifiers: 1,
                byte_start: 0,
            },
            SemanticToken {
                line: 2,
                col: 10,
                len: 1,
                token_type: 8,
                modifiers: 0,
                byte_start: 0,
            },
        ];
        assert_eq!(
            encode(&toks).unwrap(),
            vec![0, 0, 3, 15, 0, 2, 4, 2, 8, 1, 0, 6, 1, 8, 0]
        );
    }

    #[test]
    fn decode_rejects_malformed() {
        assert!(decode(&[0, 0, 1]).is_err());
        assert!(decode(&[0, 0, 1, 999, 0]).is_err());
        assert!(decode(&[0, 0, 1, 0, 1 << 30]).is_err());
        assert!(decode(&[]).unwrap().is_empty());
    }

    #[test]
    fn encode_rejects_overlap_and_disorder() {
        let bad = vec![
            SemanticToken {
                line: 0,
                col: 5,
                len: 3,
                token_type: 8,
                modifiers: 0,
                byte_start: 0,
            },
            SemanticToken {
                line: 0,
                col: 6,
                len: 1,
                token_type: 8,
                modifiers: 0,
                byte_start: 0,
            },
        ];
        assert!(encode(&bad).is_err());
        let bad2 = vec![
            SemanticToken {
                line: 3,
                col: 0,
                len: 1,
                token_type: 8,
                modifiers: 0,
                byte_start: 0,
            },
            SemanticToken {
                line: 1,
                col: 0,
                len: 1,
                token_type: 8,
                modifiers: 0,
                byte_start: 0,
            },
        ];
        assert!(encode(&bad2).is_err());
    }

    #[test]
    fn utf16_columns_with_astral_chars() {
        // 🎉 is 2 UTF-16 units; identifier after it shifts by 2+1.
        let text = "let s = \"🎉\"; let x = 1;";
        let toks = classify(text);
        let x = toks
            .iter()
            .find(|t| text[t.byte_start..].starts_with("x ="))
            .unwrap();
        // "let s = \"🎉\"; let " in UTF-16 units:
        assert_eq!(x.col, utf16_len("let s = \"🎉\"; let "));
    }

    #[test]
    fn property_and_method_after_dot() {
        let toks = classify("user.name = user.get_name();");
        assert!(toks.iter().any(|t| t.type_name() == "property"));
        assert!(toks.iter().any(|t| t.type_name() == "method"));
    }

    #[test]
    fn constants_are_readonly_static() {
        let toks = classify("let MAX_SIZE = 10;");
        let t = toks.iter().find(|t| t.modifiers & modifier::READONLY != 0);
        assert!(t.is_some());
    }

    #[test]
    fn multiline_block_comment_split_per_line() {
        let text = "/* one\n two\n three */\nlet x = 1;";
        let toks = classify(text);
        let comments: Vec<_> = toks.iter().filter(|t| t.type_name() == "comment").collect();
        assert_eq!(comments.len(), 3);
        assert_eq!(comments[1].line, 1);
        encode(&toks).unwrap();
    }

    #[test]
    fn token_at_and_range() {
        let toks = classify(CODE);
        let first = toks[0];
        assert_eq!(token_at(&toks, first.line, first.col), Some(first));
        assert!(token_at(&toks, 999, 0).is_none());
        assert!(!tokens_in_range(&toks, 1, 1).is_empty());
        assert!(tokens_in_range(&toks, 50, 60).is_empty());
    }

    #[test]
    fn diff_tokens_counts() {
        let a = classify("let x = 1;");
        let b = classify("let x = 2;");
        let d = diff_tokens(&a, &b);
        assert_eq!(d.only_a, 0);
        assert_eq!(d.only_b, 0);
        assert_eq!(d.changed, 0); // number token same type/pos/len
        assert!(d.identical >= 3);
        let c = classify("let longer_name = 1;");
        let d2 = diff_tokens(&a, &c);
        assert!(d2.only_a + d2.only_b > 0);
    }

    #[test]
    fn legend_json_shape() {
        let j = legend_json();
        assert!(j.contains("\"keyword\""));
        assert!(j.contains("\"declaration\""));
        assert_eq!(type_index("keyword"), Some(15));
        assert_eq!(modifier_bit("readonly"), Some(modifier::READONLY));
    }

    #[test]
    fn empty_and_whitespace() {
        assert!(classify("").is_empty());
        assert!(classify("  \n\t\n").is_empty());
        assert_eq!(report("").tokens, 0);
    }

    #[test]
    fn cap_truncates() {
        let text = "let a = 1;\n".repeat(100);
        let (toks, truncated) = classify_capped(&text, 10);
        assert_eq!(toks.len(), 10);
        assert!(truncated);
    }

    #[test]
    fn async_modifier_applied() {
        let toks = classify("async fn fetch() {}");
        assert!(toks.iter().any(|t| t.modifiers & modifier::ASYNC != 0));
    }

    #[test]
    fn modifier_names_render() {
        let t = SemanticToken {
            line: 0,
            col: 0,
            len: 1,
            token_type: 8,
            modifiers: modifier::READONLY | modifier::STATIC,
            byte_start: 0,
        };
        assert_eq!(t.modifier_names(), vec!["readonly", "static"]);
        assert_eq!(t.type_name(), "variable");
    }

    #[test]
    fn block_comment_non_ascii_does_not_panic() {
        // Regression: bytewise scan sliced `&text[j..j + 2]`, which
        // panics inside 2-byte (é) and 3-byte (€) chars.
        for text in ["/* é */ let x = 1;", "/* € */ let x = 1;", "/* 🎉€é */ x"] {
            let toks = classify(text);
            assert_eq!(
                toks.iter().filter(|t| t.type_name() == "comment").count(),
                1,
                "{text}"
            );
            encode(&toks).unwrap();
        }
        // Nested comment with non-ASCII in both levels, then code
        // whose column must account for the comment's UTF-16 width.
        let toks = classify("/* é /* € */ still */ let y = 2;");
        let let_tok = toks.iter().find(|t| t.byte_start == 25).unwrap();
        assert_eq!(let_tok.col, 22);
    }

    #[test]
    fn long_line_columns_incremental_and_correct() {
        // One very long line: columns must stay exact (and, with
        // incremental tracking, linear) far into the line.
        let text = "a ".repeat(50_000) + "🎉 target";
        let toks = classify(&text);
        let target = toks.last().unwrap();
        assert_eq!(target.line, 0);
        // 50_000 * "a " = 100_000 cols, 🎉 is 2 UTF-16 units, + space.
        assert_eq!(target.col, 100_003);
        encode(&toks).unwrap();
    }

    #[test]
    fn cap_exact_fit_not_truncated() {
        let (toks, truncated) = classify_capped("let x", 2);
        assert_eq!(toks.len(), 2);
        assert!(!truncated);
        let (toks, truncated) = classify_capped("let x;", 2);
        assert_eq!(toks.len(), 2);
        assert!(!truncated, "trailing punctuation is not a token");
        let (_, truncated) = classify_capped("let x y", 2);
        assert!(truncated);
        let (toks, truncated) = classify_capped("let x", 0);
        assert!(toks.is_empty());
        assert!(truncated);
    }
}

#[cfg(test)]
mod proof_tests {
    use super::*;

    fn tok(line: u32, col: u32, len: u32) -> SemanticToken {
        SemanticToken {
            line,
            col,
            len,
            token_type: type_index("keyword").unwrap(),
            modifiers: 0,
            byte_start: 0,
        }
    }

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n.max(1) as u64) as usize
        }
    }

    #[test]
    fn proof_codec_rejects_zero_overlap_and_overflow() {
        // Zero-length tokens are not valid wire tokens.
        assert!(encode(&[tok(0, 0, 0)]).is_err());
        assert!(decode(&[0, 0, 0, 15, 0]).is_err());
        // Overlapping tokens (second starts inside first).
        assert!(encode(&[tok(0, 0, 5), tok(0, 3, 1)]).is_err());
        assert!(decode(&[0, 0, 5, 15, 0, 0, 3, 1, 15, 0]).is_err());
        // Duplicate position overlaps too.
        assert!(decode(&[0, 2, 3, 15, 0, 0, 0, 3, 15, 0]).is_err());
        // col + len overflowing u32: saturating end_col used
        // to mask the overlap with the next token.
        assert!(encode(&[tok(0, u32::MAX - 1, 10)]).is_err());
        assert!(encode(&[tok(0, u32::MAX - 1, 10), tok(0, u32::MAX, 1)]).is_err());
        assert!(decode(&[0, u32::MAX - 1, 10, 15, 0]).is_err());
        // Adjacent and next-line tokens still round-trip.
        let toks = vec![tok(0, 0, 5), tok(0, 5, 1), tok(2, 0, 3)];
        assert_eq!(decode(&encode(&toks).unwrap()).unwrap().len(), 3);
    }

    #[test]
    fn proof_multiline_strings_split_per_line() {
        // LSP tokens cannot span lines; block comments already
        // split, strings must too (backtick and escaped
        // newline forms).
        for text in ["let s = `a\nb`;\nlet x = 1;\n", "let s = \"a\\\nb\";\n"] {
            let toks = classify(text);
            let strings: Vec<_> = toks.iter().filter(|t| t.type_name() == "string").collect();
            assert_eq!(strings.len(), 2, "{text:?} -> {toks:?}");
            assert_eq!(strings[0].line, 0);
            assert_eq!(strings[1].line, 1);
            for t in &toks {
                let slice = &text[t.byte_start..];
                let taken: String = {
                    let mut units = 0u32;
                    let mut out = String::new();
                    for c in slice.chars() {
                        if units >= t.len {
                            break;
                        }
                        units += c.len_utf16() as u32;
                        out.push(c);
                    }
                    out
                };
                assert!(!taken.contains('\n'), "token spans lines: {t:?} {taken:?}");
                assert_eq!(utf16_len(&taken), t.len, "{t:?}");
            }
        }
    }

    #[test]
    fn proof_diff_counts_duplicates_as_multiset() {
        let a = vec![tok(0, 0, 3), tok(0, 0, 3), tok(1, 0, 2)];
        let b = vec![tok(0, 0, 3)];
        let d = diff_tokens(&a, &b);
        assert_eq!(d.identical, 1);
        assert_eq!(d.only_a, 2);
        assert_eq!(d.only_b, 0);
        let d = diff_tokens(&b, &a);
        assert_eq!(d.only_b, 2);
        // Same position, different type: changed, not identical.
        let mut other = tok(0, 0, 3);
        other.token_type = type_index("string").unwrap();
        let d = diff_tokens(&[tok(0, 0, 3)], &[other]);
        assert_eq!(d.changed, 1);
        assert_eq!(d.identical, 0);
    }

    #[test]
    fn proof_seeded_classify_invariants() {
        let pieces = [
            "fn ",
            "let ",
            "mut ",
            "éclair",
            "🦀",
            "x1",
            "Foo",
            "MAX_SIZE",
            "(",
            ")",
            "{",
            "}",
            ";",
            ".",
            ",",
            " ",
            "\t",
            "\n",
            "// comment é\n",
            "/* block\nspan */",
            "\"str é\"",
            "`tpl\nline`",
            "'c'",
            "42",
            "3.14",
            "0xFF",
            "+",
            "==",
            "->",
            "#tag\n",
            "a?.b",
            "e\u{301}",
            "αβγ",
            "\"unterminated",
            "/* unterminated",
            "\\",
            "$var",
            "macro!",
            "obj.method()",
            "async ",
            "pub ",
            "/// doc\n",
            "\r\n",
            "\u{202e}",
            "snake_case",
        ];
        let mut rng = Rng(0x5EED_5EED);
        for _ in 0..400 {
            let mut text = String::new();
            for _ in 0..rng.below(60) {
                text.push_str(pieces[rng.below(pieces.len())]);
            }
            let toks = classify(&text);
            assert!(toks.len() <= MAX_TOKENS);
            for pair in toks.windows(2) {
                assert!(
                    pair[1].line > pair[0].line || pair[1].col >= pair[0].col + pair[0].len,
                    "overlap/out of order {pair:?} in {text:?}"
                );
                assert!(pair[1].byte_start >= pair[0].byte_start);
            }
            for t in &toks {
                assert!(t.len > 0, "{t:?}");
                assert_ne!(t.type_name(), "unknown");
                assert_eq!(t.modifiers >> TOKEN_MODIFIERS.len(), 0);
                assert!(text.is_char_boundary(t.byte_start), "{t:?}");
                // The token's UTF-16 length must match the
                // source slice it claims, with no newline in it.
                let mut units = 0u32;
                let mut slice = String::new();
                for c in text[t.byte_start..].chars() {
                    if units >= t.len {
                        break;
                    }
                    units += c.len_utf16() as u32;
                    slice.push(c);
                }
                assert_eq!(units, t.len, "{t:?} slice {slice:?} text {text:?}");
                assert!(!slice.contains('\n'), "{t:?} spans lines in {text:?}");
            }
            // Classified tokens must be encodable wire data.
            let encoded = encode(&toks).unwrap();
            let decoded = decode(&encoded).unwrap();
            assert_eq!(decoded.len(), toks.len());
            for (a, b) in toks.iter().zip(&decoded) {
                assert_eq!(
                    (a.line, a.col, a.len, a.token_type, a.modifiers),
                    (b.line, b.col, b.len, b.token_type, b.modifiers)
                );
            }
        }
    }

    #[test]
    fn proof_seeded_codec_round_trip_and_hostile_decode() {
        let mut rng = Rng(0xC0DE_C0DE);
        for _ in 0..300 {
            // Random valid token stream.
            let mut toks = Vec::new();
            let (mut line, mut col) = (0u32, 0u32);
            for _ in 0..rng.below(50) {
                if rng.below(4) == 0 {
                    line += 1 + rng.below(3) as u32;
                    col = rng.below(10) as u32;
                } else {
                    col += rng.below(10) as u32;
                }
                let len = 1 + rng.below(8) as u32;
                let mut t = tok(line, col, len);
                t.token_type = rng.below(TOKEN_TYPES.len()) as u32;
                t.modifiers = (rng.next() as u32) & ((1 << TOKEN_MODIFIERS.len()) - 1);
                toks.push(t);
                col += len;
            }
            let decoded = decode(&encode(&toks).unwrap()).unwrap();
            assert_eq!(decoded.len(), toks.len());
            // Hostile wire data: invariants or error, never panic.
            let mut data = Vec::new();
            for _ in 0..rng.below(60) * 5 {
                data.push(match rng.below(6) {
                    0 => u32::MAX,
                    1 => 0,
                    _ => rng.below(30) as u32,
                });
            }
            if let Ok(tokens) = decode(&data) {
                for pair in tokens.windows(2) {
                    assert!(
                        pair[1].line > pair[0].line || pair[1].col >= pair[0].col + pair[0].len
                    );
                }
                for t in &tokens {
                    assert!(t.len > 0 && t.col.checked_add(t.len).is_some());
                }
                // And it re-encodes.
                assert!(encode(&tokens).is_ok());
            }
        }
    }
    #[test]
    fn proof7b_diff_cap_and_report_over_cap() {
        let tok = SemanticToken {
            line: 0,
            col: 0,
            len: 1,
            token_type: 0,
            modifiers: 0,
            byte_start: 0,
        };
        let a = vec![tok; MAX_TOKENS + 5];
        let d = diff_tokens(&a, &[tok]);
        assert!(d.truncated);
        assert_eq!(d.identical, 1);
        let big = "x\n".repeat(MAX_TEXT_BYTES);
        let report = report(&big);
        assert!(report.truncated);
        assert_eq!(report.lines, 0);
    }
}
