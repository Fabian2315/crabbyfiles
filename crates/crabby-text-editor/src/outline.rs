//! Document outline (symbol list) and minimap density model.
//!
//! Lexical, not a parser — same honesty rule as the highlighter:
//! declarations are recognised by line shape per language family,
//! so a `fn` inside a string can appear (comment lines are
//! skipped). That is the
//! standard trade for a Notepad-class editor and it is labelled as
//! such in the UI ("Outline" from line shapes, click to jump).
//! Markdown fenced code and YAML front matter are tracked, since
//! headings there are never headings.
//!
//! Hostile-input bounds: at most [`MAX_OUTLINE_ITEMS`] items, names
//! sanitised (controls/bidi/zero-width stripped, whitespace
//! collapsed) and capped at [`MAX_SYMBOL_NAME_CHARS`], and each
//! line is only scanned up to [`MAX_SCAN_BYTES`] — the outline is
//! recomputed on redraw, so a generated megabyte-line file must
//! not turn into unbounded per-frame work or sidebar rows.
//!
//! The minimap model buckets lines into at most `max_rows` rows so
//! the strip can render a whole file at any size; each row carries
//! the longest line, the shallowest indent and a coarse kind for
//! colouring. Pure logic, unit-tested headlessly.

use crate::{Document, Language};

/// Hard cap on outline items returned for one document.
pub const MAX_OUTLINE_ITEMS: usize = 8192;
/// Hard cap on a symbol name, in chars (ellipsis included).
pub const MAX_SYMBOL_NAME_CHARS: usize = 256;
/// Only this prefix of each line is examined for a declaration.
pub const MAX_SCAN_BYTES: usize = 8192;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymbolKind {
    Function,
    Struct,
    Class,
    Enum,
    Trait,
    Impl,
    Module,
    Constant,
    Heading,
    Section,
    Selector,
}

impl SymbolKind {
    /// Short badge shown in the outline sidebar.
    pub fn badge(self) -> &'static str {
        match self {
            SymbolKind::Function => "fn",
            SymbolKind::Struct => "st",
            SymbolKind::Class => "cl",
            SymbolKind::Enum => "en",
            SymbolKind::Trait => "tr",
            SymbolKind::Impl => "im",
            SymbolKind::Module => "mod",
            SymbolKind::Constant => "const",
            SymbolKind::Heading => "#",
            SymbolKind::Section => "§",
            SymbolKind::Selector => "css",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutlineItem {
    pub name: String,
    pub kind: SymbolKind,
    /// 0-based line.
    pub line: usize,
    /// Nesting depth for indentation (indent/4 or heading level-1).
    pub depth: usize,
}

fn indent_cols(line: &str) -> usize {
    let mut cols = 0usize;
    for ch in line.chars() {
        match ch {
            ' ' => cols = cols.saturating_add(1),
            '\t' => cols = cols.saturating_add(4),
            _ => break,
        }
    }
    cols
}

fn indent_depth(line: &str) -> usize {
    (indent_cols(line) / 4).min(6)
}

/// Strip characters that must never reach the sidebar, accessible
/// names or status line (controls incl. escape, bidi overrides /
/// isolates, zero-width and directional marks, BOM, soft hyphen),
/// collapse whitespace, and cap the length. `None` if nothing
/// printable remains.
fn sanitize_name(name: &str) -> Option<String> {
    let mut out = String::new();
    let mut last_space = true; // also trims the front
    for ch in name.chars() {
        // Canonical invisible-format set (proof9): the local
        // copy missed word joiner, invisible operators,
        // deprecated formats, tags, Egyptian, noncharacters.
        if crate::unicode_audit::is_display_hostile(ch) {
            continue;
        }
        if ch.is_whitespace() {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
            continue;
        }
        out.push(ch);
        last_space = false;
        if out.chars().count() > MAX_SYMBOL_NAME_CHARS {
            break;
        }
    }
    let out = out.trim_end().to_string();
    if out.is_empty() {
        return None;
    }
    if out.chars().count() > MAX_SYMBOL_NAME_CHARS {
        let mut capped: String = out.chars().take(MAX_SYMBOL_NAME_CHARS - 1).collect();
        capped.push('…');
        Some(capped)
    } else {
        Some(out)
    }
}

/// First identifier-ish token in `s` (letters, digits, `_`, `-`,
/// `.`, `:`, `$`). Must start with a letter, `_` or `$`, so
/// `fn 123`, `-foo()` and `.bar` yield nothing instead of a
/// punctuation "name".
fn first_ident(s: &str) -> Option<String> {
    let s = s.trim_start();
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_alphabetic() || c == '_' || c == '$' => {}
        _ => return None,
    }
    let mut out = String::new();
    for ch in s.chars() {
        if ch.is_alphanumeric() || matches!(ch, '_' | '-' | '.' | ':' | '$') {
            out.push(ch);
        } else {
            break;
        }
    }
    let out = out
        .trim_matches(|c| matches!(c, '.' | ':' | '-'))
        .to_string();
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Strip leading visibility/qualifier keywords, repeatedly.
fn strip_qualifiers<'a>(mut s: &'a str, quals: &[&str]) -> &'a str {
    loop {
        s = s.trim_start();
        let mut stripped = false;
        for q in quals {
            if let Some(rest) = s.strip_prefix(q) {
                // Qualifier must be a whole word: followed by space
                // or a parenthesised scope like `pub(crate)`.
                if rest.starts_with('(') {
                    if let Some(close) = rest.find(')') {
                        s = &rest[close + 1..];
                        stripped = true;
                        break;
                    }
                }
                if rest.starts_with(|c: char| c.is_whitespace()) {
                    s = rest.trim_start();
                    stripped = true;
                    break;
                }
            }
        }
        if !stripped {
            return s;
        }
    }
}

fn kw<'a>(s: &'a str, word: &str) -> Option<&'a str> {
    let rest = s.strip_prefix(word)?;
    if rest.starts_with(|c: char| c.is_alphanumeric() || c == '_') {
        None
    } else {
        Some(rest.trim_start())
    }
}

/// Skip a balanced `<…>` group at the start of `s` (generic
/// parameters), honouring nesting and `->` in bounds. Returns the
/// remainder, or `s` unchanged if there is no complete group.
fn skip_angle_group(s: &str) -> &str {
    let s = s.trim_start();
    if !s.starts_with('<') {
        return s;
    }
    let mut depth = 0usize;
    let mut prev = '\0';
    for (i, ch) in s.char_indices() {
        match ch {
            '<' => depth += 1,
            '>' if prev != '-' => {
                depth -= 1;
                if depth == 0 {
                    return s[i + 1..].trim_start();
                }
            }
            _ => {}
        }
        prev = ch;
    }
    s
}

/// Byte index just past the `)` matching the `(` at the start of
/// `s`, if balanced on this line.
fn matching_paren(s: &str) -> Option<usize> {
    let mut depth = 0usize;
    for (i, ch) in s.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            _ => {}
        }
    }
    None
}

/// Strip light inline Markdown from a heading (`**bold**`,
/// `` `code` ``, `[text](url)`, `![alt](src)`) for display.
fn md_inline(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '*' | '`' | '~' => {}
            '!' if chars.peek() == Some(&'[') => {}
            '[' => {
                // Link text up to ']', then drop a following (url).
                let mut label = String::new();
                let mut closed = false;
                for c in chars.by_ref() {
                    if c == ']' {
                        closed = true;
                        break;
                    }
                    label.push(c);
                }
                if closed {
                    out.push_str(&md_inline(&label));
                    if chars.peek() == Some(&'(') {
                        for c in chars.by_ref() {
                            if c == ')' {
                                break;
                            }
                        }
                    }
                } else {
                    out.push('[');
                    out.push_str(&label);
                }
            }
            _ => out.push(ch),
        }
    }
    out
}

fn md_heading(s: &str) -> Option<(String, SymbolKind, usize)> {
    let hashes = s.chars().take_while(|&c| c == '#').count();
    if !(1..=6).contains(&hashes) {
        return None;
    }
    let rest = &s[hashes..];
    if !rest.is_empty() && !rest.starts_with([' ', '\t']) {
        return None;
    }
    let mut name = rest.trim();
    // Closing sequence only counts when preceded by whitespace,
    // so `## C#` keeps its name instead of becoming `C`.
    if name.ends_with('#') {
        let trimmed = name.trim_end_matches('#');
        if trimmed.ends_with([' ', '\t']) {
            name = trimmed.trim_end();
        }
    }
    let name = md_inline(name);
    if name.trim().is_empty() {
        None
    } else {
        Some((name, SymbolKind::Heading, hashes - 1))
    }
}

fn rust_line(s: &str, depth: usize) -> Option<(String, SymbolKind, usize)> {
    // `pub` first so `pub const` / `pub static` are seen; the old
    // code checked `const` on the raw line and missed both.
    let after_pub = strip_qualifiers(s, &["pub"]);
    let had_pub = after_pub.len() != s.trim_start().len();
    for word in ["const", "static"] {
        if let Some(rest) = kw(after_pub, word) {
            if word == "const" && kw(rest, "fn").is_some() {
                continue;
            }
            let rest = if word == "static" {
                strip_qualifiers(rest, &["mut"])
            } else {
                rest
            };
            if let Some(name) = first_ident(rest) {
                let tail = rest[name.len()..].trim_start();
                // A typed declaration, not a `static {}` block or a
                // local: require the `:` of `NAME: Type`.
                if tail.starts_with(':')
                    && (had_pub || name.chars().next().is_some_and(|c| c.is_ascii_uppercase()))
                {
                    return Some((name, SymbolKind::Constant, depth));
                }
            }
        }
    }
    let s = strip_qualifiers(
        after_pub,
        &["async", "unsafe", "default", "extern \"C\"", "const"],
    );
    for (word, kind) in [
        ("fn", SymbolKind::Function),
        ("struct", SymbolKind::Struct),
        ("enum", SymbolKind::Enum),
        ("trait", SymbolKind::Trait),
        ("mod", SymbolKind::Module),
        ("type", SymbolKind::Struct),
        ("union", SymbolKind::Struct),
    ] {
        if let Some(rest) = kw(s, word) {
            if let Some(name) = first_ident(skip_angle_group(rest)) {
                return Some((name, kind, depth));
            }
        }
    }
    if let Some(rest) = kw(s, "impl") {
        // `impl Foo`, `impl<T> Foo<T>`, `impl<T: A<B>> Trait for Foo`
        let rest = skip_angle_group(rest);
        let target = match rest.rsplit_once(" for ") {
            Some((_, target)) => target.trim(),
            None => rest,
        };
        let name = first_ident(target.trim_start_matches(['&', '*'])).or_else(|| {
            let t = target.trim_end_matches('{').trim();
            (!t.is_empty()).then(|| t.to_string())
        });
        if let Some(name) = name {
            return Some((format!("impl {name}"), SymbolKind::Impl, depth));
        }
    }
    if let Some(rest) = kw(s, "macro_rules") {
        if let Some(rest) = rest.strip_prefix('!') {
            if let Some(name) = first_ident(rest) {
                return Some((format!("{name}!"), SymbolKind::Function, depth));
            }
        }
    }
    None
}

fn python_line(s: &str, depth: usize) -> Option<(String, SymbolKind, usize)> {
    let s = strip_qualifiers(s, &["async"]);
    for (word, kind) in [("def", SymbolKind::Function), ("class", SymbolKind::Class)] {
        if let Some(rest) = kw(s, word) {
            if let Some(name) = first_ident(rest) {
                return Some((name, kind, depth));
            }
        }
    }
    // Module constant `MAX_SIZE = …` / lambda assignment
    // `handler = lambda …` (optionally annotated).
    if let Some(name) = first_ident(s) {
        let tail = s[name.len()..].trim_start();
        let tail = if let Some(annotated) = tail.strip_prefix(':') {
            match annotated.split_once('=') {
                Some((_, after)) => after.trim_start(),
                None => "",
            }
        } else if let Some(after) = tail.strip_prefix('=') {
            if after.starts_with('=') {
                ""
            } else {
                after.trim_start()
            }
        } else {
            ""
        };
        if !tail.is_empty() {
            if kw(tail, "lambda").is_some()
                || kw(tail, "async").is_some_and(|r| kw(r, "lambda").is_some())
            {
                return Some((name, SymbolKind::Function, depth));
            }
            if depth == 0
                && name.len() > 1
                && name
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
            {
                return Some((name, SymbolKind::Constant, depth));
            }
        }
    }
    None
}

fn js_line(s: &str, depth: usize) -> Option<(String, SymbolKind, usize)> {
    let s = strip_qualifiers(s, &["export", "default", "async", "declare", "abstract"]);
    for (word, kind) in [
        ("function", SymbolKind::Function),
        ("class", SymbolKind::Class),
        ("interface", SymbolKind::Trait),
        ("enum", SymbolKind::Enum),
        ("namespace", SymbolKind::Module),
        ("type", SymbolKind::Struct),
    ] {
        if let Some(rest) = kw(s, word) {
            // `type` only as an alias (`type Foo = …`), not a
            // variable that happens to be named type.
            if word == "type" {
                let Some(name) = first_ident(rest) else {
                    continue;
                };
                let tail = skip_angle_group(&rest[name.len()..]);
                if tail.starts_with('=') {
                    return Some((name, kind, depth));
                }
                continue;
            }
            if let Some(name) = first_ident(rest.trim_start_matches('*')) {
                return Some((name, kind, depth));
            }
        }
    }
    // Class/object methods: `name(args) {`, `async name()`,
    // `get name()`, `static name()`, `constructor()`.
    if depth >= 1 {
        let m = strip_qualifiers(
            s,
            &[
                "public",
                "private",
                "protected",
                "static",
                "async",
                "get",
                "set",
                "readonly",
            ],
        );
        let m = m.strip_prefix('*').unwrap_or(m);
        if let Some(name) = first_ident(m) {
            let tail = m[name.len()..].trim_start();
            const NOT_METHOD: &[&str] = &[
                "if", "for", "while", "switch", "catch", "return", "function", "class", "new",
                "typeof", "else", "do",
            ];
            if tail.starts_with('(')
                && (s.trim_end().ends_with('{') || s.trim_end().ends_with("){"))
                && !NOT_METHOD.contains(&name.as_str())
            {
                return Some((name, SymbolKind::Function, depth));
            }
        }
    }
    // const name = (…) => … / const name = function … / const enum
    for word in ["const", "let", "var"] {
        if let Some(rest) = kw(s, word) {
            if word == "const" {
                if let Some(enum_rest) = kw(rest, "enum") {
                    if let Some(name) = first_ident(enum_rest) {
                        return Some((name, SymbolKind::Enum, depth));
                    }
                }
            }
            if let Some(name) = first_ident(rest) {
                let tail = &rest[name.len()..];
                if tail.contains("=>") || tail.contains("function") {
                    return Some((name, SymbolKind::Function, depth));
                }
            }
        }
    }
    None
}

fn go_line(s: &str, depth: usize) -> Option<(String, SymbolKind, usize)> {
    if let Some(rest) = kw(s, "func") {
        // func Name(…  or  func (r Recv[T]) Name(…
        let rest = if rest.starts_with('(') {
            matching_paren(rest)
                .map(|i| rest[i..].trim_start())
                .unwrap_or(rest)
        } else {
            rest
        };
        if let Some(name) = first_ident(rest) {
            return Some((name, SymbolKind::Function, depth));
        }
    }
    if let Some(rest) = kw(s, "type") {
        if let Some(name) = first_ident(rest) {
            // Kind from the word after the name, not any
            // `interface` substring (`type InterfaceFoo struct`).
            let tail = skip_angle_group(&rest[name.len()..]);
            let kind = if kw(tail, "interface").is_some() {
                SymbolKind::Trait
            } else {
                SymbolKind::Struct
            };
            return Some((name, kind, depth));
        }
    }
    for word in ["const", "var"] {
        if let Some(rest) = kw(s, word) {
            // Grouped `const (` blocks: entries are indented
            // lines of their own; the opener itself is no symbol.
            if rest.starts_with('(') {
                return None;
            }
            if let Some(name) = first_ident(rest) {
                return Some((name, SymbolKind::Constant, depth));
            }
        }
    }
    None
}

/// C/C++ function definition by line shape: `ret name(args) {`,
/// `Foo::bar(args) const {`, `~Foo() {`, `void helper();`.
/// Prototypes (`;`) outline too, so headers have an outline;
/// control statements are excluded.
fn c_function(s: &str, depth: usize) -> Option<(String, SymbolKind, usize)> {
    if s.starts_with('#') || kw(s, "typedef").is_some() {
        return None;
    }
    let open = s.find('(')?;
    let before = s[..open].trim_end();
    // Name is the last identifier-ish run before '(' (allowing a
    // leading '~' for destructors and '::' qualification).
    let name_start = before
        .rfind(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | ':' | '~')))
        .map(|i| i + before[i..].chars().next().map_or(1, |c| c.len_utf8()))
        .unwrap_or(0);
    let name = &before[name_start..];
    let prefix = before[..name_start].trim_end();
    let bare = name.trim_start_matches('~');
    if bare.is_empty()
        || !bare
            .chars()
            .next()
            .is_some_and(|c| c.is_alphabetic() || c == '_')
        || matches!(
            bare,
            "if" | "for" | "while" | "switch" | "return" | "sizeof" | "catch" | "else" | "do"
        )
    {
        return None;
    }
    // Need a return type / qualifier before the name, or a
    // qualified `Foo::bar` — a bare `name(args) {` is a call.
    if prefix.is_empty() && !name.contains("::") && !name.starts_with('~') {
        return None;
    }
    let close = matching_paren(&s[open..])? + open;
    let mut tail = s[close..].trim_start();
    loop {
        let stripped =
            strip_qualifiers(tail, &["const", "noexcept", "override", "final", "mutable"]);
        if stripped.len() == tail.len() {
            break;
        }
        tail = stripped;
    }
    if tail.starts_with('{') || tail.starts_with(':') || tail.starts_with(';') {
        Some((name.to_string(), SymbolKind::Function, depth))
    } else {
        None
    }
}

fn c_line(s: &str, depth: usize) -> Option<(String, SymbolKind, usize)> {
    let s = strip_qualifiers(s, &["static", "inline", "virtual", "constexpr", "template"]);
    let s = skip_angle_group(s);
    for (word, kind) in [
        ("class", SymbolKind::Class),
        ("struct", SymbolKind::Struct),
        ("enum", SymbolKind::Enum),
        ("namespace", SymbolKind::Module),
        ("union", SymbolKind::Struct),
    ] {
        if let Some(rest) = kw(s, word) {
            // `enum class Foo` / `enum struct Foo`
            let rest = if word == "enum" {
                strip_qualifiers(rest, &["class", "struct"])
            } else {
                rest
            };
            if let Some(name) = first_ident(rest) {
                // A forward declaration still names the type; an
                // anonymous `struct {` yields no ident above.
                return Some((name, kind, depth));
            }
        }
    }
    c_function(s, depth)
}

fn shell_line(s: &str, depth: usize) -> Option<(String, SymbolKind, usize)> {
    // `name() {`, `name () {`, `function name {`, `function name() {`
    let (s, had_function) = match kw(s, "function") {
        Some(rest) => (rest, true),
        None => (s, false),
    };
    let name = first_ident(s)?;
    let tail = s[name.len()..].trim_start();
    if tail.starts_with("()") || (had_function && tail.starts_with('{')) {
        Some((name, SymbolKind::Function, depth))
    } else {
        None
    }
}

fn toml_line(s: &str) -> Option<(String, SymbolKind, usize)> {
    let (inner, array) = if let Some(rest) = s.strip_prefix("[[") {
        let end = rest.find("]]")?;
        let tail = rest[end + 2..].trim();
        if !tail.is_empty() && !tail.starts_with('#') {
            return None;
        }
        (&rest[..end], true)
    } else if let Some(rest) = s.strip_prefix('[') {
        let end = rest.find(']')?;
        let tail = rest[end + 1..].trim();
        if !tail.is_empty() && !tail.starts_with('#') {
            return None;
        }
        (&rest[..end], false)
    } else {
        return None;
    };
    let inner = inner.trim();
    if inner.is_empty() {
        return None;
    }
    let depth = inner.matches('.').count().min(6);
    let _ = array;
    let name = inner.to_string();
    Some((name, SymbolKind::Section, depth))
}

fn yaml_line(raw: &str, s: &str) -> Option<(String, SymbolKind, usize)> {
    if s.starts_with('#') || s == "---" || s == "..." {
        return None;
    }
    let depth = (indent_cols(raw) / 2).min(6);
    // List entry mapping: `- name: value`
    let s = s.strip_prefix("- ").map_or(s, |r| r.trim_start());
    // Quoted key.
    if let Some(quote) = s.chars().next().filter(|c| matches!(c, '"' | '\'')) {
        let rest = &s[quote.len_utf8()..];
        let end = rest.find(quote)?;
        let tail = rest[end + quote.len_utf8()..].trim_start();
        if tail == ":" || tail.starts_with(": ") {
            let key = rest[..end].trim();
            if !key.is_empty() {
                return Some((key.to_string(), SymbolKind::Section, depth));
            }
        }
        return None;
    }
    let (key, tail) = s.split_once(':')?;
    // Mapping colon must be followed by space or end-of-line, so
    // `http://…` and `12:30` are not sections.
    if !tail.is_empty() && !tail.starts_with([' ', '\t']) {
        return None;
    }
    let key = key.trim();
    if key.is_empty()
        || !key
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | ' ' | '.'))
        || !key
            .chars()
            .next()
            .is_some_and(|c| c.is_alphabetic() || c == '_')
    {
        return None;
    }
    Some((key.to_string(), SymbolKind::Section, depth))
}

/// Parse a JSON string at the start of `s` (which begins with
/// `"`), returning the unescaped value and the remainder.
fn json_string(s: &str) -> Option<(String, &str)> {
    let mut out = String::new();
    let mut chars = s[1..].char_indices();
    while let Some((i, ch)) = chars.next() {
        match ch {
            '"' => return Some((out, &s[1 + i + 1..])),
            '\\' => {
                let (_, esc) = chars.next()?;
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'b' => out.push('\u{8}'),
                    'f' => out.push('\u{c}'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'u' => {
                        let hex: String = chars.by_ref().take(4).map(|(_, c)| c).collect();
                        if hex.len() != 4 {
                            return None;
                        }
                        let mut code = u32::from_str_radix(&hex, 16).ok()?;
                        // Combine a surrogate pair when present.
                        if (0xD800..0xDC00).contains(&code) {
                            let rest: String = chars.by_ref().take(6).map(|(_, c)| c).collect();
                            if let Some(low) = rest
                                .strip_prefix("\\u")
                                .and_then(|h| u32::from_str_radix(h, 16).ok())
                                .filter(|l| (0xDC00..0xE000).contains(l))
                            {
                                code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                            } else {
                                // Lone surrogate: replacement char,
                                // and the consumed chars are lost —
                                // acceptable for a display name.
                                code = 0xFFFD;
                            }
                        }
                        out.push(char::from_u32(code).unwrap_or('\u{fffd}'));
                    }
                    _ => return None,
                }
            }
            _ => out.push(ch),
        }
    }
    None
}

fn json_line(raw: &str, s: &str) -> Option<(String, SymbolKind, usize)> {
    // 2-space JSON is the norm: depth from indent/2, three levels.
    let depth = (indent_cols(raw) / 2).min(6);
    if depth > 2 || !s.starts_with('"') {
        return None;
    }
    let (key, tail) = json_string(s)?;
    if tail.trim_start().starts_with(':') && !key.trim().is_empty() {
        Some((key, SymbolKind::Section, depth))
    } else {
        None
    }
}

fn css_line(raw: &str, s: &str, depth: usize) -> Option<(String, SymbolKind, usize)> {
    // CSS nesting is usually 2-space indented, below the generic
    // 4-column depth step; any indent means nested.
    let depth = if raw.starts_with(char::is_whitespace) {
        depth.max(1)
    } else {
        depth
    };
    // `} .next {` on one line: look past a closing brace.
    let s = s.strip_prefix('}').map_or(s, |r| r.trim_start());
    let brace = s.find('{')?;
    let name = s[..brace].trim();
    if name.is_empty() {
        return None;
    }
    if name.starts_with('@') {
        // @media/@supports/@keyframes/@layer/@font-face blocks are
        // navigable sections; other at-rules with a block too.
        return Some((name.to_string(), SymbolKind::Section, depth));
    }
    // A declaration never contains '{'; a selector list does.
    // Nested selectors (inside @media) are indented, so depth is
    // not restricted to 0 as before.
    Some((name.to_string(), SymbolKind::Selector, depth))
}

fn html_line(s: &str) -> Option<(String, SymbolKind, usize)> {
    let lower = s.to_ascii_lowercase();
    for (tag, depth) in [
        ("<title", 0usize),
        ("<h1", 0),
        ("<h2", 1),
        ("<h3", 2),
        ("<h4", 3),
        ("<h5", 4),
        ("<h6", 5),
    ] {
        if let Some(pos) = lower.find(tag) {
            // Tag name must end here (`<header` is not `<h`+`eader`,
            // and `<h10` is not a heading).
            let after = lower[pos + tag.len()..].chars().next();
            if !matches!(after, Some('>' | ' ' | '\t')) {
                continue;
            }
            let rest = &s[pos + tag.len()..];
            let gt = rest.find('>')?;
            let inner = &rest[gt + 1..];
            let end = inner.find('<').unwrap_or(inner.len());
            let text = inner[..end]
                .replace("&amp;", "&")
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&quot;", "\"")
                .replace("&#39;", "'")
                .replace("&nbsp;", " ");
            if !text.trim().is_empty() {
                return Some((text, SymbolKind::Heading, depth));
            }
        }
    }
    // Landmark elements with an id: `<main id="app">`.
    for tag in [
        "main", "section", "article", "nav", "header", "footer", "form", "aside",
    ] {
        // Tag name must end here (`<mainframe` is not `<main`),
        // and the id searched for is the quoted ` id=` attribute
        // itself — an earlier `data-id=` must not be mistaken
        // for it (slicing after it could split a multibyte
        // unquoted value and panic).
        // Guard the prefix first: slicing past a shorter line
        // (`<nav>` vs the `header` tag) would panic.
        let after_tag = lower
            .strip_prefix(&format!("<{tag}"))
            .and_then(|rest| rest.chars().next());
        if matches!(after_tag, Some('>' | ' ' | '\t')) {
            for quote in ['"', '\''] {
                if let Some(pos) = lower.find(&format!(" id={quote}")) {
                    let rest = &s[pos + 5..];
                    if let Some(id) = rest.split(quote).next() {
                        if !id.is_empty() {
                            return Some((format!("{tag}#{id}"), SymbolKind::Section, 0));
                        }
                    }
                }
            }
        }
    }
    None
}

fn outline_line(lang: Language, raw: &str) -> Option<(String, SymbolKind, usize)> {
    let depth = indent_depth(raw);
    let s = raw.trim_start();
    if s.is_empty() {
        return None;
    }
    // Comment lines never declare symbols (a `fn` mentioned in a
    // doc comment is prose). Markdown headings start with '#'
    // too, so that family is exempt.
    if lang != Language::Markdown
        && (s.starts_with("//")
            || s.starts_with("/*")
            || s.starts_with('*')
            || s.starts_with("<!--")
            || (s.starts_with('#')
                && matches!(
                    lang,
                    Language::Python | Language::Shell | Language::Toml | Language::Yaml
                )))
    {
        return None;
    }
    match lang {
        Language::Markdown => md_heading(s),
        Language::Rust => rust_line(s, depth),
        Language::Python => python_line(s, depth),
        Language::JavaScript | Language::TypeScript => js_line(s, depth),
        Language::Go => go_line(s, depth),
        Language::C | Language::Cpp => c_line(s, depth),
        Language::Shell => shell_line(s, depth),
        Language::Toml => toml_line(s),
        Language::Yaml => yaml_line(raw, s),
        Language::Json => json_line(raw, s),
        Language::Css => css_line(raw, s, depth),
        Language::Html => html_line(s),
        Language::Plain => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MinimapKind {
    Blank,
    Comment,
    Heading,
    Code,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MinimapRow {
    pub first_line: usize,
    pub last_line: usize,
    /// Longest line in the bucket, chars, capped for scaling.
    pub max_len: usize,
    /// Shallowest indent (chars) among non-blank lines in the bucket.
    pub indent: usize,
    pub kind: MinimapKind,
}

/// The prefix of `raw` examined for a declaration (char-boundary
/// safe), so one generated mega-line costs bounded work.
fn scan_prefix(raw: &str) -> &str {
    if raw.len() <= MAX_SCAN_BYTES {
        return raw;
    }
    let mut end = MAX_SCAN_BYTES;
    while !raw.is_char_boundary(end) {
        end -= 1;
    }
    &raw[..end]
}

impl Document {
    /// Lexical outline of the document (see module docs). Capped
    /// at [`MAX_OUTLINE_ITEMS`] items with sanitised, capped names.
    pub fn outline(&self) -> Vec<OutlineItem> {
        let lang = self.language();
        let mut out: Vec<OutlineItem> = Vec::new();
        // Markdown state: fenced code (marker char + run length),
        // YAML front matter, and the previous text line for setext
        // headings.
        let mut fence: Option<(char, usize)> = None;
        let mut front_matter = false;
        let mut prev_text: Option<(usize, String)> = None;
        for (line, raw) in self.text.lines().enumerate() {
            if out.len() >= MAX_OUTLINE_ITEMS {
                break;
            }
            let raw = scan_prefix(raw);
            if lang == Language::Markdown {
                let trimmed = raw.trim_start();
                let lead = raw.len() - trimmed.len();
                if line == 0 && trimmed == "---" {
                    front_matter = true;
                    continue;
                }
                if front_matter {
                    if trimmed == "---" || trimmed == "..." {
                        front_matter = false;
                    }
                    continue;
                }
                if lead <= 3 && (trimmed.starts_with("```") || trimmed.starts_with("~~~")) {
                    let marker = trimmed.chars().next().unwrap();
                    let run = trimmed.chars().take_while(|&c| c == marker).count();
                    match fence {
                        None => fence = Some((marker, run)),
                        Some((open, open_run)) if marker == open && run >= open_run => {
                            fence = None;
                        }
                        _ => {}
                    }
                    prev_text = None;
                    continue;
                }
                if fence.is_some() {
                    continue;
                }
                // Setext heading: text line underlined by === / ---.
                let underline = trimmed.trim_end();
                if !underline.is_empty()
                    && (underline.chars().all(|c| c == '=') || underline.chars().all(|c| c == '-'))
                {
                    if let Some((prev_line, text)) = prev_text.take() {
                        if let Some(name) = sanitize_name(&md_inline(&text)) {
                            out.push(OutlineItem {
                                name,
                                kind: SymbolKind::Heading,
                                line: prev_line,
                                depth: if underline.starts_with('=') { 0 } else { 1 },
                            });
                        }
                        continue;
                    }
                }
            }
            if let Some((name, kind, depth)) = outline_line(lang, raw) {
                if let Some(name) = sanitize_name(&name) {
                    out.push(OutlineItem {
                        name,
                        kind,
                        line,
                        depth: depth.min(6),
                    });
                }
                prev_text = None;
            } else if lang == Language::Markdown {
                let trimmed = raw.trim();
                prev_text = if trimmed.is_empty()
                    || trimmed.starts_with(['#', '-', '*', '+', '>', '|'])
                    || trimmed.chars().next().is_some_and(|c| c.is_ascii_digit())
                {
                    None
                } else {
                    Some((line, trimmed.to_string()))
                };
            }
        }
        out
    }

    /// Index of the outline item governing `line` (last item at or
    /// above it), for highlighting the current symbol. Items from
    /// [`Document::outline`] are in line order, so this is a
    /// binary search rather than a per-frame linear scan.
    pub fn outline_index_at(&self, items: &[OutlineItem], line: usize) -> Option<usize> {
        let past = items.partition_point(|it| it.line <= line);
        past.checked_sub(1)
    }

    /// Bucket the document into at most `max_rows` minimap rows.
    pub fn minimap_rows(&self, max_rows: usize) -> Vec<MinimapRow> {
        let total = self.text.lines().count();
        if total == 0 {
            // An empty document is one blank line on screen; the
            // bucket loop below must not slice past the empty vec
            // (this panicked the headless render of a fresh tab).
            return vec![MinimapRow {
                first_line: 0,
                last_line: 0,
                max_len: 0,
                indent: 0,
                kind: MinimapKind::Blank,
            }];
        }
        let max_rows = max_rows.max(1);
        let bucket = total.div_ceil(max_rows).max(1);
        let lang = self.language();
        let comment_prefix = lang.line_comment();
        let mut rows: Vec<MinimapRow> = Vec::with_capacity(max_rows.min(total));
        // Stream lines into buckets instead of collecting the whole
        // document into a Vec<&str> on every redraw.
        let mut start = 0usize;
        let mut max_len = 0usize;
        let mut indent = usize::MAX;
        let mut kind = MinimapKind::Blank;
        for (line_no, raw) in self.text.lines().enumerate() {
            if line_no >= start + bucket {
                rows.push(MinimapRow {
                    first_line: start,
                    last_line: line_no - 1,
                    max_len,
                    indent: if indent == usize::MAX {
                        0
                    } else {
                        indent.min(40)
                    },
                    kind,
                });
                start = line_no;
                max_len = 0;
                indent = usize::MAX;
                kind = MinimapKind::Blank;
            }
            let trimmed = raw.trim_start();
            if trimmed.is_empty() {
                continue;
            }
            // Cap the count itself: a mega-line must not be walked
            // in full just to learn it exceeds the scale cap.
            max_len = max_len.max(raw.chars().take(120).count());
            indent = indent.min(indent_cols(raw));
            let line_kind = if lang == Language::Markdown
                && trimmed.starts_with('#')
                && trimmed[1..].starts_with([' ', '\t'])
            {
                MinimapKind::Heading
            } else if comment_prefix.is_some_and(|p| trimmed.starts_with(p))
                || trimmed.starts_with("/*")
                || trimmed.starts_with("* ")
                || trimmed.starts_with("*/")
            {
                MinimapKind::Comment
            } else {
                MinimapKind::Code
            };
            // Code wins over comment/heading inside a bucket so
            // dense code reads as code; heading wins over blank.
            kind = match (kind, line_kind) {
                (MinimapKind::Code, _) => MinimapKind::Code,
                (_, MinimapKind::Code) => MinimapKind::Code,
                (MinimapKind::Heading, _) => MinimapKind::Heading,
                (_, k) => k,
            };
        }
        rows.push(MinimapRow {
            first_line: start,
            last_line: total - 1,
            max_len,
            indent: if indent == usize::MAX {
                0
            } else {
                indent.min(40)
            },
            kind,
        });
        rows
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn doc(path: &str, text: &str) -> Document {
        Document::from_path(PathBuf::from(path), text.to_string())
    }

    #[test]
    fn rust_outline_finds_declarations_with_depth() {
        let d = doc(
            "a.rs",
            "use std::fmt;\n\npub struct Editor {\n    tabs: usize,\n}\n\nimpl Editor {\n    pub fn open(&mut self) {}\n    async fn load(&self) {}\n}\n\npub(crate) enum Mode { A }\nconst MAX_TABS: usize = 9;\nfn main() {}\n",
        );
        let items = d.outline();
        let names: Vec<&str> = items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "Editor",
                "impl Editor",
                "open",
                "load",
                "Mode",
                "MAX_TABS",
                "main"
            ]
        );
        assert_eq!(items[2].depth, 1);
        assert_eq!(items[0].kind, SymbolKind::Struct);
        assert_eq!(items[5].kind, SymbolKind::Constant);
        assert_eq!(d.outline_index_at(&items, 8), Some(3));
        assert_eq!(d.outline_index_at(&items, 0), None);
    }

    #[test]
    fn markdown_python_js_outlines() {
        let md = doc("a.md", "# Title\n\ntext\n## Section\n### Deep\n");
        let items = md.outline();
        assert_eq!(items.len(), 3);
        assert_eq!((items[2].name.as_str(), items[2].depth), ("Deep", 2));

        let py = doc(
            "a.py",
            "class App:\n    def run(self):\n        pass\nasync def fetch():\n    pass\n",
        );
        let names: Vec<String> = py.outline().into_iter().map(|i| i.name).collect();
        assert_eq!(names, ["App", "run", "fetch"]);

        let js = doc(
            "a.ts",
            "export function go() {}\nconst run = () => {};\ninterface Shape {}\n",
        );
        let names: Vec<String> = js.outline().into_iter().map(|i| i.name).collect();
        assert_eq!(names, ["go", "run", "Shape"]);
    }

    #[test]
    fn c_cpp_outline_functions_and_types() {
        let d = doc(
            "a.cpp",
            "#include <vector>\nnamespace app {\nenum class Mode { A };\nclass Editor {\npublic:\n    void open(const char* path) {\n    }\n    ~Editor() {}\n};\nint compute(int x) {\n    if (x) {\n    }\n    return x;\n}\nvoid helper();\n}\n",
        );
        let names: Vec<String> = d.outline().into_iter().map(|i| i.name).collect();
        assert_eq!(
            names,
            ["app", "Mode", "Editor", "open", "~Editor", "compute", "helper"]
        );
    }

    #[test]
    fn outline_depth_across_languages() {
        // Rust static, Python constant, JS type alias + method,
        // Go const/var, shell function forms; comment mentions
        // never outline.
        let rs = doc(
            "a.rs",
            "// fn ghost() {}\nstatic MAX: usize = 9;\nstatic mut COUNT: usize = 0;\n",
        );
        let names: Vec<String> = rs.outline().into_iter().map(|i| i.name).collect();
        assert_eq!(names, ["MAX", "COUNT"]);

        let py = doc("a.py", "# def ghost():\nMAX_SIZE = 10\nx = 1\n");
        let names: Vec<String> = py.outline().into_iter().map(|i| i.name).collect();
        assert_eq!(names, ["MAX_SIZE"]);

        let ts = doc(
            "a.ts",
            "type Shape = { x: number };\nclass App {\n    async run() {\n    }\n    get title() {\n        return '';\n    }\n}\n",
        );
        let names: Vec<String> = ts.outline().into_iter().map(|i| i.name).collect();
        assert_eq!(names, ["Shape", "App", "run", "title"]);

        let go = doc(
            "a.go",
            "package main\nconst Limit = 3\nvar cache = map[string]int{}\n",
        );
        let names: Vec<String> = go.outline().into_iter().map(|i| i.name).collect();
        assert_eq!(names, ["Limit", "cache"]);

        let sh = doc("a.sh", "function build {\n}\ntest_it() {\n}\n");
        let names: Vec<String> = sh.outline().into_iter().map(|i| i.name).collect();
        assert_eq!(names, ["build", "test_it"]);
    }

    #[test]
    fn outline_sections_and_landmarks() {
        let css = doc(
            "a.css",
            "@media (min-width: 600px) {\n  .card:hover {\n    color: red;\n  }\n}\n",
        );
        let items = css.outline();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].name, "@media (min-width: 600px)");
        assert_eq!((items[1].name.as_str(), items[1].depth), (".card:hover", 1));

        let html = doc(
            "a.html",
            "<main id=\"app\">\n<h1>Title</h1>\n<section id='news'>\n<h2>News</h2>\n</section>\n</main>\n",
        );
        let names: Vec<String> = html.outline().into_iter().map(|i| i.name).collect();
        assert_eq!(names, ["main#app", "Title", "section#news", "News"]);

        let toml = doc(
            "a.toml",
            "[package]\nname = \"x\"\n[[bin]]\nname = \"y\"\n[deps.serde]\n",
        );
        let items = toml.outline();
        let names: Vec<&str> = items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["package", "bin", "deps.serde"]);
        assert_eq!(items[2].depth, 1);

        let yaml = doc(
            "a.yaml",
            "server:\n  host: localhost\n  tls:\n    enabled: true\n",
        );
        let names: Vec<String> = yaml.outline().into_iter().map(|i| i.name).collect();
        assert_eq!(names, ["server", "host", "tls", "enabled"]);

        // Fenced markdown headings are code, not outline.
        let md = doc("a.md", "# Real\n```\n# ghost\n```\n");
        let names: Vec<String> = md.outline().into_iter().map(|i| i.name).collect();
        assert_eq!(names, ["Real"]);
    }

    #[test]
    fn minimap_buckets_and_kinds() {
        let text = (0..100)
            .map(|i| {
                if i % 10 == 0 {
                    "// comment".to_string()
                } else {
                    format!("let x{i} = {i};")
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        let d = doc("a.rs", &text);
        let rows = d.minimap_rows(10);
        assert_eq!(rows.len(), 10);
        assert_eq!(rows[0].first_line, 0);
        assert_eq!(rows[9].last_line, 99);
        assert_eq!(rows[0].kind, MinimapKind::Code); // code wins in bucket
        assert!(rows.iter().all(|r| r.max_len > 0 && r.max_len <= 120));

        let small = doc("a.md", "# Hi\n\nbody\n");
        let rows = small.minimap_rows(50);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].kind, MinimapKind::Heading);
        assert_eq!(rows[1].kind, MinimapKind::Blank);
    }

    #[test]
    fn minimap_empty_document_is_one_blank_row() {
        // Regression: a fresh Untitled tab panicked the headless
        // screenshot render (range end 1 on an empty line vec).
        let empty = doc("untitled.txt", "");
        let rows = empty.minimap_rows(200);
        assert_eq!(rows.len(), 1);
        assert_eq!((rows[0].first_line, rows[0].last_line), (0, 0));
        assert_eq!(rows[0].kind, MinimapKind::Blank);
        assert_eq!(rows[0].max_len, 0);
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;
    use std::path::PathBuf;

    fn doc(path: &str, text: &str) -> Document {
        Document::from_path(PathBuf::from(path), text.to_string())
    }

    fn names(path: &str, text: &str) -> Vec<String> {
        doc(path, text)
            .outline()
            .into_iter()
            .map(|i| i.name)
            .collect()
    }

    #[test]
    fn caps_and_sanitised_names() {
        // Item cap: a generated file cannot flood the sidebar.
        let text = (0..(MAX_OUTLINE_ITEMS + 500))
            .map(|i| format!("fn f{i}() {{}}"))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(doc("a.rs", &text).outline().len(), MAX_OUTLINE_ITEMS);
        // Name cap + bidi/control stripping (heading path).
        let long = format!("# {}\u{202e}evil\u{7}\n", "x".repeat(400));
        let items = doc("a.md", &long).outline();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].name.chars().count(), MAX_SYMBOL_NAME_CHARS);
        assert!(items[0].name.ends_with('…'));
        assert!(!items[0].name.contains('\u{202e}'));
        // Control-only heading yields no item.
        assert!(doc("a.md", "# \u{202e}\u{200b}\n").outline().is_empty());
        // Punctuation/digit "names" are not symbols.
        assert!(names("a.rs", "fn 123() {}\n").is_empty());
    }

    #[test]
    fn rust_pub_const_static_impl_generics() {
        let text = "pub const MAX: usize = 9;\npub(crate) static mut COUNT: usize = 0;\nconst fn helper() {}\nimpl<T: Clone> Foo<T> {}\nimpl<T: Fn() -> u8> Bar for Foo<T> {}\nmacro_rules ! make { () => {} }\n";
        assert_eq!(
            names("a.rs", text),
            ["MAX", "COUNT", "helper", "impl Foo", "impl Foo", "make!"]
        );
    }

    #[test]
    fn markdown_fence_front_matter_setext() {
        let text = "---\ntitle: Hi\n---\n# Real\n\n```\n# Not a heading\n```\n\nSetext Title\n============\n\nSub Title\n---------\n\n## C#\n## [Link](https://x) **Bold** ##\n";
        let items = doc("a.md", text).outline();
        let got: Vec<(&str, usize)> = items.iter().map(|i| (i.name.as_str(), i.depth)).collect();
        assert_eq!(
            got,
            [
                ("Real", 0),
                ("Setext Title", 0),
                ("Sub Title", 1),
                ("C#", 1),
                ("Link Bold", 1)
            ]
        );
    }

    #[test]
    fn toml_yaml_json_shapes() {
        assert_eq!(
            names(
                "a.toml",
                "[package] # meta\n[[bin]]\n[deps.serde]\nnot a [section]\n"
            ),
            ["package", "bin", "deps.serde"]
        );
        // http:// is not a section; nested keys appear with depth.
        let y = doc(
            "a.yaml",
            "name: app\nurl: http://example.com\nbuild:\n  target: release\n    deep: x\n",
        );
        let items = y.outline();
        assert_eq!(
            items
                .iter()
                .map(|i| (i.name.as_str(), i.depth))
                .collect::<Vec<_>>(),
            [
                ("name", 0),
                ("url", 0),
                ("build", 0),
                ("target", 1),
                ("deep", 2)
            ]
        );
        // Escaped quotes / unicode in JSON keys.
        let j = names(
            "a.json",
            "{\n  \"a\\\"b\": 1,\n  \"caf\\u00e9\": {\n    \"nested\": 2\n  }\n}\n",
        );
        assert_eq!(j, ["a\"b", "café", "nested"]);
    }

    #[test]
    fn css_html_shell_go_c_shapes() {
        assert_eq!(
            names(
                "a.css",
                "@media (min-width: 600px) {\n  .card { color: red; }\n}\n@keyframes spin {\n}\n"
            ),
            ["@media (min-width: 600px)", ".card", "@keyframes spin"]
        );
        assert_eq!(
            names(
                "a.html",
                "<title>My &amp; Page</title>\n<header>x</header>\n<h2 id=\"s\">Section</h2>\n"
            ),
            ["My & Page", "Section"]
        );
        assert_eq!(
            names(
                "a.sh",
                "function build {\n}\ntest_it() {\n}\ndeploy () {\n}\n"
            ),
            ["build", "test_it", "deploy"]
        );
        let go = doc("a.go", "const Pi = 3.14\ntype InterfaceFoo struct{}\ntype Shape interface{}\nfunc (r Recv[T]) Run() {}\n");
        let items = go.outline();
        assert_eq!(items[1].kind, SymbolKind::Struct);
        assert_eq!(items[2].kind, SymbolKind::Trait);
        assert_eq!(
            items.iter().map(|i| i.name.as_str()).collect::<Vec<_>>(),
            ["Pi", "InterfaceFoo", "Shape", "Run"]
        );
        assert_eq!(
            names("a.cpp", "enum class Color { Red };\nint add(int a, int b) {\n  if (a) {\n  }\n  return a + b;\n}\nvoid Foo::bar() const {\n}\nint proto(int);\n"),
            ["Color", "add", "Foo::bar", "proto"]
        );
    }

    #[test]
    fn python_js_extras() {
        assert_eq!(
            names("a.py", "MAX_SIZE = 10\nhandler = lambda e: e\nx = 5\n"),
            ["MAX_SIZE", "handler"]
        );
        assert_eq!(
            names(
                "a.ts",
                "type Id = string;\nexport const enum Dir { Up }\nconst go = async () => {};\n"
            ),
            ["Id", "Dir", "go"]
        );
    }

    #[test]
    fn index_at_and_minimap_bounds() {
        let d = doc("a.rs", "fn a() {}\nfn b() {}\nfn c() {}\n");
        let items = d.outline();
        assert_eq!(d.outline_index_at(&items, usize::MAX), Some(2));
        assert_eq!(d.outline_index_at(&[], 10), None);
        // Mega-line: max_len capped, rows still bounded.
        let big = format!("{}\nshort\n", "x".repeat(100_000));
        let rows = doc("a.rs", &big).minimap_rows(1);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].max_len, 120);
        assert_eq!(rows[0].last_line, 1);
    }
    #[test]
    fn proof3_html_landmark_hostile_id_attributes() {
        // `data-id=` must not be mistaken for the quoted `id=`
        // (slicing after it panicked on the multibyte value), and
        // `<mainframe` is not the `<main` landmark.
        let d = doc(
            "a.html",
            "<main data-id=\u{e9} id=\"x\">\n<mainframe id=\"y\">\n<nav>\n<section id='app'>\n",
        );
        let names: Vec<String> = d.outline().into_iter().map(|i| i.name).collect();
        assert_eq!(names, ["main#x", "section#app"]);
    }
    #[test]
    fn proof9_sanitize_name_canonical_format_set() {
        assert_eq!(sanitize_name("\u{e0041}\u{2060}"), None);
        assert_eq!(sanitize_name("a\u{13430}b"), Some("ab".to_string()));
        assert_eq!(sanitize_name("a\u{2061}\u{fff9}b"), Some("ab".to_string()));
    }
}
