//! Markdown subset parser: source text -> structured blocks.
//!
//! Supported blocks: ATX headings (`#`..`######`), setext headings
//! (`===` / `---` underlines), paragraphs, bullet / ordered /
//! checkbox list items (with indent depth), fenced code, block
//! quotes, horizontal rules, GFM tables (`| a | b |` + `|---|:-:|`)
//! and standalone images (`![alt](src "title")`). Supported inline
//! spans: `**bold**`, `*italic*` / `_italic_`, `` `code` ``,
//! `~~strike~~`, `[label](url)`, inline images `![alt](src)`,
//! autolinks (`<https://…>`, bare `https://…` / `www.…`), backslash
//! escapes, reference links (`[label][ref]`, `[label][]`,
//! `[label]` with a `[ref]: dest` definition line), and wiki
//! links `[[Title]]` / `[[Title|alias]]` (link target
//! `note:Title`). Anything unrecognised degrades to literal
//! paragraph text, so no user content is ever dropped. Raw HTML
//! is literal text, never active content, and link/image
//! destinations with a scheme outside http/https/mailto/tel/
//! note (relative paths and anchors are fine) are neutralised
//! to plain label text: `javascript:`, `data:`, `vbscript:`,
//! `file:` and friends never become a live link. Front matter
//! is stripped at import time (`persist::parse_imported_markdown`);
//! this block parser preserves a leading `---` block as ordinary
//! content rather than dropping it. `blocks_to_markdown` is the
//! canonical serializer: parse -> serialize -> parse is stable
//! and serialize is idempotent on its own output.

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Span {
    pub text: String,
    pub bold: bool,
    pub italic: bool,
    pub code: bool,
    pub strike: bool,
    pub link: Option<String>,
    /// Inline image: `text` is the alt text, `link` the source.
    pub image: bool,
}

impl Span {
    pub fn plain(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            ..Self::default()
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Block {
    Heading {
        level: u8,
        spans: Vec<Span>,
    },
    Paragraph {
        spans: Vec<Span>,
    },
    Bullet {
        depth: usize,
        spans: Vec<Span>,
    },
    Ordered {
        depth: usize,
        number: u64,
        spans: Vec<Span>,
    },
    Checkbox {
        depth: usize,
        checked: bool,
        /// 0-based index among checkboxes in the document; the GUI
        /// and `Store::toggle_checkbox` address items by this.
        index: usize,
        spans: Vec<Span>,
    },
    Code {
        language: String,
        text: String,
    },
    Quote {
        spans: Vec<Span>,
    },
    /// GFM table. `aligns.len() == header.len()`; body rows are
    /// padded/truncated to the header width at parse time.
    Table {
        header: Vec<Vec<Span>>,
        aligns: Vec<Align>,
        rows: Vec<Vec<Vec<Span>>>,
    },
    /// Standalone image line. The GUI shows an attachment card;
    /// image bytes are resolved through the note's attachments.
    Image {
        alt: String,
        src: String,
        title: Option<String>,
    },
    Rule,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Align {
    None,
    Left,
    Center,
    Right,
}

impl Block {
    /// Plain text of the block (markup stripped).
    pub fn plain_text(&self) -> String {
        fn join(spans: &[Span]) -> String {
            spans.iter().map(|s| s.text.as_str()).collect()
        }
        match self {
            Block::Heading { spans, .. }
            | Block::Paragraph { spans }
            | Block::Bullet { spans, .. }
            | Block::Ordered { spans, .. }
            | Block::Checkbox { spans, .. }
            | Block::Quote { spans } => join(spans),
            Block::Code { text, .. } => text.clone(),
            Block::Table { header, rows, .. } => {
                let cell = |c: &Vec<Span>| join(c);
                let mut lines = vec![header.iter().map(cell).collect::<Vec<_>>().join(" | ")];
                for row in rows {
                    lines.push(row.iter().map(cell).collect::<Vec<_>>().join(" | "));
                }
                lines.join("\n")
            }
            Block::Image { alt, .. } => alt.clone(),
            Block::Rule => String::new(),
        }
    }
}

/// Inline nesting cap: bold/italic/strike content is parsed
/// recursively, and a hostile body (imported/synced) must not
/// be able to grow the call stack without bound. Past the cap
/// the inner text stays a single literal span (flags applied).
const MAX_INLINE_DEPTH: usize = 32;
/// Table width cap: a separator row of millions of cells would
/// otherwise force every body row to be padded to that width.
const MAX_TABLE_COLUMNS: usize = 64;

/// Link destination cap: past this the label stays plain text.
const MAX_LINK_DEST_CHARS: usize = 8192;
/// Link/image title cap (chars); longer titles are truncated.
const MAX_LINK_TITLE_CHARS: usize = 1024;
/// Reference-definition cap per document; extra definitions
/// stay literal paragraph text.
const MAX_REFERENCE_DEFS: usize = 256;
/// Link-label scan cap: a label longer than this is literal
/// text (also bounds hostile `[[[[...` rescans).
const MAX_LABEL_CHARS: usize = 1024;

type ReferenceDefs = std::collections::HashMap<String, (String, Option<String>)>;

fn normalize_ref_label(label: &str) -> String {
    label
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

/// Undo backslash escapes of ASCII punctuation.
fn unescape_punct(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut chars = src.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' && chars.peek().is_some_and(|n| n.is_ascii_punctuation()) {
            out.push(chars.next().unwrap());
        } else {
            out.push(c);
        }
    }
    out
}

/// Decode the HTML entities that could disguise a scheme
/// (`&#106;avascript:`, `javascript&colon;`, tab/newline
/// entities) for the safety check only; the stored href is
/// never rewritten by this.
fn decode_scheme_entities(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut rest = src;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let tail = &rest[amp..];
        let Some(semi) = tail.find(';').filter(|&i| i <= 12) else {
            out.push_str(tail);
            return out;
        };
        let entity = &tail[1..semi];
        let decoded = if let Some(num) = entity.strip_prefix('#') {
            let value = match num.strip_prefix(['x', 'X']) {
                Some(hex) => u32::from_str_radix(hex, 16).ok(),
                None => num.parse::<u32>().ok(),
            };
            value.and_then(char::from_u32)
        } else {
            match entity.to_ascii_lowercase().as_str() {
                "colon" => Some(':'),
                "tab" => Some('\t'),
                "newline" => Some('\n'),
                "sol" => Some('/'),
                _ => None,
            }
        };
        match decoded {
            Some(c) => {
                out.push(c);
                rest = &tail[semi + 1..];
            }
            None => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Is this link/image destination safe to keep live? Relative
/// paths, anchors and protocol-relative URLs are fine; an
/// explicit scheme must be http, https, mailto, tel or the
/// internal `note:` wiki scheme. Obfuscations browsers and
/// CommonMark renderers honour (leading control characters,
/// embedded tab/newline, HTML entities in the scheme) are
/// seen through before the decision.
pub fn is_safe_link_target(href: &str) -> bool {
    if href.chars().count() > MAX_LINK_DEST_CHARS {
        return false;
    }
    if href
        .chars()
        .any(|c| (c as u32) < 0x20 && !matches!(c, '\t' | '\n' | '\r'))
        || href.contains('\u{7f}')
    {
        return false;
    }
    // Decode repeatedly so double-encoded schemes are caught.
    let mut cleaned = href.to_string();
    for _ in 0..3 {
        let next = decode_scheme_entities(&cleaned);
        if next == cleaned {
            break;
        }
        cleaned = next;
    }
    let cleaned: String = cleaned
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .collect();
    let cleaned = cleaned.trim_start_matches(|c: char| (c as u32) <= 0x20);
    let mut chars = cleaned.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() => {}
        // Relative path, anchor, protocol-relative, empty.
        _ => return true,
    }
    for c in chars {
        match c {
            ':' => {
                let scheme = cleaned.split(':').next().unwrap_or("");
                return matches!(
                    scheme.to_ascii_lowercase().as_str(),
                    "http" | "https" | "mailto" | "tel" | "note"
                );
            }
            c if c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.') => {}
            // `/`, `?`, `#`, space etc. before any colon: a
            // relative reference, not a scheme.
            _ => return true,
        }
    }
    true
}

/// The destination to keep, or `None` when it must be
/// neutralised to plain label text.
fn safe_dest(href: &str) -> Option<String> {
    is_safe_link_target(href).then(|| href.to_string())
}

/// Index of the `]` closing a label that starts at `start`
/// (just after `[`). Escaped brackets do not close, nested
/// brackets balance, and the scan is length-capped.
fn find_label_close(chars: &[char], start: usize) -> Option<usize> {
    let mut depth = 1usize;
    let mut i = start;
    while i < chars.len() && i - start <= MAX_LABEL_CHARS {
        match chars[i] {
            '\\' if chars.get(i + 1).is_some_and(|c| c.is_ascii_punctuation()) => i += 1,
            '[' => depth += 1,
            ']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Index of the `)` closing a link destination that starts at
/// `start` (just after `](`). Angle-bracket destinations
/// (`<attachments/map (2).png>`) may contain spaces and parens;
/// plain destinations may contain balanced parens (and, for
/// bodies written by older imports, spaces). The first
/// unbalanced `)` closes.
fn find_link_dest_end(chars: &[char], start: usize) -> Option<usize> {
    if chars.get(start) == Some(&'<') {
        let mut i = start + 1;
        while i < chars.len() {
            match chars[i] {
                '\\' if chars.get(i + 1).is_some_and(|c| c.is_ascii_punctuation()) => i += 1,
                '>' => return (chars.get(i + 1) == Some(&')')).then_some(i + 1),
                _ => {}
            }
            i += 1;
        }
        return None;
    }
    let mut depth = 0usize;
    let mut i = start;
    while i < chars.len() {
        match chars[i] {
            '\\' if chars.get(i + 1).is_some_and(|c| c.is_ascii_punctuation()) => i += 1,
            '(' => depth += 1,
            ')' if depth == 0 => return Some(i),
            ')' => depth -= 1,
            _ => {}
        }
        i += 1;
    }
    None
}

/// Parse inline markup into spans. Delimiters without a closing
/// partner stay literal.
pub fn parse_inline(src: &str) -> Vec<Span> {
    parse_inline_depth(src, 0, &ReferenceDefs::new())
}

fn parse_inline_depth(src: &str, depth: usize, refs: &ReferenceDefs) -> Vec<Span> {
    let chars: Vec<char> = src.chars().collect();
    let mut spans: Vec<Span> = Vec::new();
    let mut buf = String::new();
    let mut i = 0usize;

    let flush = |spans: &mut Vec<Span>, buf: &mut String| {
        if !buf.is_empty() {
            spans.push(Span::plain(std::mem::take(buf)));
        }
    };
    // Delimiter positions, indexed once: searching for a closing
    // delimiter by rescanning to end-of-text at every opener is
    // quadratic on hostile input (`[[[[...`, `[[a [[a ...` with
    // no closers in a 16 MiB imported body). Binary search in
    // the position list keeps each lookup logarithmic.
    let mut positions: std::collections::HashMap<char, Vec<usize>> = Default::default();
    let mut pair_positions: std::collections::HashMap<char, Vec<usize>> = Default::default();
    // An emphasis delimiter escaped by an odd run of
    // backslashes (`\_`, `\*`, `\~`) is literal text and
    // must not close an emphasis span.
    let is_escaped = |idx: usize| -> bool {
        let mut backslashes = 0usize;
        let mut j = idx;
        while j > 0 && chars[j - 1] == '\\' {
            backslashes += 1;
            j -= 1;
        }
        backslashes % 2 == 1
    };
    for (idx, &c) in chars.iter().enumerate() {
        if matches!(c, ']' | ')' | '>' | '`' | '*' | '~' | '_') {
            if matches!(c, '*' | '~' | '_') && is_escaped(idx) {
                continue;
            }
            positions.entry(c).or_default().push(idx);
            if chars.get(idx + 1) == Some(&c)
                && !(matches!(c, '*' | '~' | '_') && is_escaped(idx + 1))
            {
                pair_positions.entry(c).or_default().push(idx);
            }
        }
    }
    let find = |from: usize, delim: &[char]| -> Option<usize> {
        let list = match delim {
            [c] => positions.get(c)?,
            [c, d] if c == d => pair_positions.get(c)?,
            _ => return None,
        };
        let at = list.partition_point(|&p| p < from);
        list.get(at).copied()
    };
    let slice = |a: usize, b: usize| -> String { chars[a..b].iter().collect() };
    // Backtick runs by length, for run-length-aware code spans
    // (a double-backtick span may contain single backticks).
    let mut tick_runs: std::collections::HashMap<usize, Vec<usize>> = Default::default();
    {
        let mut i = 0usize;
        while i < chars.len() {
            if chars[i] == '`' {
                let start = i;
                while i < chars.len() && chars[i] == '`' {
                    i += 1;
                }
                tick_runs.entry(i - start).or_default().push(start);
            } else {
                i += 1;
            }
        }
    }

    while i < chars.len() {
        let c = chars[i];
        // Backslash escape of ASCII punctuation: literal next char.
        if c == '\\' {
            if let Some(&next) = chars.get(i + 1) {
                if next.is_ascii_punctuation() {
                    buf.push(next);
                    i += 2;
                    continue;
                }
            }
        }
        // ![alt](src) / ![alt][ref] inline image (before links).
        if c == '!' && chars.get(i + 1) == Some(&'[') {
            if let Some(close) = find_label_close(&chars, i + 2) {
                if let Some((dest, _title, end)) =
                    link_destination(&chars, close, &slice(i + 2, close), refs)
                {
                    flush(&mut spans, &mut buf);
                    let alt = unescape_punct(&slice(i + 2, close));
                    match safe_dest(&dest) {
                        Some(src) => spans.push(Span {
                            text: alt,
                            link: Some(src),
                            image: true,
                            ..Span::default()
                        }),
                        // Dangerous scheme: inert alt text only.
                        None => spans.push(Span::plain(alt)),
                    }
                    i = end;
                    continue;
                }
            }
        }
        // <https://…> / <mailto:…> autolink.
        if c == '<' {
            if let Some(end) = find(i + 1, &['>']) {
                let inner = slice(i + 1, end);
                if (inner.contains("://") || inner.starts_with("mailto:"))
                    && !inner.contains(char::is_whitespace)
                    && is_safe_link_target(&inner)
                {
                    flush(&mut spans, &mut buf);
                    spans.push(Span {
                        text: inner.clone(),
                        link: Some(inner),
                        ..Span::default()
                    });
                    i = end + 1;
                    continue;
                }
            }
        }
        // Bare URL autolink at a word boundary.
        if (c == 'h' || c == 'w') && (i == 0 || chars[i - 1].is_whitespace() || chars[i - 1] == '(')
        {
            // Prefix check on the char slice: collecting the
            // rest of the text here made `h h h ...` quadratic.
            let starts = |pat: &str| {
                chars.len() - i >= pat.len()
                    && pat.chars().enumerate().all(|(k, pc)| chars[i + k] == pc)
            };
            let is_url = starts("https://") || starts("http://") || starts("www.");
            if is_url {
                let mut end = i;
                while end < chars.len()
                    && !chars[end].is_whitespace()
                    && chars[end] != '<'
                    && chars[end] != '>'
                {
                    end += 1;
                }
                // Trailing sentence punctuation is not part of the URL.
                let mut trimmed = end;
                while trimmed > i && matches!(chars[trimmed - 1], '.' | ',' | ';' | ':' | '!' | '?')
                {
                    trimmed -= 1;
                }
                if trimmed > i && chars[trimmed - 1] == ')' && !slice(i, trimmed).contains('(') {
                    trimmed -= 1;
                }
                let url = slice(i, trimmed);
                let href = if url.starts_with("www.") {
                    format!("https://{url}")
                } else {
                    url.clone()
                };
                flush(&mut spans, &mut buf);
                spans.push(Span {
                    text: url,
                    link: Some(href),
                    ..Span::default()
                });
                i = trimmed;
                continue;
            }
        }
        // `code` / ``code ` with ticks`` (run-length aware).
        if c == '`' {
            let run = chars[i..].iter().take_while(|&&ch| ch == '`').count();
            let close = tick_runs.get(&run).and_then(|starts| {
                let at = starts.partition_point(|&p| p < i + run);
                starts.get(at).copied()
            });
            if let Some(end) = close {
                if end > i + run {
                    flush(&mut spans, &mut buf);
                    let mut text = slice(i + run, end).replace('\n', " ");
                    // Table-escaped pipes inside code spans are
                    // the GFM convention; show the pipe itself.
                    text = text.replace("\\|", "|");
                    if text.len() > 1
                        && text.starts_with(' ')
                        && text.ends_with(' ')
                        && !text.trim().is_empty()
                    {
                        text = text[1..text.len() - 1].to_string();
                    }
                    spans.push(Span {
                        text,
                        code: true,
                        ..Span::default()
                    });
                    i = end + run;
                    continue;
                }
            }
            // Unmatched run stays literal, whole run at once.
            for _ in 0..run {
                buf.push('`');
            }
            i += run;
            continue;
        }
        // **bold** / ~~strike~~
        if (c == '*' || c == '~') && chars.get(i + 1) == Some(&c) {
            if let Some(end) = find(i + 2, &[c, c]) {
                if end > i + 2 {
                    flush(&mut spans, &mut buf);
                    // Bold content may itself carry italic/code spans.
                    let inner_spans = if depth >= MAX_INLINE_DEPTH {
                        vec![Span::plain(slice(i + 2, end))]
                    } else {
                        parse_inline_depth(&slice(i + 2, end), depth + 1, refs)
                    };
                    for mut inner in inner_spans {
                        if c == '*' {
                            inner.bold = true;
                        } else {
                            inner.strike = true;
                        }
                        spans.push(inner);
                    }
                    i = end + 2;
                    continue;
                }
            }
        }
        // *italic* / _italic_
        if c == '*' || c == '_' {
            if let Some(end) = find(i + 1, &[c]) {
                if end > i + 1 {
                    flush(&mut spans, &mut buf);
                    let inner_spans = if depth >= MAX_INLINE_DEPTH {
                        vec![Span::plain(slice(i + 1, end))]
                    } else {
                        parse_inline_depth(&slice(i + 1, end), depth + 1, refs)
                    };
                    for mut inner in inner_spans {
                        inner.italic = true;
                        spans.push(inner);
                    }
                    i = end + 1;
                    continue;
                }
            }
        }
        // [[Title]] / [[Title|alias]] / [[Title#Heading]]
        if c == '[' && chars.get(i + 1) == Some(&'[') {
            if let Some(end) = find(i + 2, &[']', ']']) {
                if end > i + 2 {
                    let inner = slice(i + 2, end).replace("\\|", "|");
                    let (target_part, alias) = match inner.split_once('|') {
                        Some((t, a)) => (t, Some(a.trim().to_string())),
                        None => (inner.as_str(), None),
                    };
                    let target = target_part
                        .split('#')
                        .next()
                        .unwrap_or(target_part)
                        .trim()
                        .to_string();
                    if !target.is_empty() {
                        flush(&mut spans, &mut buf);
                        spans.push(Span {
                            text: alias
                                .filter(|a| !a.is_empty())
                                .unwrap_or_else(|| target.clone()),
                            link: Some(format!("note:{target}")),
                            ..Span::default()
                        });
                        i = end + 2;
                        continue;
                    }
                }
            }
        }
        // [label](url) / [label][ref] / [label][] / [label]
        if c == '[' {
            if let Some(close) = find_label_close(&chars, i + 1) {
                if close > i + 1 {
                    if let Some((dest, _title, end)) =
                        link_destination(&chars, close, &slice(i + 1, close), refs)
                    {
                        flush(&mut spans, &mut buf);
                        let label = unescape_punct(&slice(i + 1, close));
                        match safe_dest(&dest) {
                            Some(href) => spans.push(Span {
                                text: label,
                                link: Some(href),
                                ..Span::default()
                            }),
                            // Dangerous scheme: inert label only.
                            None => spans.push(Span::plain(label)),
                        }
                        i = end;
                        continue;
                    }
                }
            }
        }
        buf.push(c);
        i += 1;
    }
    flush(&mut spans, &mut buf);
    if spans.is_empty() {
        spans.push(Span::plain(""));
    }
    spans
}

/// Destination for a label whose `]` is at `close`: inline
/// `(dest "title")`, full/collapsed reference `[ref]` / `[]`,
/// or shortcut reference (the label itself is the reference).
/// Returns (destination, title, index just past the construct).
fn link_destination(
    chars: &[char],
    close: usize,
    label: &str,
    refs: &ReferenceDefs,
) -> Option<(String, Option<String>, usize)> {
    let slice = |a: usize, b: usize| -> String { chars[a..b].iter().collect() };
    match chars.get(close + 1) {
        Some('(') => {
            let end = find_link_dest_end(chars, close + 2)?;
            let (dest, title) = split_link_target(&slice(close + 2, end));
            Some((dest, title, end + 1))
        }
        Some('[') => {
            let ref_close = find_label_close(chars, close + 2)?;
            let raw_ref = slice(close + 2, ref_close);
            let key = normalize_ref_label(if raw_ref.trim().is_empty() {
                label
            } else {
                &raw_ref
            });
            let (dest, title) = refs.get(&key)?;
            Some((dest.clone(), title.clone(), ref_close + 1))
        }
        _ => {
            if refs.is_empty() {
                return None;
            }
            let (dest, title) = refs.get(&normalize_ref_label(label))?;
            Some((dest.clone(), title.clone(), close + 1))
        }
    }
}

/// Split a link target `url "title"` / `url 'title'` / `<url>`.
/// Only a quoted tail is a title: an unquoted tail is part of
/// the destination (attachment paths with spaces, written by
/// older imports as `attachments/map (2).png`, stay whole).
/// Backslash escapes in the destination and title are undone,
/// and titles are capped at `MAX_LINK_TITLE_CHARS`.
pub fn split_link_target(raw: &str) -> (String, Option<String>) {
    let raw = raw.trim();
    let quoted_title = |tail: &str| -> Option<String> {
        let tail = tail.trim();
        let quote = tail.chars().next().filter(|c| *c == '"' || *c == '\'')?;
        let title = tail.strip_prefix(quote)?.strip_suffix(quote)?;
        let title: String = unescape_punct(title)
            .chars()
            .take(MAX_LINK_TITLE_CHARS)
            .collect();
        (!title.is_empty()).then_some(title)
    };
    if let Some(rest) = raw.strip_prefix('<') {
        // First unescaped `>` ends the angle destination.
        let mut i = 0usize;
        let bytes: Vec<char> = rest.chars().collect();
        while i < bytes.len() {
            match bytes[i] {
                '\\' if bytes.get(i + 1).is_some_and(|c| c.is_ascii_punctuation()) => i += 1,
                '>' => {
                    let url: String = bytes[..i].iter().collect();
                    let tail: String = bytes[i + 1..].iter().collect();
                    return (unescape_punct(&url), quoted_title(&tail));
                }
                _ => {}
            }
            i += 1;
        }
    }
    match raw.split_once(char::is_whitespace) {
        Some((url, tail)) => match quoted_title(tail) {
            Some(title) => (unescape_punct(url), Some(title)),
            None => (unescape_punct(raw), None),
        },
        None => (unescape_punct(raw), None),
    }
}

/// Split a table row on unescaped `|`, dropping the optional
/// leading/trailing pipes. `\|` inside a cell stays a literal pipe.
fn split_table_row(line: &str) -> Vec<String> {
    let mut cells = Vec::new();
    let mut cur = String::new();
    let mut chars = line.trim().chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if matches!(chars.peek(), Some('|') | Some('\\')) => {
                // Keep the escape for the inline parser: `\|`
                // is a literal pipe, `\\` a literal backslash.
                cur.push('\\');
                cur.push(chars.next().unwrap());
            }
            '|' => {
                cells.push(cur.trim().to_string());
                cur = String::new();
            }
            _ => cur.push(c),
        }
    }
    cells.push(cur.trim().to_string());
    if cells.first().is_some_and(|c| c.is_empty()) {
        cells.remove(0);
    }
    if cells.last().is_some_and(|c| c.is_empty()) {
        cells.pop();
    }
    cells
}

/// A GFM separator row: cells of `-`, `:`, spaces only, each with
/// at least one dash. Returns alignments, or `None`.
fn table_aligns(line: &str) -> Option<Vec<Align>> {
    if !line.contains('-') || !line.contains('|') && !line.trim().starts_with(':') {
        // Single-column tables need a pipe or colon to not clash
        // with setext headings / rules.
        if !line.contains('|') {
            return None;
        }
    }
    let cells = split_table_row(line);
    if cells.is_empty() {
        return None;
    }
    let mut aligns = Vec::new();
    for cell in &cells {
        let c = cell.trim();
        if c.is_empty() || !c.chars().all(|ch| matches!(ch, '-' | ':' | ' ')) || !c.contains('-') {
            return None;
        }
        aligns.push(match (c.starts_with(':'), c.ends_with(':')) {
            (true, true) => Align::Center,
            (false, true) => Align::Right,
            (true, false) => Align::Left,
            (false, false) => Align::None,
        });
    }
    Some(aligns)
}

fn indent_depth(line: &str) -> (usize, &str) {
    let mut spaces = 0usize;
    for ch in line.chars() {
        match ch {
            ' ' => spaces += 1,
            '\t' => spaces += 2,
            _ => break,
        }
    }
    let trimmed = line.trim_start_matches([' ', '\t']);
    ((spaces / 2).min(6), trimmed)
}

/// Parse a whole note body into blocks. Consecutive non-blank
/// plain lines merge into one paragraph; blank lines separate.
/// A reference definition line `[label]: dest "title"`.
/// The destination is angle-bracketed or a single token; a
/// remainder must be a quoted title. Returns (key, dest, title).
fn parse_reference_def(line: &str) -> Option<(String, String, Option<String>)> {
    let trimmed = line.trim();
    let rest = trimmed.strip_prefix('[')?;
    let chars: Vec<char> = rest.chars().collect();
    let close = find_label_close(&chars, 0)?;
    let label: String = chars[..close].iter().collect();
    if label.trim().is_empty() || label.starts_with('^') {
        return None; // footnote definitions are not link refs
    }
    let after: String = chars[close + 1..].iter().collect();
    let after = after.strip_prefix(':')?.trim();
    if after.is_empty() {
        return None;
    }
    let (dest, title) = if after.starts_with('<') {
        split_link_target(after)
    } else {
        match after.split_once(char::is_whitespace) {
            Some((dest, tail)) => {
                let (dest, title) = split_link_target(&format!("{dest} {tail}"));
                // An unquoted tail means this was not a
                // definition (legacy spaced paths stay text).
                if title.is_none() && !tail.trim().is_empty() {
                    return None;
                }
                (dest, title)
            }
            None => (unescape_punct(after), None),
        }
    };
    if dest.is_empty() {
        return None;
    }
    Some((normalize_ref_label(&label), dest, title))
}

/// Fence opener on a trimmed line: (char, run length, info).
/// A backtick fence's info string may not contain backticks.
fn fence_open(trimmed: &str) -> Option<(char, usize, &str)> {
    let first = trimmed.chars().next().filter(|c| *c == '`' || *c == '~')?;
    let run = trimmed.chars().take_while(|&c| c == first).count();
    if run < 3 {
        return None;
    }
    let info = trimmed[run..].trim();
    if first == '`' && info.contains('`') {
        return None;
    }
    Some((first, run, info))
}

fn fence_close(trimmed: &str, ch: char, open_run: usize) -> bool {
    let run = trimmed.chars().take_while(|&c| c == ch).count();
    run >= open_run && trimmed[run..].trim().is_empty()
}

pub fn parse_markdown(src: &str) -> Vec<Block> {
    // First pass: collect reference definitions (outside
    // fenced code) and drop their lines from rendering.
    let raw_lines: Vec<&str> = src.lines().collect();
    let mut refs = ReferenceDefs::new();
    let mut kept: Vec<&str> = Vec::with_capacity(raw_lines.len());
    let mut fence: Option<(char, usize)> = None;
    for line in &raw_lines {
        let trimmed = line.trim();
        match fence {
            Some((ch, run)) => {
                if fence_close(trimmed, ch, run) {
                    fence = None;
                }
                kept.push(line);
            }
            None => {
                if let Some((ch, run, _)) = fence_open(trimmed) {
                    fence = Some((ch, run));
                    kept.push(line);
                } else if refs.len() < MAX_REFERENCE_DEFS {
                    match parse_reference_def(line) {
                        Some((key, dest, title)) => {
                            refs.entry(key).or_insert((dest, title));
                        }
                        None => kept.push(line),
                    }
                } else {
                    kept.push(line);
                }
            }
        }
    }
    let mut blocks: Vec<Block> = Vec::new();
    let mut paragraph: Vec<String> = Vec::new();
    let mut checkbox_index = 0usize;
    let mut lines = kept.into_iter().peekable();

    macro_rules! flush_para {
        () => {
            if !paragraph.is_empty() {
                let text = paragraph.join(" ");
                paragraph.clear();
                blocks.push(Block::Paragraph {
                    spans: parse_inline_depth(text.trim(), 0, &refs),
                });
            }
        };
    }

    while let Some(raw) = lines.next() {
        let line = raw.trim_end();
        let trimmed = line.trim();

        if trimmed.is_empty() {
            flush_para!();
            continue;
        }
        // Fenced code (backtick or tilde, run-length aware:
        // a ``` line inside a ```` fence does not close it).
        if let Some((ch, run, info)) = fence_open(trimmed) {
            flush_para!();
            let language = info.to_string();
            let mut code: Vec<String> = Vec::new();
            for inner in lines.by_ref() {
                if fence_close(inner.trim(), ch, run) {
                    break;
                }
                code.push(inner.to_string());
            }
            blocks.push(Block::Code {
                language,
                text: code.join("\n"),
            });
            continue;
        }
        // Setext heading: paragraph text underlined with === / ---.
        if !paragraph.is_empty()
            && trimmed.len() >= 1
            && (trimmed.chars().all(|c| c == '=')
                || (trimmed.len() >= 2 && trimmed.chars().all(|c| c == '-')))
        {
            let level = if trimmed.starts_with('=') { 1 } else { 2 };
            let text = paragraph.join(" ");
            paragraph.clear();
            blocks.push(Block::Heading {
                level,
                spans: parse_inline_depth(text.trim(), 0, &refs),
            });
            continue;
        }
        // GFM table: header row, separator row, then body rows.
        if trimmed.contains('|') {
            if let Some(aligns) = lines.peek().and_then(|next| table_aligns(next.trim())) {
                let header_cells = split_table_row(trimmed);
                if header_cells.len() == aligns.len() && aligns.len() <= MAX_TABLE_COLUMNS {
                    flush_para!();
                    lines.next(); // separator
                    let width = header_cells.len();
                    let header: Vec<Vec<Span>> = header_cells
                        .iter()
                        .map(|c| parse_inline_depth(c, 0, &refs))
                        .collect();
                    let mut rows: Vec<Vec<Vec<Span>>> = Vec::new();
                    while let Some(next) = lines.peek() {
                        let row_line = next.trim();
                        if row_line.is_empty() || !row_line.contains('|') {
                            break;
                        }
                        let mut cells = split_table_row(row_line);
                        cells.resize(width, String::new());
                        cells.truncate(width);
                        rows.push(
                            cells
                                .iter()
                                .map(|c| parse_inline_depth(c, 0, &refs))
                                .collect(),
                        );
                        lines.next();
                    }
                    blocks.push(Block::Table {
                        header,
                        aligns,
                        rows,
                    });
                    continue;
                }
            }
        }
        // Standalone image line: ![alt](src "title")
        if trimmed.starts_with("![") && trimmed.ends_with(')') {
            let chars: Vec<char> = trimmed.chars().collect();
            if let Some(close) = find_label_close(&chars, 2) {
                if chars.get(close + 1) == Some(&'(') {
                    if let Some(end) = find_link_dest_end(&chars, close + 2) {
                        if end == chars.len() - 1 {
                            let alt: String = chars[2..close].iter().collect();
                            let raw: String = chars[close + 2..end].iter().collect();
                            let (src, title) = split_link_target(&raw);
                            if !src.is_empty() {
                                flush_para!();
                                match safe_dest(&src) {
                                    Some(src) => blocks.push(Block::Image {
                                        alt: unescape_punct(&alt),
                                        src,
                                        title,
                                    }),
                                    // Dangerous scheme: inert
                                    // alt text as a paragraph.
                                    None => blocks.push(Block::Paragraph {
                                        spans: vec![Span::plain(unescape_punct(&alt))],
                                    }),
                                }
                                continue;
                            }
                        }
                    }
                }
            }
        }
        // Heading.
        let hashes = trimmed.chars().take_while(|&c| c == '#').count();
        if (1..=6).contains(&hashes)
            && (trimmed.len() == hashes || trimmed[hashes..].starts_with(char::is_whitespace))
        {
            flush_para!();
            blocks.push(Block::Heading {
                level: hashes as u8,
                spans: parse_inline_depth(trimmed[hashes..].trim(), 0, &refs),
            });
            continue;
        }
        // Rule: ---, ***, ___ (3+ of the same char).
        if trimmed.len() >= 3
            && trimmed
                .chars()
                .all(|c| c == trimmed.chars().next().unwrap())
            && matches!(trimmed.chars().next(), Some('-' | '*' | '_'))
        {
            flush_para!();
            blocks.push(Block::Rule);
            continue;
        }
        // Quote.
        if let Some(rest) = trimmed.strip_prefix('>') {
            flush_para!();
            blocks.push(Block::Quote {
                spans: parse_inline_depth(rest.trim(), 0, &refs),
            });
            continue;
        }
        let (depth, item) = indent_depth(line);
        // Bare bullet marker: an empty list item.
        if matches!(item, "-" | "*" | "+") {
            flush_para!();
            blocks.push(Block::Bullet {
                depth,
                spans: vec![Span::plain("")],
            });
            continue;
        }
        // Checkbox: - [ ] / - [x] (also * and + bullets).
        let bullet_rest = ["- ", "* ", "+ "].iter().find_map(|p| item.strip_prefix(p));
        if let Some(rest) = bullet_rest {
            flush_para!();
            let rest = rest.trim_start();
            let checkbox = if let Some(r) = rest.strip_prefix("[ ]") {
                Some((false, r))
            } else if let Some(r) = rest
                .strip_prefix("[x]")
                .or_else(|| rest.strip_prefix("[X]"))
            {
                Some((true, r))
            } else {
                None
            };
            if let Some((checked, text)) = checkbox {
                blocks.push(Block::Checkbox {
                    depth,
                    checked,
                    index: checkbox_index,
                    spans: parse_inline_depth(text.trim(), 0, &refs),
                });
                checkbox_index += 1;
            } else {
                blocks.push(Block::Bullet {
                    depth,
                    spans: parse_inline_depth(rest, 0, &refs),
                });
            }
            continue;
        }
        // Ordered: "1. text" / "2) text".
        let digits: String = item.chars().take_while(|c| c.is_ascii_digit()).collect();
        if !digits.is_empty() {
            let after = &item[digits.len()..];
            if matches!(after, "." | ")") {
                flush_para!();
                blocks.push(Block::Ordered {
                    depth,
                    number: digits.parse().unwrap_or(1),
                    spans: vec![Span::plain("")],
                });
                continue;
            }
            if let Some(rest) = after
                .strip_prefix(". ")
                .or_else(|| after.strip_prefix(") "))
            {
                flush_para!();
                blocks.push(Block::Ordered {
                    depth,
                    number: digits.parse().unwrap_or(1),
                    spans: parse_inline_depth(rest.trim(), 0, &refs),
                });
                continue;
            }
        }
        paragraph.push(trimmed.to_string());
    }
    flush_para!();
    blocks
}

/// Escape plain text so it reparses as the same literal text.
fn escape_plain(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let chars: Vec<char> = text.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        match c {
            '\\' | '`' | '*' | '_' | '~' | '[' | ']' | '<' | '>' | '|' => {
                out.push('\\');
                out.push(c);
            }
            '!' if chars.get(i + 1) == Some(&'[') => out.push_str("\\!"),
            // An entity-looking `&...;` would be decoded by
            // other Markdown renderers; keep it literal.
            '&' if chars[i + 1..].iter().take(12).any(|&n| n == ';')
                && chars
                    .get(i + 1)
                    .is_some_and(|n| n.is_ascii_alphanumeric() || *n == '#') =>
            {
                out.push_str("\\&");
            }
            '\n' | '\r' => out.push(' '),
            _ => out.push(c),
        }
    }
    out
}

/// Escape a link label / image alt (raw text inside brackets).
fn escape_label(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' | '[' | ']' | '*' | '_' | '~' | '`' | '<' | '>' | '|' => {
                out.push('\\');
                out.push(c);
            }
            '\n' | '\r' => out.push(' '),
            _ => out.push(c),
        }
    }
    out
}

/// Canonical destination: angle-wrapped when it contains
/// characters a plain destination cannot carry unambiguously.
fn format_dest(dest: &str) -> String {
    let needs_angle = dest.is_empty()
        || dest
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '(' | ')' | '<' | '>' | '\\' | '"' | '\''));
    if !needs_angle {
        return dest.to_string();
    }
    let mut out = String::from("<");
    for c in dest.chars() {
        match c {
            '\\' | '<' | '>' => {
                out.push('\\');
                out.push(c);
            }
            '\n' | '\r' => out.push_str("%0A"),
            _ => out.push(c),
        }
    }
    out.push('>');
    out
}

fn format_title(title: &str) -> String {
    let mut out = String::from(" \"");
    for c in title.chars().take(MAX_LINK_TITLE_CHARS) {
        match c {
            '\\' | '"' => {
                out.push('\\');
                out.push(c);
            }
            '\n' | '\r' => out.push(' '),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

fn span_to_markdown(span: &Span) -> String {
    let inner = if span.image {
        match span.link.as_deref().and_then(safe_dest) {
            Some(src) => format!("![{}]({})", escape_label(&span.text), format_dest(&src)),
            None => escape_plain(&span.text),
        }
    } else if let Some(href) = &span.link {
        match safe_dest(href) {
            Some(dest) => {
                if let Some(title) = dest.strip_prefix("note:") {
                    let wiki_safe = !title.is_empty()
                        && !title.chars().any(|c| matches!(c, '[' | ']' | '|' | '#'))
                        && !span.text.contains("]]");
                    if wiki_safe && span.text == title {
                        format!("[[{title}]]")
                    } else if wiki_safe {
                        format!("[[{title}|{}]]", span.text)
                    } else {
                        format!("[{}]({})", escape_label(&span.text), format_dest(&dest))
                    }
                } else {
                    format!("[{}]({})", escape_label(&span.text), format_dest(&dest))
                }
            }
            // Unsafe destination: label only, never live.
            None => escape_plain(&span.text),
        }
    } else if span.code {
        // Fence run longer than any backtick run in the text.
        let mut longest = 0usize;
        let mut run = 0usize;
        for c in span.text.chars() {
            if c == '`' {
                run += 1;
                longest = longest.max(run);
            } else {
                run = 0;
            }
        }
        let fence = "`".repeat(longest + 1);
        let text = span.text.replace(['\n', '\r'], " ");
        if text.starts_with('`') || text.ends_with('`') {
            format!("{fence} {text} {fence}")
        } else {
            format!("{fence}{text}{fence}")
        }
    } else {
        escape_plain(&span.text)
    };
    let mut out = inner;
    if span.strike {
        out = format!("~~{out}~~");
    }
    if span.italic {
        out = format!("_{out}_");
    }
    if span.bold {
        out = format!("**{out}**");
    }
    out
}

fn spans_to_markdown(spans: &[Span]) -> String {
    spans.iter().map(span_to_markdown).collect()
}

/// Escape a paragraph's first characters when they would
/// reparse as a heading/list/quote/rule/setext/reference.
fn escape_line_start(line: String) -> String {
    let mut chars = line.chars();
    match chars.next() {
        Some(c @ ('#' | '-' | '+' | '>' | '=')) => format!("\\{c}{}", chars.as_str()),
        Some(c) if c.is_ascii_digit() => {
            let digits = line.chars().take_while(|c| c.is_ascii_digit()).count();
            match line[digits..].chars().next() {
                Some(p @ ('.' | ')')) => {
                    format!("{}\\{p}{}", &line[..digits], &line[digits + 1..])
                }
                _ => line,
            }
        }
        _ => line,
    }
}

/// Canonical Markdown for parsed blocks. For blocks produced
/// by `parse_markdown`, `parse_markdown(blocks_to_markdown(b))
/// == b` and serializing again is a fixed point. Unsafe link
/// destinations in hand-built blocks are neutralised to plain
/// label text rather than emitted live. A paragraph holding
/// only an inline image canonicalises to a standalone image
/// block. Link titles (not
/// stored on spans) and reference-definition form are not
/// preserved; destinations are emitted inline.
pub fn blocks_to_markdown(blocks: &[Block]) -> String {
    let mut parts: Vec<String> = Vec::new();
    for block in blocks {
        let part = match block {
            Block::Heading { level, spans } => {
                format!(
                    "{} {}",
                    "#".repeat((*level).clamp(1, 6) as usize),
                    spans_to_markdown(spans)
                )
            }
            Block::Paragraph { spans } => escape_line_start(spans_to_markdown(spans)),
            Block::Bullet { depth, spans } => {
                format!("{}- {}", "  ".repeat(*depth), spans_to_markdown(spans))
            }
            Block::Ordered {
                depth,
                number,
                spans,
            } => format!(
                "{}{}. {}",
                "  ".repeat(*depth),
                number,
                spans_to_markdown(spans)
            ),
            Block::Checkbox {
                depth,
                checked,
                spans,
                ..
            } => format!(
                "{}- [{}] {}",
                "  ".repeat(*depth),
                if *checked { "x" } else { " " },
                spans_to_markdown(spans)
            ),
            Block::Code { language, text } => {
                let mut longest = 0usize;
                for line in text.lines() {
                    let run = line.trim().chars().take_while(|&c| c == '`').count();
                    longest = longest.max(run);
                }
                let fence = "`".repeat((longest + 1).max(3));
                let language: String = language
                    .chars()
                    .filter(|c| *c != '`' && *c != '\n' && *c != '\r')
                    .collect();
                if text.is_empty() {
                    format!("{fence}{language}\n\n{fence}")
                } else if text.ends_with('\n') {
                    format!("{fence}{language}\n{text}{fence}")
                } else {
                    format!("{fence}{language}\n{text}\n{fence}")
                }
            }
            Block::Quote { spans } => format!("> {}", spans_to_markdown(spans)),
            Block::Table {
                header,
                aligns,
                rows,
            } => {
                let cell = |spans: &[Span]| -> String {
                    // Escape pipes not already escaped (code
                    // spans and destinations included).
                    let raw = spans_to_markdown(spans);
                    let mut out = String::with_capacity(raw.len());
                    let mut prev = '\0';
                    for c in raw.chars() {
                        if c == '|' && prev != '\\' {
                            out.push('\\');
                        }
                        out.push(c);
                        prev = c;
                    }
                    out
                };
                let mut lines = vec![format!(
                    "| {} |",
                    header
                        .iter()
                        .map(|c| cell(c))
                        .collect::<Vec<_>>()
                        .join(" | ")
                )];
                lines.push(format!(
                    "|{}|",
                    aligns
                        .iter()
                        .map(|a| match a {
                            Align::None => "---",
                            Align::Left => ":---",
                            Align::Center => ":---:",
                            Align::Right => "---:",
                        })
                        .collect::<Vec<_>>()
                        .join("|")
                ));
                for row in rows {
                    lines.push(format!(
                        "| {} |",
                        row.iter().map(|c| cell(c)).collect::<Vec<_>>().join(" | ")
                    ));
                }
                lines.join("\n")
            }
            Block::Image { alt, src, title } => match safe_dest(src) {
                Some(src) => format!(
                    "![{}]({}{})",
                    escape_label(alt),
                    format_dest(&src),
                    title.as_deref().map(format_title).unwrap_or_default()
                ),
                None => escape_line_start(escape_plain(alt)),
            },
            Block::Rule => "---".to_string(),
        };
        parts.push(part);
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("{}\n", parts.join("\n\n"))
    }
}

/// All checkbox states in document order.
pub fn checklist(src: &str) -> Vec<bool> {
    parse_markdown(src)
        .iter()
        .filter_map(|b| match b {
            Block::Checkbox { checked, .. } => Some(*checked),
            _ => None,
        })
        .collect()
}

/// Flip the `index`-th checkbox in the markdown source, preserving
/// the rest of the line byte-for-byte. Returns `None` when there is
/// no such checkbox.
pub fn toggle_checkbox_in_source(src: &str, index: usize) -> Option<String> {
    let mut seen = 0usize;
    let mut out: Vec<String> = Vec::new();
    let mut done = false;
    for line in src.lines() {
        if !done {
            let (_, item) = indent_depth(line);
            let is_box = [
                "- [ ]", "- [x]", "- [X]", "* [ ]", "* [x]", "* [X]", "+ [ ]", "+ [x]", "+ [X]",
            ]
            .iter()
            .any(|p| item.starts_with(p));
            if is_box {
                if seen == index {
                    // Flip the mark inside the first [ ]/[x] pair.
                    let pos = line.find('[')?;
                    let mark = line[pos + 1..].chars().next()?;
                    let flipped = if mark == ' ' { 'x' } else { ' ' };
                    let mut new_line = line.to_string();
                    new_line
                        .replace_range(pos + 1..pos + 1 + mark.len_utf8(), &flipped.to_string());
                    out.push(new_line);
                    done = true;
                    continue;
                }
                seen += 1;
            }
        }
        out.push(line.to_string());
    }
    if done {
        let mut joined = out.join("\n");
        if src.ends_with('\n') {
            joined.push('\n');
        }
        Some(joined)
    } else {
        None
    }
}

/// Plain-text rendering of a note body (search, excerpts, counts).
pub fn plain_text(src: &str) -> String {
    parse_markdown(src)
        .iter()
        .map(|b| b.plain_text())
        .filter(|t| !t.trim().is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn word_count(src: &str) -> usize {
    plain_text(src).split_whitespace().count()
}

/// First non-heading text, trimmed to `max_chars` with an ellipsis.
pub fn excerpt(src: &str, max_chars: usize) -> String {
    let text = parse_markdown(src)
        .iter()
        .filter(|b| {
            !matches!(
                b,
                Block::Heading { .. } | Block::Rule | Block::Table { .. } | Block::Image { .. }
            )
        })
        .map(|b| b.plain_text())
        .find(|t| !t.trim().is_empty())
        .unwrap_or_default();
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if text.chars().count() <= max_chars {
        return text;
    }
    let cut: String = text.chars().take(max_chars.saturating_sub(1)).collect();
    format!("{}…", cut.trim_end())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostile_inline_input_stays_bounded_and_literal() {
        // Unmatched openers of every kind, no closers: must
        // complete (position-indexed lookup, not quadratic
        // rescans) and keep the text.
        for src in [
            "[".repeat(50_000),
            "[[".repeat(25_000),
            "![".repeat(25_000),
            "<".repeat(50_000),
            "`".repeat(50_000),
            "h ".repeat(25_000),
            "w ".repeat(25_000),
        ] {
            let spans = parse_inline(&src);
            let text: String = spans.iter().map(|s| s.text.as_str()).collect();
            assert!(!text.is_empty());
        }
        // Deep alternating nesting hits the depth cap, not the
        // stack limit.
        let mut src = String::new();
        for _ in 0..500 {
            src.push_str("**a *b ~~c _d ");
        }
        src.push_str("core");
        for _ in 0..500 {
            src.push_str(" d_ c~~ b* a**");
        }
        let spans = parse_inline(&src);
        assert!(spans.iter().any(|s| s.text.contains("core")));
        // Oversized table header degrades to paragraph text.
        let header = format!("|{}|", " a |".repeat(500));
        let sep = format!("|{}|", "---|".repeat(500));
        let blocks = parse_markdown(&format!("{header}\n{sep}\n| x |\n"));
        assert!(!matches!(blocks.first(), Some(Block::Table { .. })));
    }

    #[test]
    fn wiki_links_render_as_note_links() {
        let spans = parse_inline("See [[Beta]] and [[Beta|the beta note]] plus [[Beta#Setup]].");
        let links: Vec<(&str, &str)> = spans
            .iter()
            .filter_map(|s| s.link.as_deref().map(|l| (s.text.as_str(), l)))
            .collect();
        assert_eq!(
            links,
            vec![
                ("Beta", "note:Beta"),
                ("the beta note", "note:Beta"),
                ("Beta", "note:Beta"),
            ]
        );
        // Unterminated stays literal; code span stays code.
        assert!(parse_inline("[[open").iter().all(|s| s.link.is_none()));
        assert!(parse_inline("`[[Beta]]`")[0].code);
    }

    #[test]
    fn headings_lists_and_checkboxes() {
        let blocks = parse_markdown(
            "# Title\n\nIntro line\nsecond line\n\n- one\n  - nested\n- [ ] todo\n- [x] done\n1. first\n2) second\n",
        );
        assert!(matches!(blocks[0], Block::Heading { level: 1, .. }));
        assert_eq!(blocks[1].plain_text(), "Intro line second line");
        assert!(matches!(blocks[2], Block::Bullet { depth: 0, .. }));
        assert!(matches!(blocks[3], Block::Bullet { depth: 1, .. }));
        assert!(matches!(
            blocks[4],
            Block::Checkbox {
                checked: false,
                index: 0,
                ..
            }
        ));
        assert!(matches!(
            blocks[5],
            Block::Checkbox {
                checked: true,
                index: 1,
                ..
            }
        ));
        assert!(matches!(blocks[6], Block::Ordered { number: 1, .. }));
        assert!(matches!(blocks[7], Block::Ordered { number: 2, .. }));
    }

    #[test]
    fn code_quote_rule_and_unclosed_fence() {
        let blocks = parse_markdown("> wise words\n\n---\n\n```rust\nfn main() {}\n");
        assert!(matches!(blocks[0], Block::Quote { .. }));
        assert_eq!(blocks[1], Block::Rule);
        assert_eq!(
            blocks[2],
            Block::Code {
                language: "rust".into(),
                text: "fn main() {}".into()
            }
        );
    }

    #[test]
    fn inline_spans() {
        let spans = parse_inline("a **bold** and `code` [site](https://example.com) ~~old~~ *it*");
        let find = |t: &str| spans.iter().find(|s| s.text == t).unwrap().clone();
        assert!(find("bold").bold);
        assert!(find("code").code);
        assert_eq!(find("site").link.as_deref(), Some("https://example.com"));
        assert!(find("old").strike);
        assert!(find("it").italic);
        // Unclosed delimiters stay literal, nothing is dropped.
        assert_eq!(
            parse_inline("a ** b")
                .iter()
                .map(|s| s.text.as_str())
                .collect::<String>(),
            "a ** b"
        );
    }

    #[test]
    fn toggle_checkbox_roundtrip() {
        let src = "# T\n\n- [ ] a\n- [x] b\ntext [ ] not a box\n";
        assert_eq!(checklist(src), vec![false, true]);
        let flipped = toggle_checkbox_in_source(src, 0).unwrap();
        assert!(flipped.contains("- [x] a"));
        assert_eq!(checklist(&flipped), vec![true, true]);
        let back = toggle_checkbox_in_source(&flipped, 1).unwrap();
        assert!(back.contains("- [ ] b"));
        assert!(toggle_checkbox_in_source(src, 9).is_none());
        assert!(toggle_checkbox_in_source("no boxes", 0).is_none());
    }

    #[test]
    fn excerpt_and_word_count() {
        let src = "# Head\n\nFirst **real** paragraph here.\n\n- item\n";
        assert_eq!(excerpt(src, 100), "First real paragraph here.");
        assert!(excerpt(src, 10).ends_with('…'));
        assert_eq!(word_count(src), 6); // Head First real paragraph here. item
    }
    #[test]
    fn gfm_table_with_alignments_and_ragged_rows() {
        let src = "Intro\n\n| App | State | Count |\n|:---|:---:|---:|\n| Calendar | **live** | 3 |\n| Notes | draft |\n| PDF | live | 5 | extra |\n\nAfter\n";
        let blocks = parse_markdown(src);
        let table = blocks
            .iter()
            .find(|b| matches!(b, Block::Table { .. }))
            .expect("table parsed");
        match table {
            Block::Table {
                header,
                aligns,
                rows,
            } => {
                assert_eq!(header.len(), 3);
                assert_eq!(*aligns, vec![Align::Left, Align::Center, Align::Right]);
                assert_eq!(rows.len(), 3);
                assert!(rows[0][1][0].bold, "inline markup inside cells");
                assert_eq!(rows[1].len(), 3, "ragged row padded");
                assert_eq!(rows[2].len(), 3, "extra cells truncated");
            }
            _ => unreachable!(),
        }
        assert!(plain_text(src).contains("Calendar | live | 3"));
        // A pipe line without a separator row is just a paragraph.
        let blocks = parse_markdown("a | b\nnot a separator\n");
        assert!(matches!(blocks[0], Block::Paragraph { .. }));
        // Escaped pipe stays in the cell.
        let blocks = parse_markdown("| a \\| b | c |\n|---|---|\n| 1 | 2 |\n");
        match &blocks[0] {
            Block::Table { header, .. } => {
                assert_eq!(header[0][0].text, "a | b");
            }
            other => panic!("expected table, got {other:?}"),
        }
    }

    #[test]
    fn link_destinations_angle_balanced_and_legacy_spaced() {
        // Angle-bracket destination: spaces/parens are part of the path.
        let blocks = parse_markdown("![map](<attachments/map (2).png>)");
        match &blocks[0] {
            Block::Image { src, .. } => assert_eq!(src, "attachments/map (2).png"),
            other => panic!("expected image, got {other:?}"),
        }
        // Legacy plain destination written by older imports.
        let blocks = parse_markdown("![map](attachments/map (2).png)");
        match &blocks[0] {
            Block::Image { src, .. } => assert_eq!(src, "attachments/map (2).png"),
            other => panic!("expected image, got {other:?}"),
        }
        // Balanced parens in a URL, and a quoted title still splits.
        let spans =
            parse_inline("[x](https://example.com/a_(b)) and [y](https://example.com \"T\")");
        let links: Vec<&str> = spans.iter().filter_map(|s| s.link.as_deref()).collect();
        assert_eq!(
            links,
            vec!["https://example.com/a_(b)", "https://example.com"]
        );
    }

    #[test]
    fn images_autolinks_escapes_setext() {
        let blocks = parse_markdown(
            "Title Here\n==========\n\n![diagram](attachments/flow.png \"Flow\")\n\nSee https://example.com/docs, or www.example.com and <mailto:hi@example.com>. Inline ![icon](i.png) here. \\*not italic\\*\n",
        );
        assert!(matches!(blocks[0], Block::Heading { level: 1, .. }));
        match &blocks[1] {
            Block::Image { alt, src, title } => {
                assert_eq!(alt, "diagram");
                assert_eq!(src, "attachments/flow.png");
                assert_eq!(title.as_deref(), Some("Flow"));
            }
            other => panic!("expected image, got {other:?}"),
        }
        let spans = match &blocks[2] {
            Block::Paragraph { spans } => spans,
            other => panic!("expected paragraph, got {other:?}"),
        };
        let link = |t: &str| {
            spans
                .iter()
                .find(|s| s.text == t)
                .unwrap_or_else(|| panic!("span {t:?} in {spans:?}"))
                .clone()
        };
        assert_eq!(
            link("https://example.com/docs").link.as_deref(),
            Some("https://example.com/docs"),
            "trailing comma excluded"
        );
        assert_eq!(
            link("www.example.com").link.as_deref(),
            Some("https://www.example.com")
        );
        assert!(link("icon").image);
        assert_eq!(link("icon").link.as_deref(), Some("i.png"));
        let joined: String = spans.iter().map(|s| s.text.as_str()).collect();
        assert!(joined.contains("*not italic*"), "escapes literal: {joined}");
        assert!(!spans.iter().any(|s| s.italic));
        // Setext level 2 vs thematic rule after blank line.
        let blocks = parse_markdown("Sub\n---\n\n---\n");
        assert!(matches!(blocks[0], Block::Heading { level: 2, .. }));
        assert_eq!(blocks[1], Block::Rule);
    }
    // ---- Issue #849: round-trip + hostile link/escaping corpus ----
    fn assert_roundtrip(src: &str) {
        let blocks = parse_markdown(src);
        let once = blocks_to_markdown(&blocks);
        let reparsed = parse_markdown(&once);
        assert_eq!(
            reparsed, blocks,
            "parse->serialize->parse drift for {src:?} via {once:?}"
        );
        let twice = blocks_to_markdown(&reparsed);
        assert_eq!(twice, once, "serialize not idempotent for {src:?}");
    }

    #[test]
    fn roundtrip_corpus_at_least_30_cases() {
        let cases: &[&str] = &[
            "# Title\n\nHello **bold** and *italic* and ~~gone~~ and `code`.",
            "## Sub\n\n- one\n- two\n  - nested\n- [ ] todo\n- [x] done",
            "1. first\n2. second\n10. tenth",
            "> quoted **words** here",
            "---\n\nAfter the rule.",
            "```rust\nfn main() { println!(\"hi\"); }\n```",
            "````\n```\ninner fence line\n```\n````",
            "``code with ` single tick`` and ```triple`` ticks``` end",
            "[site](https://example.com/a_(b)) and [mail](mailto:hi@example.com)",
            "[spaced](<attachments/my file (2).png>)",
            "![diagram](attachments/flow.png \"Flow \\\"v2\\\"\")",
            "Inline ![icon](i.png) in text.",
            "See https://example.com/docs, or www.example.com.",
            "Autolink <https://example.com/x?y=1&z=2> done.",
            "Wiki [[Beta]] and [[Beta|the beta]] links.",
            "| App | State |\n|:---|---:|\n| Notes | **live** |\n| a \\| b | c \\\\ d |",
            "Escapes: \\*not italic\\* \\[not a link\\] \\\\ backslash",
            "Punctuation!!! ... ;;; ::: ((())) {{{}}} ???",
            "Unicode: caf\u{e9} na\u{ef}ve \u{65e5}\u{672c}\u{8a9e} \u{1f980} crab",
            "RTL: \u{627}\u{644}\u{633}\u{644}\u{627}\u{645} and \u{5e9}\u{5dc}\u{5d5}\u{5dd} mixed English",
            "Combining: e\u{301} a\u{308} ZWJ family \u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467}",
            "# Heading with [brackets] and *stars*",
            "- item with [brackets] and `code | pipe`",
            "- [ ] task with **bold** and [link](https://example.com)",
            "Para with <angle> and & ampersand and \"quotes\" and 'apos'",
            "snake_case_words and a_b_c stay plain",
            "2 * 3 * 4 arithmetic and a ~ b",
            "Setext Title\n============\n\nBody.",
            "Ref [link][docs] and [shortcut] here.\n\n[docs]: https://example.com/docs \"Docs\"\n[shortcut]: https://example.com/short",
            "Ref image ![alt][img] inline.\n\n[img]: attachments/pic.png",
            "[label with \\] bracket](https://example.com)",
            "**bold [link](https://example.com) inside** and **[bold label](https://example.com)**",
            "***both*** and **_bold italic_** and ~~**struck bold**~~",
            "Empty-ish list:\n\n- \n- x",
            "###### Deep heading\n\n####### not a heading (seven)",
            "Line one\nline two merged\n\nNew para.",
            "Trailing spaces   \n\n\tTabbed\ttext",
            "` leading and trailing ` code span",
            "`` ` `` backtick-only code",
            "Note link [[A|B]] alias and [[Title#Heading]]",
        ];
        assert!(cases.len() >= 30, "corpus size {}", cases.len());
        for case in cases {
            assert_roundtrip(case);
        }
    }

    #[test]
    fn dangerous_link_schemes_are_neutralised() {
        for src in [
            "[x](javascript:alert(1))",
            "[x](JaVaScRiPt:alert(1))",
            "[x]( javascript:alert(1))",
            "[x](java\tscript:alert(1))",
            "[x](&#106;avascript:alert(1))",
            "[x](&#x6a;avascript:alert(1))",
            "[x](data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==)",
            "[x](vbscript:msgbox)",
            "[x](file:///etc/passwd)",
            "[x](blob:https://example.com/id)",
            "![x](javascript:alert(1))",
            "![x](data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=)",
            "<javascript://alert(1)>",
            "[x][r]\n\n[r]: javascript:alert(1)",
        ] {
            let blocks = parse_markdown(src);
            for block in &blocks {
                let text = block.plain_text();
                assert!(
                    text.contains('x') || text.contains("alert"),
                    "label kept for {src:?}: {blocks:?}"
                );
            }
            // No live image, and (except the autolink case,
            // where the scheme survives only as escaped
            // literal text) no dangerous scheme in the output.
            assert!(
                blocks.iter().all(|b| !matches!(b, Block::Image { .. })),
                "live image for {src:?}: {blocks:?}"
            );
            let serialized = blocks_to_markdown(&blocks);
            if src.starts_with('<') {
                assert!(
                    serialized.contains("\\<javascript:"),
                    "escaped literal: {serialized:?}"
                );
            } else {
                let lower = serialized.to_ascii_lowercase();
                for bad in ["javascript:", "vbscript:", "data:", "file:", "blob:"] {
                    assert!(
                        !lower.contains(bad),
                        "{bad} survived {src:?} -> {serialized:?}"
                    );
                }
            }
            assert_roundtrip(src);
        }
        // Safe targets survive: http/https/mailto/relative/anchor/note.
        for (src, href) in [
            ("[x](https://example.com)", "https://example.com"),
            ("[x](http://example.com)", "http://example.com"),
            ("[x](mailto:a@example.com)", "mailto:a@example.com"),
            ("[x](attachments/a.png)", "attachments/a.png"),
            ("[x](#section)", "#section"),
            ("[x](../up.md)", "../up.md"),
        ] {
            let spans = parse_inline(src);
            assert_eq!(spans[0].link.as_deref(), Some(href), "{src}");
            assert!(is_safe_link_target(href));
        }
        assert!(!is_safe_link_target("javascript:alert(1)"));
        assert!(!is_safe_link_target("java\nscript:alert(1)"));
    }

    #[test]
    fn raw_html_stays_inert_literal_text() {
        let src =
            "Before <script>alert(1)</script> and <a href=\"javascript:alert(1)\">click</a> after.";
        let blocks = parse_markdown(src);
        match &blocks[0] {
            Block::Paragraph { spans } => {
                assert!(spans.iter().all(|s| s.link.is_none()), "{spans:?}");
                let text: String = spans.iter().map(|s| s.text.as_str()).collect();
                assert!(text.contains("<script>alert(1)</script>"), "{text}");
            }
            other => panic!("expected paragraph, got {other:?}"),
        }
        assert_roundtrip(src);
        // HTML block lines are paragraph text, never dropped/active.
        assert_roundtrip("<div onclick=\"evil()\">\nhello\n</div>");
    }

    #[test]
    fn hostile_nesting_and_truncation_never_panic() {
        // Depth cap: deeply nested emphasis stays bounded.
        let mut deep = String::new();
        for _ in 0..200 {
            deep.push_str("**a *b ~~c ");
        }
        deep.push_str("core");
        for _ in 0..200 {
            deep.push_str(" c~~ b* a**");
        }
        let spans = parse_inline(&deep);
        assert!(spans.iter().any(|s| s.text.contains("core")));
        assert_roundtrip(&deep);
        // Nested brackets / quotes / list indent bombs.
        assert_roundtrip(&"[".repeat(500));
        assert_roundtrip(&format!("{} deep quote", ">".repeat(200)));
        assert_roundtrip(&format!("{}- deep item", "  ".repeat(100)));
        // Huge link title is capped, label/dest survive.
        let huge = format!("![a](x.png \"{}\")", "t".repeat(50_000));
        match &parse_markdown(&huge)[0] {
            Block::Image { title, .. } => {
                assert!(title.as_ref().map_or(0, |t| t.chars().count()) <= 1024)
            }
            other => panic!("expected image, got {other:?}"),
        }
        // Truncation sweep: every char-boundary prefix parses,
        // serializes, and the canonical form is a fixed point.
        let doc = "# T **b** [x](https://e.com/a_(b)) `c` [[Wiki|a]]\n\n- [ ] task \\] \u{1f980}\n\n| a \\| b | c |\n|---|---|\n| ``x`y`` | <script> |\n\n````rust\n```\n````\n\n[r]: https://example.com \"t\"\nUse [r] and ![i](a.png \"t\") ~~s~~ *i*";
        for (idx, _) in doc.char_indices() {
            let prefix = &doc[..idx];
            let once = blocks_to_markdown(&parse_markdown(prefix));
            let twice = blocks_to_markdown(&parse_markdown(&once));
            assert_eq!(once, twice, "not a fixed point at prefix {idx}: {prefix:?}");
            let _ = parse_inline(prefix);
        }
        assert_roundtrip(doc);
    }

    #[test]
    fn seeded_roundtrip_prng_corpus() {
        // Deterministic xorshift; fragments chosen to stress
        // delimiters, escapes, unicode and link syntax.
        let frags = [
            "plain ",
            "**bold** ",
            "*it* ",
            "`code` ",
            "[x](https://e.com) ",
            "\\[esc\\] ",
            "caf\u{e9} ",
            "\u{627}\u{644}\u{633}\u{644}\u{627}\u{645} ",
            "a_b ",
            "2 * 3 ",
            "<tag> ",
            "[[Wiki]] ",
            "~~old~~ ",
            "\\\\ ",
            "snake_case ",
            "https://e.com/a. ",
            "!bang ",
            "#hash ",
            "|pipe| ",
        ];
        let mut state: u64 = 0x8490_2026_1221;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for case in 0..64 {
            let mut src = String::new();
            if case % 4 == 0 {
                src.push_str("# Head\n\n");
            }
            for _ in 0..(next() % 12 + 1) {
                src.push_str(frags[(next() as usize) % frags.len()]);
            }
            if case % 3 == 0 {
                src.push_str("\n\n- item **b**\n- [x] done `c`");
            }
            assert_roundtrip(&src);
        }
    }
}
