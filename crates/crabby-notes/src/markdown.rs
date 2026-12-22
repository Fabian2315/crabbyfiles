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
//! escapes, and wiki links `[[Title]]` / `[[Title|alias]]` (link
//! target `note:Title`). Anything unrecognised degrades to literal
//! paragraph text, so no user content is ever dropped.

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

/// Index of the `)` closing a link destination that starts at
/// `start` (just after `](`). Angle-bracket destinations
/// (`<attachments/map (2).png>`) may contain spaces and parens;
/// plain destinations may contain balanced parens (and, for
/// bodies written by older imports, spaces). The first
/// unbalanced `)` closes.
fn find_link_dest_end(chars: &[char], start: usize) -> Option<usize> {
    if chars.get(start) == Some(&'<') {
        let gt = (start + 1..chars.len()).find(|&i| chars[i] == '>')?;
        return (chars.get(gt + 1) == Some(&')')).then_some(gt + 1);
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
    parse_inline_depth(src, 0)
}

fn parse_inline_depth(src: &str, depth: usize) -> Vec<Span> {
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
    for (idx, &c) in chars.iter().enumerate() {
        if matches!(c, ']' | ')' | '>' | '`' | '*' | '~' | '_') {
            positions.entry(c).or_default().push(idx);
            if chars.get(idx + 1) == Some(&c) {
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
        // ![alt](src) inline image (before plain links).
        if c == '!' && chars.get(i + 1) == Some(&'[') {
            if let Some(close) = find(i + 2, &[']']) {
                if chars.get(close + 1) == Some(&'(') {
                    if let Some(end) = find_link_dest_end(&chars, close + 2) {
                        let (src, _title) = split_link_target(&slice(close + 2, end));
                        flush(&mut spans, &mut buf);
                        spans.push(Span {
                            text: slice(i + 2, close),
                            link: Some(src),
                            image: true,
                            ..Span::default()
                        });
                        i = end + 1;
                        continue;
                    }
                }
            }
        }
        // <https://…> / <mailto:…> autolink.
        if c == '<' {
            if let Some(end) = find(i + 1, &['>']) {
                let inner = slice(i + 1, end);
                if (inner.contains("://") || inner.starts_with("mailto:"))
                    && !inner.contains(char::is_whitespace)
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
        // `code`
        if c == '`' {
            if let Some(end) = find(i + 1, &['`']) {
                if end > i + 1 {
                    flush(&mut spans, &mut buf);
                    spans.push(Span {
                        text: slice(i + 1, end),
                        code: true,
                        ..Span::default()
                    });
                    i = end + 1;
                    continue;
                }
            }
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
                        parse_inline_depth(&slice(i + 2, end), depth + 1)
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
                        parse_inline_depth(&slice(i + 1, end), depth + 1)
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
                    let inner = slice(i + 2, end);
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
        // [label](url)
        if c == '[' {
            if let Some(close) = find(i + 1, &[']']) {
                if chars.get(close + 1) == Some(&'(') {
                    if let Some(end) = find_link_dest_end(&chars, close + 2) {
                        flush(&mut spans, &mut buf);
                        let (href, _title) = split_link_target(&slice(close + 2, end));
                        spans.push(Span {
                            text: slice(i + 1, close),
                            link: Some(href),
                            ..Span::default()
                        });
                        i = end + 1;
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

/// Split a link target `url "title"` / `url 'title'` / `<url>`.
/// Only a quoted tail is a title: an unquoted tail is part of
/// the destination (attachment paths with spaces, written by
/// older imports as `attachments/map (2).png`, stay whole).
pub fn split_link_target(raw: &str) -> (String, Option<String>) {
    let raw = raw.trim();
    let quoted_title = |tail: &str| -> Option<String> {
        let tail = tail.trim();
        let quote = tail.chars().next().filter(|c| *c == '"' || *c == '\'')?;
        let title = tail.strip_prefix(quote)?.strip_suffix(quote)?.to_string();
        (!title.is_empty()).then_some(title)
    };
    if let Some(rest) = raw.strip_prefix('<') {
        if let Some((url, tail)) = rest.split_once('>') {
            return (url.to_string(), quoted_title(tail));
        }
    }
    match raw.split_once(char::is_whitespace) {
        Some((url, tail)) => match quoted_title(tail) {
            Some(title) => (url.to_string(), Some(title)),
            None => (raw.to_string(), None),
        },
        None => (raw.to_string(), None),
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
            '\\' if chars.peek() == Some(&'|') => {
                cur.push('|');
                chars.next();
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
pub fn parse_markdown(src: &str) -> Vec<Block> {
    let mut blocks: Vec<Block> = Vec::new();
    let mut paragraph: Vec<String> = Vec::new();
    let mut checkbox_index = 0usize;
    let mut lines = src.lines().peekable();

    macro_rules! flush_para {
        () => {
            if !paragraph.is_empty() {
                let text = paragraph.join(" ");
                paragraph.clear();
                blocks.push(Block::Paragraph {
                    spans: parse_inline(text.trim()),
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
        // Fenced code.
        if let Some(rest) = trimmed.strip_prefix("```") {
            flush_para!();
            let language = rest.trim().to_string();
            let mut code: Vec<String> = Vec::new();
            for inner in lines.by_ref() {
                if inner.trim().starts_with("```") {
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
                spans: parse_inline(text.trim()),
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
                    let header: Vec<Vec<Span>> =
                        header_cells.iter().map(|c| parse_inline(c)).collect();
                    let mut rows: Vec<Vec<Vec<Span>>> = Vec::new();
                    while let Some(next) = lines.peek() {
                        let row_line = next.trim();
                        if row_line.is_empty() || !row_line.contains('|') {
                            break;
                        }
                        let mut cells = split_table_row(row_line);
                        cells.resize(width, String::new());
                        cells.truncate(width);
                        rows.push(cells.iter().map(|c| parse_inline(c)).collect());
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
            if let Some(close) = trimmed.find("](") {
                let alt = trimmed[2..close].to_string();
                let (src, title) = split_link_target(&trimmed[close + 2..trimmed.len() - 1]);
                if !src.is_empty() {
                    flush_para!();
                    blocks.push(Block::Image { alt, src, title });
                    continue;
                }
            }
        }
        // Heading.
        let hashes = trimmed.chars().take_while(|&c| c == '#').count();
        if (1..=6).contains(&hashes) && trimmed[hashes..].starts_with(char::is_whitespace) {
            flush_para!();
            blocks.push(Block::Heading {
                level: hashes as u8,
                spans: parse_inline(trimmed[hashes..].trim()),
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
                spans: parse_inline(rest.trim()),
            });
            continue;
        }
        let (depth, item) = indent_depth(line);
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
                    spans: parse_inline(text.trim()),
                });
                checkbox_index += 1;
            } else {
                blocks.push(Block::Bullet {
                    depth,
                    spans: parse_inline(rest),
                });
            }
            continue;
        }
        // Ordered: "1. text" / "2) text".
        let digits: String = item.chars().take_while(|c| c.is_ascii_digit()).collect();
        if !digits.is_empty() {
            let after = &item[digits.len()..];
            if let Some(rest) = after
                .strip_prefix(". ")
                .or_else(|| after.strip_prefix(") "))
            {
                flush_para!();
                blocks.push(Block::Ordered {
                    depth,
                    number: digits.parse().unwrap_or(1),
                    spans: parse_inline(rest.trim()),
                });
                continue;
            }
        }
        paragraph.push(trimmed.to_string());
    }
    flush_para!();
    blocks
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
}
